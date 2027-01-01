"""The kinds of storage application backups can be moved to.

To add one, subclass ``storage.StorageAdapter`` (or ``storage_rclone.RcloneAdapter``
for a protocol rclone speaks) and list it here. Database, forms, transfer,
inventory, retention and alarms need no change; install.sh has to install a new
module.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any

from core import decrypt_deployment_token
from storage import StorageAdapter, StorageError
from storage_rclone import S3Adapter, SftpAdapter


ADAPTERS: dict[str, type[StorageAdapter]] = {adapter.key: adapter for adapter in (SftpAdapter, S3Adapter)}
VALUE_LIMIT = 16384


def adapter_of(target: Any) -> type[StorageAdapter]:
    try:
        return ADAPTERS[target["adapter"]]
    except KeyError as exc:
        raise StorageError(f"Unbekannte Art von Speicherziel: {target['adapter']}") from exc


def target_values(target: Any) -> dict[str, str]:
    """Return everything entered for a target, secrets included."""
    return json.loads(decrypt_deployment_token(str(target["values_ciphertext"])))


def connect(target: sqlite3.Row, stop: threading.Event | None = None) -> StorageAdapter:
    return adapter_of(target)(
        target_values(target), pin=str(target["pin"]), bandwidth_mbytes=target["bandwidth_mbytes"], stop=stop
    )


def checked_values(
    adapter: type[StorageAdapter], submitted: dict[str, str], stored: dict[str, str] | None = None,
) -> dict[str, str]:
    """Take the declared fields only, let an empty secret keep the stored one, and have the adapter check them."""
    values: dict[str, str] = {}
    for field in adapter.fields:
        value = submitted.get(field.key, "").replace("\r\n", "\n")
        # A blank at the end of a password may belong to it.
        value = value if field.key == "password" else value.strip()
        if not value:
            value = (stored or {}).get(field.key, "") if field.secret else field.default
        if field.choices and value not in dict(field.choices):
            raise ValueError(f"{field.label} ist ungültig")
        if field.required and not value:
            raise ValueError(f"{field.label} fehlt")
        if len(value) > VALUE_LIMIT or "\0" in value or (not field.multiline and "\n" in value):
            raise ValueError(f"{field.label} ist zu lang oder enthält Zeilenumbrüche")
        values[field.key] = value
    return adapter.validated(values)
