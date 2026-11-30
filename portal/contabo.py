#!/usr/bin/env python3
"""Snapshot provider for Contabo."""

from __future__ import annotations

import json
import re
import time
import uuid
from typing import Any, Callable
from urllib.parse import urlencode
from urllib.request import Request

from snapshots import (
    REQUEST_TIMEOUT_SECONDS, SNAPSHOT_DESCRIPTION, Field, Instance, Provider, Snapshot, SnapshotError,
    SnapshotUnavailable, request_json, urlopen,
)


TOKEN_URL = "https://auth.contabo.com/auth/realms/contabo/protocol/openid-connect/token"
API_URL = "https://api.contabo.com"
CREATE_TIMEOUT_SECONDS = 300
PAGE_SIZE = 100
MAX_PAGES = 20


class ContaboProvider(Provider):
    key = "contabo"
    title = "Contabo"
    console_url = "https://my.contabo.com/account/security"
    help = (
        "Die Werte stehen im Contabo-Panel unter Mein Konto, rechte Spalte „API“. "
        "Contabo meldet für Snapshots keinen Status; „fertig“ heißt hier, dass Contabo ihn auflistet."
    )
    # Labels and order follow the Contabo panel.
    fields = (
        Field("username", "Benutzername", "Panel: API → Benutzername (E-Mail-Adresse)"),
        Field("client_id", "Kunden-ID", "Panel: API → Kunden-ID, beginnt mit INT-"),
        Field("client_secret", "Client-Secret", "Panel: API → Client-Secret", secret=True),
        Field(
            "password", "Passwort des API-Benutzers",
            "Wird im Panel nicht angezeigt; laut Contabo-Doku das API-Passwort zu diesem Benutzernamen", secret=True,
        ),
    )

    def __init__(self, values: dict[str, str], opener: Callable[[Request, int], Any] = urlopen):
        self._form = {
            "grant_type": "password", "client_id": values["client_id"], "client_secret": values["client_secret"],
            "username": values["username"], "password": values["password"],
        }
        self._opener = opener
        self._token = ""
        self._token_expires = 0.0

    def _access_token(self) -> str:
        if not self._token or time.monotonic() >= self._token_expires:
            payload = request_json(
                self._opener,
                Request(TOKEN_URL, data=urlencode(self._form).encode("ascii"), method="POST"),
                "Anmeldung bei Contabo",
            )
            self._token = str(payload.get("access_token") or "")
            if not self._token:
                raise SnapshotError("Anmeldung bei Contabo: kein Token erhalten")
            self._token_expires = time.monotonic() + max(0, int(payload.get("expires_in") or 60) - 30)
        return self._token

    def _call(
        self, method: str, path: str, label: str, body: dict[str, Any] | None = None,
        timeout: int = REQUEST_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {self._access_token()}",
            "Accept": "application/json",
            "x-request-id": str(uuid.uuid4()),
        }
        data = None
        # Contabo refuses a JSON content type without a body.
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        request = Request(API_URL + path, data=data, headers=headers, method=method)
        return request_json(self._opener, request, label, timeout)

    def _list(self, path: str, label: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for page in range(1, MAX_PAGES + 1):
            payload = self._call("GET", f"{path}?page={page}&size={PAGE_SIZE}", label)
            data = payload.get("data")
            # An answer without the list must never pass for "nothing there".
            if not isinstance(data, list):
                raise SnapshotUnavailable(f"{label}: Antwort enthält keine Liste")
            items.extend(item for item in data if isinstance(item, dict))
            if page >= int((payload.get("_pagination") or {}).get("totalPages") or 1):
                return items
        raise SnapshotError(f"{label}: zu viele Seiten")

    @staticmethod
    def _snapshot_path(instance_id: str) -> str:
        if not re.fullmatch(r"\d{1,20}", instance_id):
            raise SnapshotError("Ungültige Contabo-Instanz-ID")
        return f"/v1/compute/instances/{instance_id}/snapshots"

    def instances(self) -> list[Instance]:
        found = []
        for item in self._list("/v1/compute/instances", "Instanzen lesen"):
            if not item.get("instanceId"):
                continue
            v4 = (item.get("ipConfig") or {}).get("v4") or {}
            found.append(Instance(
                id=str(item["instanceId"]),
                name=str(item.get("displayName") or item.get("name") or item["instanceId"])[:100],
                ip=str(v4.get("ip") or "")[:45],
                region=str(item.get("regionName") or item.get("region") or "")[:60],
            ))
        return found

    def snapshots(self, instance_id: str) -> list[Snapshot]:
        return [
            Snapshot(str(item.get("snapshotId") or ""), str(item.get("name") or ""), str(item.get("createdDate") or ""))
            for item in self._list(self._snapshot_path(instance_id), "Snapshots lesen")
        ]

    def create_snapshot(self, instance_id: str, name: str) -> None:
        self._call(
            "POST", self._snapshot_path(instance_id), "Snapshot anlegen",
            {"name": name, "description": SNAPSHOT_DESCRIPTION}, CREATE_TIMEOUT_SECONDS,
        )

    def delete_snapshot(self, instance_id: str, snapshot_id: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", snapshot_id):
            raise SnapshotError("Snapshot löschen: ungültige Snapshot-ID")
        try:
            self._call("DELETE", f"{self._snapshot_path(instance_id)}/{snapshot_id}", "Snapshot löschen", {})
        except SnapshotError as exc:
            if exc.status != 404:
                raise
