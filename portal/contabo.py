#!/usr/bin/env python3
"""Daily snapshot rotation of Contabo instances through the Contabo API.

The portal keeps the credentials and the schedule; this module owns the API
calls and the order in which they happen. It is free of database and web
dependencies so the rotation can be tested on its own.

The rotation never deletes before the replacement exists: it creates the new
snapshot, waits until the API lists it, and only then removes the previous one.
Snapshots count as owned by RAVEN solely by their generated name; everything
else on the instance is left alone.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone
from http.client import HTTPException
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


TOKEN_URL = "https://auth.contabo.com/auth/realms/contabo/protocol/openid-connect/token"
API_URL = "https://api.contabo.com"
REQUEST_TIMEOUT_SECONDS = 60
CREATE_TIMEOUT_SECONDS = 300
PAGE_SIZE = 100
MAX_PAGES = 20
MAX_RESPONSE_BYTES = 4 * 1024 * 1024

# The API reports no state for a snapshot. It counts as created once two
# consecutive listings contain it.
POLL_SECONDS = 15
CONFIRMATIONS = 2
CREATE_WAIT_SECONDS = 1800
DELETE_WAIT_SECONDS = 900

# Contabo allows 30 characters: letters, numbers, spaces and dashes.
SNAPSHOT_NAME_RE = re.compile(r"raven-\d{8}-\d{6}")
SNAPSHOT_DESCRIPTION = "Automatisch von RAVEN erstellt und rotiert"


class ContaboError(RuntimeError):
    """The API refused a request or answered in an unexpected way."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class ContaboUnavailable(ContaboError):
    """The outcome of a request is unknown: no answer, or a server error."""


class RotationStopped(RuntimeError):
    """The portal is shutting down."""


class _NoRedirects(HTTPRedirectHandler):
    """Keep the bearer token on the host it was issued for."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def _urlopen(request: Request, timeout: int) -> Any:
    return build_opener(_NoRedirects()).open(request, timeout=timeout)


def _error_detail(body: bytes) -> str:
    try:
        payload = json.loads(body)
    except ValueError:
        return body.decode("utf-8", "replace").strip()[:300]
    if isinstance(payload, dict):
        for key in ("message", "error_description", "error"):
            value = payload.get(key)
            if value:
                return (", ".join(map(str, value)) if isinstance(value, list) else str(value))[:300]
    return ""


class ContaboClient:
    def __init__(
        self, client_id: str, client_secret: str, api_user: str, api_password: str,
        opener: Callable[[Request, int], Any] = _urlopen,
    ):
        self._form = {
            "grant_type": "password", "client_id": client_id, "client_secret": client_secret,
            "username": api_user, "password": api_password,
        }
        self._opener = opener
        self._token = ""
        self._token_expires = 0.0

    def _send(self, request: Request, label: str, timeout: int = REQUEST_TIMEOUT_SECONDS) -> dict[str, Any]:
        try:
            with self._opener(request, timeout) as response:
                body = response.read(MAX_RESPONSE_BYTES)
        except HTTPError as exc:
            with exc:
                detail = _error_detail(exc.read(64 * 1024))
            kind = ContaboUnavailable if exc.code >= 500 else ContaboError
            raise kind(f"{label}: HTTP {exc.code}{' – ' + detail if detail else ''}", exc.code) from exc
        except (URLError, OSError, HTTPException) as exc:
            reason = getattr(exc, "reason", exc)
            raise ContaboUnavailable(f"{label}: keine Antwort von Contabo ({reason})") from exc
        if not body:
            return {}
        try:
            payload = json.loads(body)
        except ValueError as exc:
            raise ContaboUnavailable(f"{label}: Antwort ist kein JSON") from exc
        if not isinstance(payload, dict):
            raise ContaboUnavailable(f"{label}: unerwartete Antwort")
        return payload

    def _access_token(self) -> str:
        if not self._token or time.monotonic() >= self._token_expires:
            payload = self._send(
                Request(TOKEN_URL, data=urlencode(self._form).encode("ascii"), method="POST"), "Anmeldung",
            )
            self._token = str(payload.get("access_token") or "")
            if not self._token:
                raise ContaboError("Anmeldung: Contabo hat kein Token geliefert")
            self._token_expires = time.monotonic() + max(0, int(payload.get("expires_in") or 60) - 30)
        return self._token

    def _call(
        self, method: str, path: str, label: str, body: dict[str, Any] | None = None,
        timeout: int = REQUEST_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        headers = {
            "Authorization": f"Bearer {self._access_token()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "x-request-id": str(uuid.uuid4()),
        }
        data = json.dumps(body).encode("utf-8") if body is not None else None
        return self._send(Request(API_URL + path, data=data, headers=headers, method=method), label, timeout)

    def _list(self, path: str, label: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for page in range(1, MAX_PAGES + 1):
            payload = self._call("GET", f"{path}?page={page}&size={PAGE_SIZE}", label)
            data = payload.get("data")
            # An answer without the list must never pass for "nothing there".
            if not isinstance(data, list):
                raise ContaboUnavailable(f"{label}: Antwort enthält keine Liste")
            items.extend(item for item in data if isinstance(item, dict))
            if page >= int((payload.get("_pagination") or {}).get("totalPages") or 1):
                return items
        raise ContaboError(f"{label}: zu viele Seiten")

    def instances(self) -> list[dict[str, Any]]:
        return self._list("/v1/compute/instances", "Instanzen lesen")

    def snapshots(self, instance_id: int) -> list[dict[str, Any]]:
        return self._list(f"/v1/compute/instances/{int(instance_id)}/snapshots", "Snapshots lesen")

    def create_snapshot(self, instance_id: int, name: str) -> None:
        self._call(
            "POST", f"/v1/compute/instances/{int(instance_id)}/snapshots", "Snapshot anlegen",
            {"name": name, "description": SNAPSHOT_DESCRIPTION}, CREATE_TIMEOUT_SECONDS,
        )

    def delete_snapshot(self, instance_id: int, snapshot_id: str) -> None:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", snapshot_id):
            raise ContaboError("Snapshot löschen: ungültige Snapshot-ID")
        try:
            self._call(
                "DELETE", f"/v1/compute/instances/{int(instance_id)}/snapshots/{snapshot_id}", "Snapshot löschen",
            )
        except ContaboError as exc:
            if exc.status != 404:
                raise


def instance_summary(instance: dict[str, Any]) -> dict[str, Any]:
    """Reduce an API instance to what the operator needs to recognise it."""
    v4 = (instance.get("ipConfig") or {}).get("v4") or {}
    return {
        "id": int(instance["instanceId"]),
        "name": str(instance.get("displayName") or instance.get("name") or instance["instanceId"])[:100],
        "ip": str(v4.get("ip") or "")[:45],
        "region": str(instance.get("regionName") or instance.get("region") or "")[:60],
    }


def snapshot_name(now: datetime) -> str:
    return now.astimezone(timezone.utc).strftime("raven-%Y%m%d-%H%M%S")


def owned(snapshots: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Return the snapshots RAVEN created, oldest first."""
    found = [item for item in snapshots if SNAPSHOT_NAME_RE.fullmatch(str(item.get("name") or ""))]
    return sorted(found, key=lambda item: str(item["name"]))


def describe(snapshots: list[dict[str, Any]]) -> str:
    return ", ".join(
        f"{item.get('name') or item.get('snapshotId')} ({item.get('createdDate') or 'ohne Datum'})"
        for item in snapshots
    ) or "keine"


def rotate(
    client: ContaboClient, instance_id: int, *,
    log: Callable[[str], None], wait: Callable[[float], None],
    now: datetime | None = None, clock: Callable[[], float] = time.monotonic,
) -> str:
    """Create a snapshot, then remove the previous one; return a summary.

    ``wait`` pauses between two listings and raises RotationStopped when the
    portal shuts down.
    """

    def listing() -> list[dict[str, Any]] | None:
        """Tolerate a hiccup while polling; the deadline ends a real outage."""
        try:
            return client.snapshots(instance_id)
        except ContaboError as exc:
            if not isinstance(exc, ContaboUnavailable) and exc.status != 429:
                raise
            log(f"Liste nicht lesbar, neuer Versuch folgt: {exc}")
            return None

    def remove(snapshots: list[dict[str, Any]]) -> None:
        for item in snapshots:
            log(f"Lösche {item['name']} ({item.get('snapshotId')})")
            try:
                client.delete_snapshot(instance_id, str(item.get("snapshotId") or ""))
            except ContaboUnavailable as exc:
                log(f"Löschen ohne klare Antwort, das Ergebnis wird geprüft: {exc}")
        names = {str(item["name"]) for item in snapshots}
        deadline = clock() + DELETE_WAIT_SECONDS
        while True:
            current = listing()
            if current is not None and not names & {str(item.get("name")) for item in current}:
                return
            if clock() >= deadline:
                raise ContaboError("Contabo listet den gelöschten Snapshot weiterhin: " + ", ".join(sorted(names)))
            wait(POLL_SECONDS)

    before = client.snapshots(instance_id)
    log(f"Vorhandene Snapshots: {describe(before)}")
    previous = owned(before)
    # An earlier run may have ended between creating and deleting. Its leftover
    # would occupy the slot the new snapshot needs; the newest one stays.
    if len(previous) > 1:
        log("Ein früherer Lauf wurde nicht zu Ende geführt, überzählige Snapshots werden entfernt")
        remove(previous[:-1])
        previous = previous[-1:]

    name = snapshot_name(now or datetime.now(timezone.utc))
    log(f"Lege {name} an")
    try:
        client.create_snapshot(instance_id, name)
    except ContaboUnavailable as exc:
        log(f"Anlegen ohne klare Antwort, das Ergebnis wird geprüft: {exc}")
    except ContaboError as exc:
        raise ContaboError(
            f"{exc}. Der bisherige Snapshot bleibt erhalten. Vorhanden: {describe(before)}", exc.status
        ) from exc

    seen = 0
    deadline = clock() + CREATE_WAIT_SECONDS
    while True:
        current = listing()
        if current is not None:
            seen = seen + 1 if any(str(item.get("name")) == name for item in current) else 0
            if seen >= CONFIRMATIONS:
                break
        if clock() >= deadline:
            raise ContaboError(
                f"{name} erscheint nicht in der Snapshot-Liste. Der bisherige Snapshot bleibt erhalten."
            )
        wait(POLL_SECONDS)
    log(f"{name} ist angelegt")

    if not previous:
        return f"{name} angelegt; es gab keinen früheren RAVEN-Snapshot"
    old = str(previous[0]["name"])
    try:
        remove(previous)
    except ContaboError as exc:
        raise ContaboError(f"{name} ist angelegt, aber {old} wurde nicht entfernt: {exc}", exc.status) from exc
    log(f"{old} ist entfernt")
    return f"{name} angelegt, {old} entfernt"
