#!/usr/bin/env python3
"""Provider-independent rotation of server snapshots.

A provider translates four operations into the API of one hoster; this module
owns the order in which they happen. It knows no hoster, no database and no web
framework. The registered providers are listed in ``snapshot_providers``.

The rotation never deletes before the replacement exists: it creates the new
snapshot, waits until the provider reports it as finished, and only then removes
the previous one. Snapshots count as owned by RAVEN solely by their generated
name; everything else is left alone.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http.client import HTTPException
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener


REQUEST_TIMEOUT_SECONDS = 60
MAX_RESPONSE_BYTES = 4 * 1024 * 1024

# Not every provider reports a state, so a snapshot counts as created once two
# consecutive listings contain it and neither calls it unfinished.
POLL_SECONDS = 15
CONFIRMATIONS = 2
CREATE_WAIT_SECONDS = 1800
DELETE_WAIT_SECONDS = 900

# Letters, digits and dashes, 21 characters: accepted by every provider so far.
SNAPSHOT_NAME_RE = re.compile(r"raven-\d{8}-\d{6}")
SNAPSHOT_DESCRIPTION = "Automatisch von RAVEN erstellt und rotiert"


class SnapshotError(RuntimeError):
    """The provider refused a request or answered in an unexpected way."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class SnapshotUnavailable(SnapshotError):
    """The outcome of a request is unknown: no answer, or a server error."""


class RotationStopped(RuntimeError):
    """The portal is shutting down."""


@dataclass(frozen=True)
class Field:
    """One value the operator has to enter for an account of a provider."""

    key: str
    label: str
    hint: str = ""
    secret: bool = False


@dataclass(frozen=True)
class Instance:
    id: str
    name: str
    ip: str = ""
    region: str = ""

    @property
    def label(self) -> str:
        return " · ".join(part for part in (self.name, self.ip, self.region) if part)


@dataclass(frozen=True)
class Snapshot:
    id: str
    name: str
    created: str = ""
    # Providers that report a state set this to False while they are still writing.
    ready: bool = True


class Provider:
    """The API of one hoster; subclass it and register it in ``snapshot_providers``.

    Every method raises SnapshotUnavailable when the outcome is unknown and
    SnapshotError when the provider refused.
    """

    key = ""
    title = ""
    console_url = ""
    help = ""
    fields: tuple[Field, ...] = ()

    def __init__(self, values: dict[str, str]):
        raise NotImplementedError

    def instances(self) -> list[Instance]:
        raise NotImplementedError

    def snapshots(self, instance_id: str) -> list[Snapshot]:
        """Return the snapshots of this instance only, never those of another one."""
        raise NotImplementedError

    def create_snapshot(self, instance_id: str, name: str) -> None:
        raise NotImplementedError

    def delete_snapshot(self, instance_id: str, snapshot_id: str) -> None:
        """Delete one snapshot; one that is already gone counts as deleted."""
        raise NotImplementedError


class _NoRedirects(HTTPRedirectHandler):
    """Keep credentials on the host they were meant for."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


def urlopen(request: Request, timeout: int) -> Any:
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


def request_json(
    opener: Callable[[Request, int], Any], request: Request, label: str, timeout: int = REQUEST_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Send a request and tell a refusal apart from an unknown outcome."""
    try:
        with opener(request, timeout) as response:
            body = response.read(MAX_RESPONSE_BYTES)
    except HTTPError as exc:
        with exc:
            detail = _error_detail(exc.read(64 * 1024))
        kind = SnapshotUnavailable if exc.code >= 500 else SnapshotError
        raise kind(f"{label}: HTTP {exc.code}{' – ' + detail if detail else ''}", exc.code) from exc
    except (URLError, OSError, HTTPException) as exc:
        raise SnapshotUnavailable(f"{label}: keine Antwort ({getattr(exc, 'reason', exc)})") from exc
    if not body:
        return {}
    try:
        payload = json.loads(body)
    except ValueError as exc:
        raise SnapshotUnavailable(f"{label}: Antwort ist kein JSON") from exc
    if not isinstance(payload, dict):
        raise SnapshotUnavailable(f"{label}: unerwartete Antwort")
    return payload


def snapshot_name(now: datetime) -> str:
    return now.astimezone(timezone.utc).strftime("raven-%Y%m%d-%H%M%S")


def owned(snapshots: list[Snapshot]) -> list[Snapshot]:
    """Return the snapshots RAVEN created, oldest first."""
    return sorted(
        (item for item in snapshots if SNAPSHOT_NAME_RE.fullmatch(item.name)), key=lambda item: item.name
    )


def describe(snapshots: list[Snapshot]) -> str:
    return ", ".join(f"{item.name or item.id} ({item.created or 'ohne Datum'})" for item in snapshots) or "keine"


def rotate(
    provider: Provider, instance_id: str, *,
    log: Callable[[str], None], wait: Callable[[float], None],
    now: datetime | None = None, clock: Callable[[], float] = time.monotonic,
) -> str:
    """Create a snapshot, then remove the previous one; return a summary.

    ``wait`` pauses between two listings and raises RotationStopped when the
    portal shuts down.
    """

    def listing() -> list[Snapshot] | None:
        """Tolerate a hiccup while polling; the deadline ends a real outage."""
        try:
            return provider.snapshots(instance_id)
        except SnapshotError as exc:
            if not isinstance(exc, SnapshotUnavailable) and exc.status != 429:
                raise
            log(f"Liste nicht lesbar, neuer Versuch folgt: {exc}")
            return None

    def remove(snapshots: list[Snapshot]) -> None:
        for item in snapshots:
            log(f"Lösche {item.name} ({item.id})")
            try:
                provider.delete_snapshot(instance_id, item.id)
            except SnapshotUnavailable as exc:
                log(f"Löschen ohne klare Antwort, das Ergebnis wird geprüft: {exc}")
        names = {item.name for item in snapshots}
        deadline = clock() + DELETE_WAIT_SECONDS
        while True:
            current = listing()
            if current is not None and not names & {item.name for item in current}:
                return
            if clock() >= deadline:
                raise SnapshotError("Der gelöschte Snapshot wird weiterhin gelistet: " + ", ".join(sorted(names)))
            wait(POLL_SECONDS)

    before = provider.snapshots(instance_id)
    log(f"Vorhandene Snapshots: {describe(before)}")
    previous = owned(before)
    # An earlier run may have ended between creating and deleting. Its leftover
    # would occupy the slot the new snapshot needs. Keep the newest finished one.
    if len(previous) > 1:
        log("Ein früherer Lauf wurde nicht zu Ende geführt, überzählige Snapshots werden entfernt")
        keep = next((item for item in reversed(previous) if item.ready), previous[-1])
        remove([item for item in previous if item is not keep])
        previous = [keep]

    name = snapshot_name(now or datetime.now(timezone.utc))
    log(f"Lege {name} an")
    try:
        provider.create_snapshot(instance_id, name)
    except SnapshotUnavailable as exc:
        log(f"Anlegen ohne klare Antwort, das Ergebnis wird geprüft: {exc}")
    except SnapshotError as exc:
        raise SnapshotError(
            f"{exc}. Der bisherige Snapshot bleibt erhalten. Vorhanden: {describe(before)}", exc.status
        ) from exc

    seen = 0
    deadline = clock() + CREATE_WAIT_SECONDS
    while True:
        current = listing()
        if current is not None:
            seen = seen + 1 if any(item.name == name and item.ready for item in current) else 0
            if seen >= CONFIRMATIONS:
                break
        if clock() >= deadline:
            raise SnapshotError(f"{name} wurde nicht fertig gemeldet. Der bisherige Snapshot bleibt erhalten.")
        wait(POLL_SECONDS)
    log(f"{name} ist angelegt")

    if not previous:
        return f"{name} angelegt; es gab keinen früheren RAVEN-Snapshot"
    old = previous[0].name
    try:
        remove(previous)
    except SnapshotError as exc:
        raise SnapshotError(f"{name} ist angelegt, aber {old} wurde nicht entfernt: {exc}", exc.status) from exc
    log(f"{old} ist entfernt")
    return f"{name} angelegt, {old} entfernt"
