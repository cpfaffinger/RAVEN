"""Access tickets: an agent writes one backup straight to a storage target, and can do nothing else there.

The agent makes a key pair for the run and sends the public half. RAVEN enters
it at the target, tied to the receiver (``receive.py``), to one run folder and
to a time. At the end RAVEN takes the key back, compares what arrived with the
manifest and writes the marker that makes the run count. The source server never
holds a login to the target, and it cannot reach the backups of any other.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import shlex
import sqlite3
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Collection

from core import now_iso, parsed_timestamp
from storage import StorageError, StorageStopped
from storage_adapters import adapter_of, connect, target_values
from storage_rclone import SftpAdapter


LIFETIME_HOURS = 24
MARKER = ".backup-ok"
PARTIAL = ".partial"
INDEX_SUFFIX = ".index.zst"
MANIFEST = "manifest.json"
MANIFEST_LIMIT = 32 * 1024 * 1024
KEY_RE = re.compile(r"^ssh-ed25519 [A-Za-z0-9+/]{68}$")
RECEIVER = Path(__file__).with_name("receive.py")
TARGET_SIDE = Path(__file__).with_name("target_side.py")
REMOTE_TIMEOUT = 120


class Incomplete(StorageError):
    """A run at a target that lacks something; the text says what."""


def public_key(value: str) -> str:
    """Return the key an agent sent without its comment; nothing else may end up in the file of the target."""
    key = " ".join(value.split()[:2])
    if "\n" in value.strip() or not KEY_RE.fullmatch(key):
        raise ValueError("Der öffentliche Schlüssel ist ungültig")
    return key


def fingerprint(key: str) -> str:
    digest = hashlib.sha256(base64.b64decode(key.split()[1])).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def capable(target: sqlite3.Row) -> bool:
    """Tell whether this kind of target can take a ticket at all."""
    try:
        return issubclass(adapter_of(target), SftpAdapter)
    except StorageError:
        return False


def obstacle(target: sqlite3.Row) -> str:
    """Say why an agent cannot write to a target right now, or ''."""
    if not capable(target):
        return "Diese Art von Ziel nimmt nur Backups über den RAVEN-Server an"
    if target["paused"]:
        return "Das Ziel ist angehalten"
    if target["direct_status"] != "ok":
        return target["direct_note"] or "Direktes Schreiben ist noch nicht geprüft"
    return ""


def ask(storage: SftpAdapter, action: str, **order: Any) -> None:
    """Have the target carry out an order of ``target_side``."""
    told = storage.shell(
        f"python3 -I -c {shlex.quote(TARGET_SIDE.read_text(encoding='utf-8'))}",
        stdin=json.dumps({"action": action, "folder": storage.base(), **order}), timeout=REMOTE_TIMEOUT,
    )
    understood(told)


def understood(told: str) -> None:
    """Raise what ``target_side`` answered unless it did what it was told."""
    try:
        answer = json.loads(told.strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        raise StorageError("Das Ziel hat auf das Zugangsticket nicht verständlich geantwortet") from exc
    if not answer["ok"]:
        raise StorageError(str(answer["problem"])[:400])


def fresh(hours: float = LIFETIME_HOURS) -> tuple[str, datetime]:
    """Make up a ticket and say when it ends; it is good for nothing until a target knows it."""
    return secrets.token_hex(16), datetime.now(timezone.utc) + timedelta(hours=hours)


def grant(storage: SftpAdapter, ticket: str, expires: datetime, run: str, key: str, room: int | None) -> None:
    """Let a key write into one run folder."""
    ask(storage, "grant", ticket=ticket, run=run, room=room, expires=int(expires.timestamp()), marker=MARKER,
        public_key=public_key(key), receiver=RECEIVER.read_text(encoding="utf-8"))


def withdraw(storage: SftpAdapter, tickets: Collection[str], runs: Collection[str] = ()) -> None:
    """Take tickets back; run folders nothing arrived in go with them."""
    ask(storage, "withdraw", tickets=sorted(tickets), runs=sorted(runs))


def access(target: sqlite3.Row) -> dict[str, Any]:
    """Return what an agent needs besides its key to reach a target."""
    values = target_values(target)
    return {
        "host": values["host"], "port": int(values["port"]), "user": values["username"], "host_keys": str(target["pin"]),
    }


def manifest_of(storage: Any, path: str, run_id: str, files: dict[str, int]) -> tuple[str, dict[str, Any]]:
    """Return the manifest of a run if everything it names arrived in full; raise Incomplete otherwise."""
    if not 0 < files.get(MANIFEST, 0) <= MANIFEST_LIMIT:
        raise Incomplete("Der Lauf hat kein Manifest")
    text = storage.read_file(f"{path}/{MANIFEST}" if path else MANIFEST)
    try:
        manifest = json.loads(text)
        named = dict(manifest["files"])
        if manifest["status"] != "ok" or manifest["run_id"] != run_id:
            raise ValueError
        for name, size in named.items():
            name.encode("utf-8")
            if type(size) is not int or size < 0 or name.endswith(PARTIAL):
                raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise Incomplete("Das Manifest des Laufs ist ungültig") from exc
    there = {
        name: size for name, size in files.items() if name not in (MANIFEST, MARKER)
        # The list of an archive is an aid only. The agent leaves it out if it got no answer about it.
        and not (name.endswith(INDEX_SUFFIX) and name not in named and name.removesuffix(INDEX_SUFFIX) in named)
    }
    if there != named:
        wrong = sorted(name for name in there.keys() | named.keys() if there.get(name) != named.get(name))
        raise Incomplete(f"{len(wrong)} Dateien stimmen nicht mit dem Manifest überein, zuerst {wrong[0]}")
    return text, manifest


# The list of tickets


def enter(
    connection: sqlite3.Connection, ticket: str, target_id: int | None, client_id: int, kind: str, slug: str, run_id: str,
    path: str, key: str, expires: datetime, order_id: int | None = None,
) -> None:
    connection.execute(
        f"INSERT INTO storage_tickets(id,target_id,client_id,{order_column(kind)},kind,slug,run_id,path,"
        "fingerprint,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (ticket, target_id, client_id, order_id, kind, slug, run_id, path, fingerprint(public_key(key)),
         now_iso(), expires.isoformat()),
    )


def order_column(kind: str) -> str:
    return "application_run_id" if kind == "application" else "command_id"


def given(connection: sqlite3.Connection, kind: str, order_id: int, *, home: bool = False) -> sqlite3.Row | None:
    """Return the ticket an order had already; it gets one for its target and one for this host, and no more."""
    return connection.execute(
        f"SELECT * FROM storage_tickets WHERE {order_column(kind)}=? AND (target_id IS NULL)=?", (order_id, home)).fetchone()


def finished(manifest: dict[str, Any]) -> str:
    """Return when a backup was finished, by the clock of its server but never in the future."""
    now = datetime.now(timezone.utc)
    told = parsed_timestamp(manifest.get("finished_at"))
    return min(now, told.astimezone(timezone.utc)).isoformat() if told else now.isoformat()


def close(
    connection: sqlite3.Connection, ticket: str, outcome: str, message: str = "", completed_at: str | None = None,
) -> None:
    connection.execute(
        "UPDATE storage_tickets SET outcome=?,message=?,closed_at=?,completed_at=? WHERE id=?",
        (outcome, message[:500], now_iso(), completed_at, ticket),
    )


# Proving that a target can do it


def key_pair() -> tuple[str, str]:
    """Make a key for a trial; return the private and the public half."""
    with tempfile.TemporaryDirectory(prefix="raven-ticket-") as private:
        subprocess.run(
            ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", f"{private}/key"],
            check=True, capture_output=True, timeout=30,
        )
        return Path(private, "key").read_text(encoding="ascii"), Path(private, "key.pub").read_text(encoding="ascii")


def probe_data() -> bytes:
    return subprocess.run(["/usr/bin/zstd", "-qc"], input=secrets.token_bytes(4096), capture_output=True,
                          check=True, timeout=30).stdout


def check(target: sqlite3.Row) -> None:
    """Write with a real ticket, try what it must not allow, take it back and see that it is gone."""
    if not capable(target):
        raise StorageError("Diese Art von Ziel nimmt nur Backups über den RAVEN-Server an")
    folder = f"raven-test-{secrets.token_hex(8)}"
    run = f"{folder}/run"
    key, public = key_pair()
    content = probe_data()
    with connect(target) as storage:
        # A server that reads no authorized_keys2 refuses the key, and the check ends here.
        ticket, expires = fresh(hours=0.25)
        try:
            grant(storage, ticket, expires, run, public, None)
            agent = SftpAdapter({**storage.values, "login": "key", "private_key": key}, pin=storage.pin)
            with agent:
                try:
                    told = agent.shell("put probe/data.zst", stdin=content, timeout=REMOTE_TIMEOUT).split()
                except StorageStopped:
                    raise
                except StorageError as exc:
                    raise StorageError(f"Ein Zugangsticket wird dort nicht angenommen: {exc}") from exc
                if told != ["stored", hashlib.sha256(content).hexdigest(), str(len(content))]:
                    raise StorageError("Der Empfänger am Ziel hat nicht richtig geantwortet")
                for command in ("id", "put ../outside.zst", f"put {MARKER} 1", "remove ../run"):
                    if allowed(agent, command, content):
                        raise StorageError("Ein Zugangsticket erlaubt dort mehr, als es darf")
                if storage.list_files(folder) != {"run/probe/data.zst": len(content)}:
                    raise StorageError("Am Ziel liegt etwas anderes, als geschrieben wurde")
                withdraw(storage, [ticket])
                # Trying the key once more would be a failed login, and a few of those get this host banned there.
                left = storage.shell(
                    f"grep -ls -- {ticket} ~/.ssh/authorized_keys2; ls -d -- "
                    f"{shlex.quote(storage.base())}/.raven/tickets/{ticket} 2>/dev/null; true")
                if left.strip():
                    raise StorageError("Ein Zugangsticket lässt sich dort nicht entziehen")
        finally:
            withdraw(storage, [ticket])
            storage.delete_folder(folder)


def allowed(agent: SftpAdapter, command: str, content: bytes = b"") -> bool:
    try:
        agent.shell(command, stdin=content, timeout=REMOTE_TIMEOUT)
        return True
    except StorageStopped:
        raise
    except StorageError:
        return False
