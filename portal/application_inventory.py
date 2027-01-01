"""The inventory of application backups: what exists where, moving it on and letting it expire.

This host takes every backup first. If the application has a storage target,
the finished backup is moved there, and only a copy whose files and sizes were
compared lets the local one go. Further targets get copies of what lies at that
main place. The inventory is a cache of what is really
there: this host and every target are read again and again, so a backup that
vanished, or one that was there before, shows up by itself.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator

import applications
import copies as server_copies
import tickets

from core import HOME_ROOT, LOG, db, format_size, now_iso, parsed_timestamp
from storage import (
    StorageAdapter, StorageError, StorageStopped, check_arrival, fetch_folder, remove_folder, store_folder,
)
from storage_adapters import adapter_of, connect


INCOMPLETE_HOURS = 48
RUNS_KEPT = 1000
HOUSEKEEPING_SECONDS = 3600
# One reader at a time; the checker and the worker both refresh the local part.
LOCAL_LOCK = threading.Lock()
# Walking a folder holds one open file per level; nothing the agent writes comes near this.
DEEPEST_FOLDER = 200
# No application can have this name. On the disk of the backups, which has the room for one more.
STAGING = ".transfer"
STAGING_RESERVE = 1024 ** 3

# The targets an application needs: as main place, for copies, or because something of it lies there.
TARGETS_IN_USE = (
    "SELECT target_id FROM application_policies WHERE target_id IS NOT NULL "
    "UNION SELECT target_id FROM application_policy_copies "
    "UNION SELECT target_override FROM applications WHERE target_override>0 "
    "UNION SELECT target_id FROM backup_policy_copies "
    "UNION SELECT target_id FROM backups WHERE target_id IS NOT NULL"
)
# Measuring the copies of servers takes a target a while, and the worker of the copies does it after every job.
COPIED_USAGE_HOURS = 7 * 24

STATE_LABELS = {
    "stored": "Vollständig", "incomplete": "Unvollständig", "missing": "Nicht mehr vorhanden",
    "deleting": "Wird gelöscht",
}


def readable(exc: BaseException) -> str:
    """Return an error as text SQLite takes; a file name in it need not be valid UTF-8."""
    return str(exc).encode("utf-8", "replace").decode("utf-8")[:500]


def place(slug: str, run_id: str = "") -> str:
    """Return where the backups of an application lie at every target, the same as on this host.

    The store of its own keeps them apart from the accounts of the servers,
    which the copies of the servers bring there.
    """
    return "/".join(part for part in (applications.APPLICATION_STORE, slug, run_id) if part)


def settle_layout(storage: StorageAdapter, target_id: int) -> None:
    """Move what a former release put directly into the folder of a target to its place.

    Before that is done nothing else may happen there: backups would seem to be
    missing. An interrupted move goes on with what is still at the old place.
    """
    with db() as connection:
        if connection.execute("SELECT app_layout FROM storage_targets WHERE id=?", (target_id,)).fetchone()[0]:
            return
    with db() as connection:
        known = {row["slug"] for row in connection.execute(
            "SELECT slug FROM applications UNION SELECT slug FROM backups WHERE kind='application'")}
        servers = {row["username"] for row in connection.execute("SELECT username FROM clients")}
    runs = set()
    for path in storage.list_files():
        slug, _, rest = path.partition("/")
        run_id, _, name = rest.partition("/")
        # The copies of the servers look just the same and lie at the right place already.
        if slug in servers or (slug.startswith(server_copies.account_prefix()) and slug not in known):
            continue
        if name and applications.SLUG_RE.fullmatch(slug) and applications.RUN_RE.fullmatch(run_id):
            runs.add((slug, run_id))
    for slug, run_id in sorted(runs):
        storage.move_folder(f"{slug}/{run_id}", place(slug, run_id))
    with db() as connection:
        connection.execute("UPDATE storage_targets SET app_layout=1 WHERE id=?", (target_id,))
    LOG.info("Speicherziel %s: %d Applikations-Backups liegen jetzt unter %s", target_id, len(runs), place(""))


@contextmanager
def opened(target: sqlite3.Row) -> Iterator[StorageAdapter]:
    """Connect to a target with every backup at its place."""
    with connect(target, applications.APPLICATION_STOP) as storage:
        settle_layout(storage, int(target["id"]))
        yield storage


def record(
    connection: sqlite3.Connection, slug: str, run_id: str, target_id: int | None, state: str, *,
    completed_at: str | None = None, size: int | None = None, files: int | None = None, note: str = "",
) -> None:
    """Enter what was seen of a backup; what is not known any more keeps its last value."""
    connection.execute(
        "INSERT INTO backups(slug,run_id,target_id,state,completed_at,size_bytes,file_count,first_seen_at,"
        "seen_at,note) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(kind,slug,run_id,COALESCE(target_id,0)) DO UPDATE SET "
        "state=excluded.state,completed_at=COALESCE(excluded.completed_at,completed_at),"
        "size_bytes=COALESCE(excluded.size_bytes,size_bytes),file_count=COALESCE(excluded.file_count,file_count),"
        "seen_at=excluded.seen_at,note=excluded.note",
        (slug, run_id, target_id, state, completed_at, size, files, now_iso(), now_iso(), note[:500]),
    )


def local_files(slug: str, run_id: str) -> dict[str, int]:
    """List the regular files of a local backup with their sizes, never following a link."""
    root = applications.application_directory(slug) / run_id
    found: dict[str, int] = {}

    def failed(exc: OSError) -> None:
        raise exc

    for directory, _folders, names, descriptor in os.fwalk(root, follow_symlinks=False, onerror=failed):
        if os.path.relpath(directory, root).count("/") >= DEEPEST_FOLDER:
            raise OSError(f"Backup {slug}/{run_id} ist tiefer verschachtelt als {DEEPEST_FOLDER} Ordner")
        for name in names:
            details = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if applications.statlib.S_ISREG(details.st_mode):
                found[os.path.relpath(os.path.join(directory, name), root)] = details.st_size
    return found


def index_local(slug: str) -> None:
    """Bring the inventory of this host in line with its disk."""
    with LOCAL_LOCK:
        with db() as connection:
            known = {row["run_id"]: row for row in connection.execute(
                "SELECT * FROM backups WHERE kind='application' AND slug=? AND target_id IS NULL", (slug,)
            ).fetchall()}
        present = applications.stored_runs(slug)
        seen: list[tuple[str, dict[str, Any]]] = []
        for run_id in present:
            if run_id in known and known[run_id]["state"] == "deleting":
                # Whatever is left of it, its deletion has begun and gets finished.
                continue
            marker = applications.read_marker(slug, run_id)
            entry: dict[str, Any] = {"state": "stored" if marker else "incomplete"}
            if marker:
                entry["completed_at"] = datetime.fromtimestamp(marker["completed_at"], timezone.utc).isoformat()
            before = known.get(run_id)
            if not marker or not before or before["state"] != "stored" or before["size_bytes"] is None:
                try:
                    files = local_files(slug, run_id)
                except FileNotFoundError:
                    continue
                entry.update(size=sum(files.values()), files=len(files))
            seen.append((run_id, entry))
        with db() as connection:
            for run_id, entry in seen:
                record(connection, slug, run_id, None, **entry)
            # A local backup that is gone was moved or expired; there is nothing to show for it.
            for run_id in set(known) - set(present):
                connection.execute(
                    "DELETE FROM backups WHERE kind='application' AND slug=? AND run_id=? AND target_id IS NULL", (slug, run_id)
                )


def local_slugs() -> list[str]:
    """Name every application with a folder on this host, removed ones included."""
    try:
        return sorted(
            entry.name for entry in os.scandir(HOME_ROOT / applications.APPLICATION_STORE)
            if applications.SLUG_RE.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False)
        )
    except FileNotFoundError:
        return []


def marker_time(storage: StorageAdapter, slug: str, run_id: str) -> str | None:
    """Read from a marker on a target when its backup was finished; None if it signs nothing off."""
    try:
        payload = json.loads(storage.read_file(f"{place(slug, run_id)}/{applications.MARKER}"))
    except ValueError:
        return None
    if not isinstance(payload, dict) or payload.get("status") != "ok" or payload.get("run_id") != run_id:
        return None
    finished = parsed_timestamp(payload.get("finished_at"))
    return min(finished, datetime.now(timezone.utc)).astimezone(timezone.utc).isoformat() if finished else None


def load_target(target_id: int) -> sqlite3.Row | None:
    with db() as connection:
        return connection.execute("SELECT * FROM storage_targets WHERE id=?", (target_id,)).fetchone()


def reindex_target(target: sqlite3.Row) -> bool:
    """Read a target and bring its part of the inventory in line; return whether that worked.

    An unreachable target changes nothing in the inventory: not seeing a backup
    is only news if the target answered.
    """
    target_id, began = int(target["id"]), now_iso()
    try:
        with opened(target) as storage:
            runs: dict[tuple[str, str], dict[str, int]] = {}
            for path, size in storage.list_files(place("")).items():
                slug, _, rest = path.partition("/")
                run_id, _, name = rest.partition("/")
                if name and applications.SLUG_RE.fullmatch(slug) and applications.RUN_RE.fullmatch(run_id):
                    runs.setdefault((slug, run_id), {})[name] = size
            with db() as connection:
                known = {(row["slug"], row["run_id"]): row for row in connection.execute(
                    "SELECT * FROM backups WHERE kind='application' AND target_id=?", (target_id,)
                ).fetchall()}
                # An agent is writing these, or was when the list was made; closing the ticket enters them.
                writing = {(row["slug"], row["run_id"]) for row in connection.execute(
                    "SELECT slug,run_id FROM storage_tickets WHERE kind='application' AND target_id=? "
                    "AND (closed_at IS NULL OR closed_at>=?)", (target_id, began)).fetchall()}
            seen: list[tuple[str, str, dict[str, Any]]] = []
            for (slug, run_id), files in runs.items():
                before = known.get((slug, run_id))
                if (before and before["state"] == "deleting") or (slug, run_id) in writing:
                    continue
                entry: dict[str, Any] = {"state": "stored", "size": sum(files.values()), "files": len(files)}
                if applications.MARKER not in files:
                    entry.update(state="incomplete", note="Abschlussmarkierung fehlt")
                elif not before or not before["completed_at"]:
                    entry["completed_at"] = marker_time(storage, slug, run_id)
                    if not entry["completed_at"]:
                        entry.update(state="incomplete", note="Abschlussmarkierung ist ungültig")
                elif before["size_bytes"] is not None and (
                    entry["files"] < before["file_count"] or entry["size"] < before["size_bytes"]
                ):
                    entry.update(
                        state="incomplete", size=None, files=None,
                        note=f"Nur noch {entry['files']} von {before['file_count']} Dateien, "
                             f"{format_size(entry['size'])} von {format_size(before['size_bytes'])}",
                    )
                seen.append((slug, run_id, entry))
            measure_space(storage, target_id)
            used = storage.usage() if usage_due(target) else None
            method = storage.transfer_method()
    except StorageStopped:
        return False
    except Exception as exc:
        LOG.warning("Speicherziel %s nicht indiziert: %s", target["name"], exc)
        finish_index(target_id, "error", readable(exc))
        return False
    with db() as connection:
        for slug, run_id, entry in seen:
            record(connection, slug, run_id, target_id, **entry)
        for (slug, run_id), before in known.items():
            if (slug, run_id) in runs or (slug, run_id) in writing:
                continue
            if before["state"] == "deleting":
                connection.execute("DELETE FROM backups WHERE id=?", (before["id"],))
            else:
                connection.execute(
                    "UPDATE backups SET state='missing',note='Am Ziel nicht mehr gefunden' WHERE id=?",
                    (before["id"],),
                )
        connection.execute(
            "UPDATE storage_targets SET transfer_method=?,used_bytes=COALESCE(?,used_bytes),"
            "used_checked_at=CASE WHEN ? IS NULL THEN used_checked_at ELSE ? END WHERE id=?",
            (method, used, used, now_iso(), target_id),
        )
    try:
        servers = server_copies.index_target(target)
    except Exception as exc:
        LOG.warning("Server-Backups am Speicherziel %s nicht gelesen: %s", target["name"], exc)
        finish_index(target_id, "error", f"Server-Backups nicht gelesen: {readable(exc)}")
        # What the applications have there is up to date all the same.
        return True
    complete = sum(entry["state"] == "stored" for _slug, _run_id, entry in seen)
    missing = sum(key not in runs and row["state"] != "deleting" for key, row in known.items())
    finish_index(target_id, "ok", f"{complete + (servers or 0)} vollständige Backups"
                 + (f", {len(seen) - complete} unvollständig" if len(seen) > complete else "")
                 + (f", {missing} fehlen" if missing else ""))
    return True


def usage_due(target: sqlite3.Row) -> bool:
    """Tell whether a re-index has to measure a target or the copies of servers do so anyway."""
    with db() as connection:
        copied = connection.execute(
            "SELECT 1 FROM backup_policy_copies c JOIN storage_targets t ON t.id=c.target_id "
            "WHERE t.id=? AND t.paused=0", (target["id"],)).fetchone()
    measured = parsed_timestamp(target["used_checked_at"])
    return not copied or not measured or bool(target["reindex_requested"]) \
        or datetime.now(timezone.utc) - measured >= timedelta(hours=COPIED_USAGE_HOURS)


def finish_index(target_id: int, status: str, message: str) -> None:
    with db() as connection:
        connection.execute(
            "UPDATE storage_targets SET last_index_at=?,last_index_status=?,last_index_message=?,reindex_requested=0 "
            "WHERE id=?",
            (now_iso(), status, message[:500], target_id),
        )


def remove_local(slug: str, run_id: str) -> None:
    descriptor = os.open(applications.application_directory(slug), applications.DIRECTORY_FLAGS)
    try:
        # The marker goes first: what an interrupted deletion leaves is no backup.
        folder = os.open(run_id, applications.DIRECTORY_FLAGS, dir_fd=descriptor)
        try:
            os.unlink(applications.MARKER, dir_fd=folder)
        except FileNotFoundError:
            pass
        finally:
            os.close(folder)
        # Through the descriptor: the account could swap a folder for a link.
        shutil.rmtree(run_id, dir_fd=descriptor)
    except FileNotFoundError:
        pass
    finally:
        os.close(descriptor)


def seal(descriptor: int, prefix: str = "") -> dict[str, int]:
    """Take a finished backup over from the account of its server and list its files with their sizes.

    The copy to a target runs as root and opens the files by name. Until the
    folders belong to root, the account could put a link to any file of this
    host in their place. Each folder is taken over before it is read, so nothing
    can be added behind the walk; a link that is already there ends it.
    """
    if prefix.count("/") > DEEPEST_FOLDER:
        raise StorageError(f"Das Backup ist tiefer verschachtelt als {DEEPEST_FOLDER} Ordner")
    os.fchown(descriptor, os.geteuid(), os.getegid())
    os.fchmod(descriptor, 0o700)
    found: dict[str, int] = {}
    for name in os.listdir(descriptor):
        details = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
        if applications.statlib.S_ISDIR(details.st_mode):
            folder = os.open(name, applications.DIRECTORY_FLAGS, dir_fd=descriptor)
            try:
                found.update(seal(folder, f"{prefix}{name}/"))
            finally:
                os.close(folder)
        elif applications.statlib.S_ISREG(details.st_mode) and details.st_nlink == 1:
            os.chown(name, os.geteuid(), os.getegid(), dir_fd=descriptor, follow_symlinks=False)
            found[prefix + name] = details.st_size
        else:
            raise StorageError(f"Das Backup enthält einen Link oder eine Sonderdatei: {prefix}{name}")
    return found


def sealed_folder(slug: str, run_id: str) -> int:
    """Open the folder of a run without following a link and return its descriptor."""
    store = os.open(applications.application_directory(slug), applications.DIRECTORY_FLAGS)
    try:
        return os.open(run_id, applications.DIRECTORY_FLAGS, dir_fd=store)
    finally:
        os.close(store)


@contextmanager
def local_source(slug: str, run_id: str) -> Iterator[tuple[str, dict[str, int]]]:
    """Open a backup on this host for copying: its path and the files it consists of."""
    folder = sealed_folder(slug, run_id)
    try:
        # By descriptor: the account still owns the parent and could swap the folder itself.
        yield f"/proc/{os.getpid()}/fd/{folder}", seal(folder)
    finally:
        os.close(folder)


@contextmanager
def fetched_source(row: sqlite3.Row) -> Iterator[tuple[str, dict[str, int]]]:
    """Bring a backup back from its target, to be copied to another one.

    Targets do not talk to each other, so the way from one to the next leads
    over this host. The files go as soon as the copies are made.
    """
    staging = HOME_ROOT / applications.APPLICATION_STORE / STAGING
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(mode=0o700)
    try:
        needed = int(row["size_bytes"] or 0) + STAGING_RESERVE
        if shutil.disk_usage(staging).free < needed:
            raise StorageError(f"Auf dem RAVEN-Server sind für die Kopie keine {format_size(needed)} frei")
        with opened(load_target(row["target_id"])) as storage:
            listed = fetch_folder(storage, place(row["slug"], row["run_id"]), str(staging), applications.MARKER)
        if (sum(listed.values()), len(listed)) != (row["size_bytes"], row["file_count"]):
            raise StorageError("Das Backup am Hauptziel hat sich seit der Übertragung verändert")
        descriptor = os.open(staging, applications.DIRECTORY_FLAGS)
        try:
            check_arrival(seal(descriptor), listed)
        finally:
            os.close(descriptor)
        yield str(staging), listed
    finally:
        shutil.rmtree(staging, ignore_errors=True)


def transfer_state(row_id: int, status: str, error: str = "") -> None:
    with db() as connection:
        connection.execute(
            "UPDATE backups SET transfer_status=?,transfer_error=?,transfer_at=? WHERE id=?",
            (status, error[:500], now_iso(), row_id),
        )


def measure_space(storage: StorageAdapter, target_id: int) -> int | None:
    """Note how full the disk behind a target is and return its free bytes, if it tells."""
    space = storage.space()
    if not space:
        return None
    with db() as connection:
        connection.execute(
            "UPDATE storage_targets SET total_bytes=?,free_bytes=?,space_checked_at=? WHERE id=?",
            (*space, now_iso(), target_id),
        )
    return space[1]


def reserve_room(storage: StorageAdapter, target_id: int, needed: int) -> None:
    """Refuse a copy that would not fit the quota of a target or its disk."""
    free = measure_space(storage, target_id)
    target = load_target(target_id)
    used, quota = int(target["used_bytes"] or 0), target["quota_bytes"]
    if quota and used + needed > quota:
        raise StorageError(
            f"Das Kontingent von {format_size(quota)} reicht nicht: {format_size(used)} sind belegt, "
            f"{format_size(needed)} kämen dazu"
        )
    if free is not None and needed > free:
        raise StorageError(f"Am Ziel sind nur {format_size(free)} frei, gebraucht werden {format_size(needed)}")


def changed_use(target_id: int, size: int) -> None:
    """Carry a copy or a deletion into the usage until the next re-index measures it."""
    with db() as connection:
        connection.execute(
            "UPDATE storage_targets SET used_bytes=MAX(0,COALESCE(used_bytes,0)+?),"
            "free_bytes=MAX(0,free_bytes-?) WHERE id=?", (size, size, target_id),
        )


def store_at(row: sqlite3.Row, target: sqlite3.Row, source: str, expected: dict[str, int]) -> None:
    """Copy an opened backup to a target and enter it there."""
    target_id, sent = int(target["id"]), 0

    def reserve(needed: int) -> None:
        nonlocal sent
        reserve_room(storage, target_id, needed)
        sent = needed

    with opened(target) as storage:
        arrived = store_folder(
            storage, source, place(row["slug"], row["run_id"]), applications.MARKER, expected, reserve
        )
    changed_use(target_id, sent)
    with db() as connection:
        record(
            connection, row["slug"], row["run_id"], target_id, "stored", completed_at=row["completed_at"],
            size=sum(arrived.values()), files=len(arrived),
        )
    LOG.info("Applikations-Backup %s/%s liegt jetzt auf %s", row["slug"], row["run_id"], target["name"])


def store_copies(row: sqlite3.Row, targets: list[sqlite3.Row], source: str, expected: dict[str, int]) -> list[str]:
    """Copy an opened backup to further targets; return what went wrong. None of them holds up another."""
    errors = []
    for target in targets:
        try:
            store_at(row, target, source, expected)
        except StorageStopped:
            raise
        except Exception as exc:
            LOG.warning("Applikations-Backup %s/%s nicht auf %s kopiert: %s", row["slug"], row["run_id"], target["name"], exc)
            errors.append(f"Kopie nach {target['name']}: {readable(exc)}")
    return errors


def transfer(row: sqlite3.Row, target: sqlite3.Row, copies: list[sqlite3.Row]) -> None:
    """Move one finished backup to its main target and delete the local one once the copy is proven.

    The further copies are made on the way, while the files are still here. One
    that fails does not keep the backup on this host: it is made up for later,
    from the main target.
    """
    slug, run_id = str(row["slug"]), str(row["run_id"])
    transfer_state(row["id"], "running")
    try:
        with local_source(slug, run_id) as (source, expected):
            store_at(row, target, source, expected)
            store_copies(row, copies, source, expected)
        with db() as connection:
            connection.execute("UPDATE backups SET state='deleting' WHERE id=?", (row["id"],))
        remove_local(slug, run_id)
        with db() as connection:
            connection.execute("DELETE FROM backups WHERE id=?", (row["id"],))
    except StorageStopped:
        transfer_state(row["id"], "")
    except Exception as exc:
        LOG.warning("Applikations-Backup %s/%s nicht ausgelagert: %s", slug, run_id, exc)
        transfer_state(row["id"], "failed", readable(exc))


# Written by the agent itself


SETTLING: set[str] = set()
SETTLING_LOCK = threading.Lock()


class Unfinished(StorageError):
    """What an agent left at a target is no complete backup."""


def issue_ticket(application: sqlite3.Row, run: sqlite3.Row, run_id: str, key: str) -> dict[str, Any]:
    """Let the agent of an application write one run to its main target; return what it needs for that."""
    slug, target_id = str(application["slug"]), int(application["effective_target_id"])
    target = load_target(target_id)
    with opened(target) as storage:
        free = measure_space(storage, target_id)
        target = load_target(target_id)
        room = max(0, target["quota_bytes"] - (target["used_bytes"] or 0)) if target["quota_bytes"] else None
        if room == 0 or free == 0:
            raise StorageError("Am Ziel ist kein Platz mehr")
        ticket, expires = tickets.fresh()
        # Written down first: whatever happens from here on, close_tickets takes it back.
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if tickets.given(connection, int(run["id"])):
                raise StorageError("Dieser Lauf hatte bereits ein Zugangsticket")
            tickets.enter(
                connection, ticket, target_id, int(application["client_id"]), "application", slug, run_id,
                place(slug, run_id), key, expires, int(run["id"]),
            )
        tickets.grant(storage, ticket, expires, place(slug, run_id), key, room)
    return {"ticket": ticket, "expires_at": expires.isoformat(), "target": target["name"], **tickets.access(target)}


def settle(slug: str, run_id: str) -> None:
    """Take back the tickets of a run and make the backup count if everything arrived.

    Raises Unfinished if it did not, and any other StorageError if the target
    cannot be asked; then the tickets stay open and it is tried again.
    """
    with db() as connection:
        rows = connection.execute(
            "SELECT * FROM storage_tickets WHERE kind='application' AND slug=? AND run_id=? ORDER BY created_at", (slug, run_id)
        ).fetchall()
    waiting = [row for row in rows if not row["closed_at"]]
    if not waiting:
        if any(row["outcome"] == "sealed" for row in rows):
            return
        raise Unfinished(rows[-1]["message"] if rows else "Für diesen Lauf gibt es kein Zugangsticket")
    path, key = place(slug, run_id), f"{slug}/{run_id}"
    with SETTLING_LOCK:
        if key in SETTLING:
            raise StorageError("Der Lauf wird gerade abgeschlossen")
        SETTLING.add(key)
    try:
        for target_id in sorted({int(row["target_id"]) for row in waiting}):
            settle_at(load_target(target_id), slug, run_id, path, [row["id"] for row in waiting if row["target_id"] == target_id])
    finally:
        with SETTLING_LOCK:
            SETTLING.discard(key)


def settle_at(target: sqlite3.Row, slug: str, run_id: str, path: str, ids: list[str]) -> None:
    target_id = int(target["id"])
    problem = ""
    with db() as connection:
        known = connection.execute(
            "SELECT 1 FROM backups WHERE kind='application' AND slug=? AND run_id=? AND target_id=? AND state<>'incomplete'",
            (slug, run_id, target_id)).fetchone()
    with opened(target) as storage:
        # First, so that nothing changes any more while it is looked at.
        tickets.withdraw(storage, ids, [] if known else [path])
        # What RAVEN brought there itself is none of the agent's work and was compared already.
        files = {} if known else storage.list_files(path)
        if files:
            try:
                text, _manifest = tickets.manifest_of(storage, path, run_id, files)
                size = len(text.encode("utf-8"))
                # One of another size was cut off while it was written.
                if files.get(applications.MARKER) != size:
                    storage.write_file(f"{path}/{applications.MARKER}", text)
                    files[applications.MARKER] = size
            except tickets.Incomplete as exc:
                problem = readable(exc)
    with db() as connection:
        outcome = "unused" if not files else "incomplete" if problem else "sealed"
        for ticket in ids:
            tickets.close(connection, ticket, outcome, problem)
        if files:
            record(
                connection, slug, run_id, target_id, "incomplete" if problem else "stored", note=problem,
                completed_at=None if problem else now_iso(), size=sum(files.values()), files=len(files),
            )
    if files:
        changed_use(target_id, sum(files.values()))
    if outcome != "sealed":
        raise Unfinished(problem or "Am Ziel ist nichts angekommen")
    LOG.info("Applikations-Backup %s/%s liegt auf %s, direkt vom Agenten", slug, run_id, target["name"])


def close_tickets() -> None:
    """Settle every ticket whose run is over, and turn a run around whose report got lost."""
    with db() as connection:
        rows = connection.execute(
            "SELECT DISTINCT k.slug,k.run_id,k.application_run_id FROM storage_tickets k "
            "LEFT JOIN application_runs r ON r.id=k.application_run_id WHERE k.kind='application' AND k.closed_at IS NULL "
            "AND (r.id IS NULL OR r.status NOT IN ('queued','claimed','running') OR k.expires_at<?)", (now_iso(),)
        ).fetchall()
    for row in rows:
        if applications.APPLICATION_STOP.is_set():
            return
        try:
            settle(row["slug"], row["run_id"])
        except StorageStopped:
            return
        except Unfinished as exc:
            with db() as connection:
                # A run that went to this host after all leaves an unused ticket, which says nothing about it.
                connection.execute(
                    "UPDATE application_runs SET status='failure',message=? WHERE id=? AND run_id=? AND status='success' "
                    "AND (json_extract(CASE WHEN json_valid(report_json) THEN report_json ELSE '{}' END,'$.direct')=1 "
                    "OR EXISTS (SELECT 1 FROM storage_tickets k WHERE k.application_run_id=application_runs.id "
                    "AND k.outcome='incomplete'))",
                    (f"Das Backup ist am Ziel nicht vollständig: {exc}"[:2000], row["application_run_id"], row["run_id"]),
                )
            continue
        except Exception as exc:
            LOG.warning("Zugangsticket für %s/%s bleibt offen: %s", row["slug"], row["run_id"], exc)
            continue
        with db() as connection:
            connection.execute(
                "UPDATE application_runs SET status='success',finished_at=COALESCE(finished_at,?),message=? "
                "WHERE id=? AND run_id=? AND status<>'success'",
                (now_iso(), "Backup vollständig; die Abschlussmeldung des Agenten ging verloren",
                 row["application_run_id"], row["run_id"]),
            )


def stored_backups(slug: str) -> list[sqlite3.Row]:
    with db() as connection:
        return connection.execute(
            "SELECT * FROM backups WHERE kind='application' AND slug=? AND state='stored' ORDER BY run_id", (slug,)
        ).fetchall()


def move_finished(application: sqlite3.Row) -> None:
    """Move every finished local backup of an application to its main target."""
    if not application["effective_target_id"]:
        return
    target = load_target(application["effective_target_id"])
    if target["paused"]:
        return
    with db() as connection:
        # Any other rhythm or retention than that of the main place is up to copy_onward.
        copies = [row for row in applications.copy_targets(
            connection, application["policy_id"], application["effective_target_id"]
        ) if not row["paused"] and not row["every_hours"] and row["keep"] == "same"]
        # Their agents may still be at work, and the ticket has to be closed before anything else gets there.
        open_runs = {row["run_id"] for row in connection.execute(
            "SELECT run_id FROM storage_tickets WHERE kind='application' AND slug=? AND closed_at IS NULL",
            (application["slug"],))}
    for row in stored_backups(application["slug"]):
        if applications.APPLICATION_STOP.is_set():
            return
        if row["target_id"] is None and row["run_id"] not in open_runs:
            transfer(row, target, copies)


def copy_onward(application: sqlite3.Row) -> None:
    """Give every further target the backups it does not have yet, from the place they lie at.

    That is the main place, or the former one for backups made before it was
    changed. What is about to expire is not copied any more.
    """
    slug, main_id = str(application["slug"]), application["effective_target_id"]
    with db() as connection:
        copies = [
            row for row in applications.copy_targets(connection, application["policy_id"], main_id) if not row["paused"]]
    rows = stored_backups(slug)
    # These still wait for their way to the main target, which comes first.
    moving = {row["run_id"] for row in rows if row["target_id"] is None} if main_id else set()
    now = datetime.now(timezone.utc)
    expired = {row["run_id"] for row in outlived(application, rows, now)} if application["cleanup_enabled"] else set()
    with db() as connection:
        leaving = {(row["run_id"], row["target_id"]) for row in connection.execute(
            "SELECT run_id,target_id FROM backups WHERE kind='application' AND slug=? AND state='deleting'", (slug,)
        ).fetchall()}
    places: dict[str, dict[int | None, sqlite3.Row]] = {}
    for row in rows:
        if row["run_id"] not in moving | expired:
            places.setdefault(row["run_id"], {})[row["target_id"]] = row
    wanted = {}
    for target in copies:
        worth = worth_copying(target, [next(iter(there.values())) for there in places.values()], now)
        if not copy_due(target, rows, now):
            # A round brings everything there is, so what is older than the newest one there failed in the last.
            newest = max(row["run_id"] for row in rows if row["target_id"] == target["id"])
            worth = {run_id for run_id in worth if run_id < newest}
        wanted[target["id"]] = worth
    # Newest first: if time or space runs out, the latest backup has its copies.
    pending: list[tuple[sqlite3.Row, list[sqlite3.Row]]] = []
    for run_id, there in sorted(places.items(), reverse=True):
        lacking = [
            target for target in copies if target["id"] not in there and (run_id, target["id"]) not in leaving
            and run_id in wanted[target["id"]]
        ]
        if lacking:
            pending.append((there.get(main_id) or next(iter(there.values())), lacking))
    with db() as connection:
        # An error stands as long as there is something left to do.
        connection.execute(
            "UPDATE backups SET transfer_status='',transfer_error='' WHERE slug=? AND transfer_error<>'' "
            f"AND id NOT IN ({','.join('?' for _ in pending)}) AND NOT (target_id IS NULL AND ?)",
            (slug, *(row["id"] for row, _lacking in pending), bool(main_id)),
        )
    unreachable: dict[int, str] = {}
    if pending:
        # Asked once and first: fetching a backup for a target that does not answer is wasted.
        for target in {target["id"]: target for _row, lacking in pending for target in lacking}.values():
            try:
                with opened(target) as storage:
                    storage.list_files(place(slug))
            except StorageStopped:
                return
            except Exception as exc:
                LOG.warning("Speicherziel %s nimmt keine Kopien an: %s", target["name"], exc)
                unreachable[int(target["id"])] = f"Kopie nach {target['name']}: {readable(exc)}"
    for row, lacking in pending:
        if applications.APPLICATION_STOP.is_set():
            return
        errors = [unreachable[target["id"]] for target in lacking if target["id"] in unreachable]
        ready = [target for target in lacking if target["id"] not in unreachable]
        if ready:
            transfer_state(row["id"], "running")
            try:
                origin = fetched_source(row) if row["target_id"] else local_source(slug, str(row["run_id"]))
                with origin as (source, expected):
                    errors += store_copies(row, ready, source, expected)
            except StorageStopped:
                transfer_state(row["id"], "")
                return
            except Exception as exc:
                LOG.warning("Applikations-Backup %s/%s nicht weiterkopiert: %s", slug, row["run_id"], exc)
                errors.append(f"Kopie nicht möglich: {readable(exc)}")
        transfer_state(row["id"], "failed" if errors else "", "; ".join(errors))


def outlived(application: sqlite3.Row, rows: list[sqlite3.Row], now: datetime) -> list[sqlite3.Row]:
    """Return which of these complete backups outlived the retention of an application, wherever they lie."""
    newest = sorted({row["run_id"] for row in rows}, reverse=True)
    kept = set(newest[:max(1, int(application["effective_minimum_backups"]))])
    cutoff = now - timedelta(days=int(application["effective_retention_days"]))
    return [
        row for row in rows
        if row["run_id"] not in kept and row["completed_at"] and parsed_timestamp(row["completed_at"]) < cutoff
    ]


def copy_due(target: sqlite3.Row, rows: list[sqlite3.Row], now: datetime) -> bool:
    """Tell whether the rhythm of a copy allows another one; the last one is the newest entry of its target."""
    arrived = [parsed_timestamp(row["first_seen_at"]) for row in rows if row["target_id"] == target["id"]]
    return not target["every_hours"] or not arrived \
        or now - max(arrived) >= timedelta(hours=target["every_hours"], minutes=-5)


def worth_copying(target: sqlite3.Row, rows: list[sqlite3.Row], now: datetime) -> set[str]:
    """Name the backups a copy would not delete again at once."""
    return {row["run_id"] for row in rows} - {row["run_id"] for row in outlived_copies(target, rows, now)}


def outlived_copies(target: sqlite3.Row, rows: list[sqlite3.Row], now: datetime) -> list[sqlite3.Row]:
    """Return which of the backups at one target its copy does not keep any longer."""
    if target["keep"] == "same":
        return []
    ordered = sorted(rows, key=lambda row: row["run_id"], reverse=True)
    if target["keep"] == "latest":
        return ordered[1:]
    cutoff = now - timedelta(days=int(target["keep_days"]))
    return [row for row in ordered[max(1, int(target["keep_minimum"])):]
            if row["completed_at"] and parsed_timestamp(row["completed_at"]) < cutoff]


def expired_backups(
    application: sqlite3.Row, now: datetime, unknown: set[int] | None = None,
) -> list[sqlite3.Row]:
    """Return the complete backups of an application that may go.

    A copy with a retention of its own follows that one, everything else the
    one of the application. Such a copy may have been the main place before, so
    what lies nowhere else stays there as long as the application keeps it. What lies at an ``unknown`` target neither expires
    nor counts as kept.
    """
    with db() as connection:
        own = {row["id"]: row for row in applications.copy_targets(
            connection, application["policy_id"], application["effective_target_id"]) if row["keep"] != "same"}
    places: dict[int | None, list[sqlite3.Row]] = {}
    for row in stored_backups(application["slug"]):
        if row["target_id"] not in (unknown or set()):
            places.setdefault(row["target_id"], []).append(row)
    everything = [row for rows in places.values() for row in rows]
    spare = {row["run_id"] for row in places.get(application["effective_target_id"], [])}
    if application["cleanup_enabled"]:
        spare |= {row["run_id"] for row in outlived(application, everything, now)}
    expired = [row for target_id, target in own.items() for row in outlived_copies(target, places.pop(target_id, []), now)
               if row["run_id"] in spare]
    if application["cleanup_enabled"]:
        expired += outlived(application, [row for rows in places.values() for row in rows], now)
    return expired


def apply_retention(application: sqlite3.Row, fresh: set[int], now: datetime | None = None) -> int:
    """Delete what outlived the retention of an application and return how much that was.

    The newest complete backups stay whatever their age. Before anything goes,
    every target involved is read anew (``fresh`` names those that were): the
    backups that are meant to stay have to exist. A target that does not answer
    is left out, so it cannot stop the others from being cleaned up.
    """
    now = now or datetime.now(timezone.utc)
    slug = str(application["slug"])
    with db() as connection:
        # Someone may be bringing a backup back from there.
        paused = {row["id"] for row in connection.execute("SELECT id FROM storage_targets WHERE paused=1").fetchall()}
    expired = expired_backups(application, now, paused)
    if expired:
        with db() as connection:
            involved = {row["target_id"] for row in connection.execute(
                "SELECT DISTINCT target_id FROM backups WHERE kind='application' AND slug=? AND state='stored' "
                "AND target_id IS NOT NULL", (slug,),
            ).fetchall()}
        for target_id in involved - fresh - paused:
            if reindex_target(load_target(target_id)):
                fresh.add(target_id)
        expired = expired_backups(application, now, involved - fresh | paused)
    with db() as connection:
        # Left over from a deletion that was interrupted, and runs that never got finished.
        expired += [row for row in connection.execute(
            "SELECT * FROM backups WHERE kind='application' AND slug=? AND state='deleting'", (slug,)
        ).fetchall() if row["target_id"] not in paused]
        if application["cleanup_enabled"] and not applications.open_run(connection, application["id"]):
            expired += connection.execute(
                "SELECT * FROM backups WHERE kind='application' AND slug=? AND state='incomplete' AND target_id IS NULL "
                # One that was complete before is damaged, not unfinished; a person decides on it.
                "AND completed_at IS NULL AND first_seen_at<?", (slug, (now - timedelta(hours=INCOMPLETE_HOURS)).isoformat()),
            ).fetchall()
            # At a target only what an agent left behind; an interrupted copy of RAVEN goes on where it stopped.
            expired += [row for row in connection.execute(
                "SELECT * FROM backups b WHERE kind='application' AND slug=? AND state='incomplete' AND completed_at IS NULL "
                "AND first_seen_at<? AND EXISTS (SELECT 1 FROM storage_tickets k WHERE k.kind=b.kind AND k.slug=b.slug "
                "AND k.run_id=b.run_id AND k.target_id=b.target_id AND k.outcome='incomplete')",
                (slug, (now - timedelta(hours=INCOMPLETE_HOURS)).isoformat()),
            ).fetchall() if row["target_id"] not in paused]
        # A backup that vanished stays visible for as long as it should have existed.
        connection.execute(
            "DELETE FROM backups WHERE kind='application' AND slug=? AND state='missing' AND completed_at<? AND ?",
            (slug, (now - timedelta(days=int(application["effective_retention_days"]))).isoformat(),
             bool(application["cleanup_enabled"])),
        )
    removed, failure = 0, None
    for row in expired:
        try:
            remove_backup(row)
            removed += 1
        except StorageStopped:
            raise
        except StorageError as exc:
            # One target that fails must not keep the others full.
            failure = exc
    if removed:
        LOG.info("Applikation %s: %d abgelaufene Backups entfernt", slug, removed)
    if failure:
        raise failure
    return removed


def remove_backup(row: sqlite3.Row) -> None:
    with db() as connection:
        connection.execute("UPDATE backups SET state='deleting' WHERE id=?", (row["id"],))
    if row["target_id"] is None:
        remove_local(row["slug"], row["run_id"])
    else:
        with opened(load_target(row["target_id"])) as storage:
            remove_folder(storage, place(row["slug"], row["run_id"]), applications.MARKER)
        changed_use(int(row["target_id"]), -int(row["size_bytes"] or 0))
    with db() as connection:
        connection.execute("DELETE FROM backups WHERE id=?", (row["id"],))


def reindex_due(target: sqlite3.Row) -> bool:
    last = parsed_timestamp(target["last_index_at"])
    if target["reindex_requested"] or not last:
        return True
    # A target that did not answer is asked again every hour.
    hours = target["reindex_hours"] if target["last_index_status"] == "ok" else 1
    return datetime.now(timezone.utc) - last >= timedelta(hours=hours, minutes=-5)


def usable(target: sqlite3.Row) -> bool:
    """Tell whether everything is there to talk to a target."""
    try:
        return not adapter_of(target).pinned or bool(str(target["pin"]).strip())
    except StorageError:
        return False


def index_all() -> dict[str, str]:
    """Refresh the inventory of this host and name the applications whose folder could not be read.

    Each folder belongs to a server; one that is broken must not hide the others.
    """
    failed: dict[str, str] = {}
    for slug in local_slugs():
        try:
            index_local(slug)
        except Exception as exc:
            LOG.warning("Applikations-Backups von %s nicht lesbar: %s", slug, exc)
            failed[slug] = readable(exc)
    return failed


def finish_deletions() -> None:
    """Complete local deletions that were interrupted, also of applications that are gone by now."""
    with db() as connection:
        rows = connection.execute(
            "SELECT * FROM backups WHERE kind='application' AND state='deleting' AND target_id IS NULL"
        ).fetchall()
    for row in rows:
        try:
            remove_backup(row)
        except OSError as exc:
            LOG.warning("Applikations-Backup %s/%s nicht gelöscht: %s", row["slug"], row["run_id"], exc)


def current(application_id: int) -> sqlite3.Row | None:
    """Load an application anew: a transfer takes hours, and its settings may have changed meanwhile."""
    with db() as connection:
        return applications.load_application(connection, application_id)


def housekeeping() -> None:
    """Refresh the inventory, move finished backups on and apply every retention."""
    index_all()
    finish_deletions()
    # Before anything is moved: a run that fell back to this host goes to the folder its ticket was for.
    close_tickets()
    with db() as connection:
        ids = [row["id"] for row in connection.execute("SELECT id FROM applications ORDER BY id").fetchall()]
        # The others hold no application backup; they are read only if someone asks for it.
        targets = connection.execute(
            f"SELECT * FROM storage_targets WHERE reindex_requested=1 OR id IN ({TARGETS_IN_USE}) ORDER BY id"
        ).fetchall()
        connection.execute(
            "DELETE FROM application_runs WHERE status IN ('success','failure') AND id NOT IN ("
            "SELECT id FROM (SELECT id,ROW_NUMBER() OVER (PARTITION BY application_id ORDER BY id DESC) AS n "
            "FROM application_runs) WHERE n<=?)",
            (RUNS_KEPT,),
        )
    for application_id in ids:
        try:
            if application := current(application_id):
                move_finished(application)
                copy_onward(application)
        except Exception:
            LOG.exception("Auslagerung der Applikation %s fehlgeschlagen", application_id)
        if applications.APPLICATION_STOP.is_set():
            return
    fresh: set[int] = set()
    for target in targets:
        if usable(target) and reindex_due(target) and reindex_target(target):
            fresh.add(int(target["id"]))
        if applications.APPLICATION_STOP.is_set():
            return
    removed = 0
    for application_id in ids:
        application = current(application_id)
        if not application:
            continue
        error = ""
        try:
            removed += apply_retention(application, fresh)
        except StorageStopped:
            return
        except Exception as exc:
            error = f"{type(exc).__name__}: {readable(exc)}"[:500]
            LOG.exception("Aufbewahrung der Applikation %s fehlgeschlagen", application["slug"])
        with db() as connection:
            connection.execute("UPDATE applications SET storage_error=? WHERE id=?", (error, application["id"]))
    if removed:
        with db() as connection:
            waiting = connection.execute("SELECT 1 FROM backups WHERE transfer_error<>'' LIMIT 1").fetchone()
        if waiting:
            # There is room now that was not there when the copies were made.
            applications.APPLICATION_WAKEUP.set()


def reset_interrupted() -> None:
    """Forget transfers the last process did not finish; the worker starts them again."""
    with db() as connection:
        connection.execute("UPDATE backups SET transfer_status='' WHERE transfer_status='running'")


def application_loop() -> None:
    while not applications.APPLICATION_STOP.is_set():
        try:
            housekeeping()
        except Exception:
            LOG.exception("Applikations-Worker fehlgeschlagen")
        applications.APPLICATION_WAKEUP.wait(HOUSEKEEPING_SECONDS)
        applications.APPLICATION_WAKEUP.clear()


def inventory(connection: sqlite3.Connection, where: str, *params: Any) -> list[dict[str, Any]]:
    """Return inventory entries, newest first, with the name of the place each lies at."""
    return [
        {**dict(row), "place": row["target_name"] or "RAVEN-Server", "state_label": STATE_LABELS[row["state"]]}
        for row in connection.execute(
            "SELECT b.*,t.name AS target_name,a.id AS application_id,a.name AS application_name "
            "FROM backups b LEFT JOIN storage_targets t ON t.id=b.target_id "
            f"LEFT JOIN applications a ON a.slug=b.slug AND b.kind='application' WHERE {where} ORDER BY b.run_id DESC,b.target_id", params,
        ).fetchall()
    ]


def checker_application_states() -> dict[str, Any]:
    """Return the scheduled applications so a missing backup alarms like a stale server backup.

    The age comes from the inventory, not from what was reported: a backup that
    is no longer there counts as missing. Whatever goes wrong here becomes a
    result of its own; the servers are checked in any case.
    """
    try:
        return application_states(index_all())
    except Exception as exc:
        LOG.exception("Stand der Applikations-Backups nicht ermittelt")
        return {"targets": [], "applications": [{
            "name": "INVENTAR", "server": "RAVEN", "max_age_hours": 24, "last_success_at": None, "since": now_iso(),
            "index_error": readable(exc)[:300],
        }]}


def application_states(unreadable: dict[str, str]) -> dict[str, Any]:
    with db() as connection:
        rows = connection.execute(
            applications.APPLICATION_QUERY
            + "WHERE a.active=1 AND c.active=1 AND p.schedule_mode<>'manual' ORDER BY a.slug"
        ).fetchall()
        states = []
        for row in rows:
            last = connection.execute(
                "SELECT status,message FROM application_runs WHERE application_id=? AND status IN ('success','failure') "
                "ORDER BY id DESC LIMIT 1", (row["id"],),
            ).fetchone()
            newest = connection.execute(
                "SELECT MAX(completed_at) FROM backups WHERE kind='application' AND slug=? AND state='stored'", (row["slug"],)
            ).fetchone()[0]
            stuck = connection.execute(
                "SELECT transfer_error FROM backups WHERE kind='application' AND slug=? AND transfer_error<>'' "
                "ORDER BY run_id DESC LIMIT 1", (row["slug"],),
            ).fetchone()
            states.append({
                "name": row["slug"], "server": row["client_slug"],
                "max_age_hours": applications.maximum_age_hours(row), "last_success_at": newest,
                "since": max(str(row["schedule_since"]), str(row["policy_since"])),
                "last_status": last["status"] if last else None,
                "last_message": str(last["message"] or "")[:300] if last else None,
                "index_error": unreadable.get(row["slug"], "")[:300],
                "transfer_error": str(stuck["transfer_error"])[:300] if stuck else None,
            })
        targets = [
            {"name": row["name"], "status": row["last_index_status"], "message": row["last_index_message"][:300],
             "last_index_at": row["last_index_at"], "used_bytes": row["used_bytes"], "quota_bytes": row["quota_bytes"]}
            for row in connection.execute(
                f"SELECT * FROM storage_targets WHERE last_index_status<>'' AND id IN ({TARGETS_IN_USE}) ORDER BY name")
        ]
    return {"applications": states, "targets": targets}
