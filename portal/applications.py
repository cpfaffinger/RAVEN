"""Application backups: schedule, orders and the folder they arrive in.

An application is a part of one onboarded server: databases, folders, Docker
volumes and containers in any combination. Its backups are runs of their own,
beside the backup of the whole server and never in its place: they have their
own policy, their own store and their own history, and nothing here touches
the state the server backup is scheduled and judged by.
"""

from __future__ import annotations

import errno
import json
import os
import pwd
import re
import sqlite3
import stat as statlib
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import backup_schedule
import tickets

from core import HOME_ROOT, LOG, db, now_iso, parsed_timestamp, smtp_configuration


APPLICATION_STOP = threading.Event()
APPLICATION_WAKEUP = threading.Event()

# Lies beside the homes of the servers. The name does not carry the account
# prefix, so the import, the checker, the cleanup and the mirrors of the server
# backups all leave it alone.
APPLICATION_STORE = "app-backups"
SLUG_RE = re.compile(r"^[a-z][a-z0-9_-]{1,39}$")
RUN_RE = re.compile(r"^[0-9]{17}$")
MARKER = ".backup-ok"
MARKER_LIMIT = 32 * 1024 * 1024
OPEN_STATES = ("queued", "claimed", "running")
CLAIM_TIMEOUT_MINUTES = 10
# What an agent names in its poll once it can back up applications.
AGENT_FEATURE = "applications"

DATABASE_KINDS = ("mariadb", "postgresql")
SOURCE_LABELS = {
    "mariadb": "MariaDB/MySQL-Datenbank", "postgresql": "PostgreSQL-Datenbank", "path": "Ordner",
    "volume": "Docker-Volume", "container": "Docker-Container", "exclude": "Ausschluss",
}
REASON_LABELS = {"schedule": "Zeitplan", "manual": "Weboberfläche", "api": "API", "local": "Aufruf am Server"}


class ApplicationError(Exception):
    """A request that cannot be carried out; the text says why."""


# Schedule


def schedule_window(policy: Any, now: datetime) -> tuple[datetime, datetime] | None:
    """Return the slot that is open and the next one, or None for a policy without a schedule."""
    if policy["schedule_mode"] == "manual":
        return None
    if policy["schedule_mode"] == "times":
        return backup_schedule.times_window(now, backup_schedule.normalized_times(policy["schedule_times"]))
    return backup_schedule.schedule_window(
        now, policy["schedule_hour"], policy["schedule_minute"], policy["interval_hours"]
    )


def describe_schedule(policy: Any) -> str:
    if policy["schedule_mode"] == "manual":
        return "nur auf Anforderung"
    if policy["schedule_mode"] == "times":
        return backup_schedule.describe_times(backup_schedule.normalized_times(policy["schedule_times"]))
    return backup_schedule.describe(policy["schedule_hour"], policy["schedule_minute"], policy["interval_hours"])


def maximum_age_hours(policy: Any) -> float | None:
    """Return the age after which the newest backup counts as overdue."""
    if policy["schedule_mode"] == "manual":
        return None
    if policy["schedule_mode"] == "times":
        gap = backup_schedule.largest_gap_hours(backup_schedule.normalized_times(policy["schedule_times"]))
        return round(gap * backup_schedule.CHECKER_AGE_FACTOR, 2)
    return backup_schedule.checker_max_age_hours(policy["interval_hours"])


def local_now() -> datetime:
    return backup_schedule.local_time(datetime.now().astimezone())


APPLICATION_QUERY = (
    "SELECT a.*,'application' AS kind,c.slug AS client_slug,c.username,c.source_hostname,c.active AS client_active,"
    "c.agent_token_hash,c.last_poll_at,p.name AS policy_name,p.schedule_mode,p.schedule_times,p.schedule_hour,"
    "p.schedule_minute,p.interval_hours,p.schedule_since AS policy_since,p.cleanup_enabled,"
    "COALESCE(a.retention_days,p.retention_days) AS effective_retention_days,"
    "COALESCE(a.minimum_backups_to_keep,p.minimum_backups_to_keep) AS effective_minimum_backups,"
    "NULLIF(COALESCE(a.target_override,p.target_id,0),0) AS effective_target_id,"
    "p.mail_on_success,p.mail_on_failure,p.direct "
    "FROM applications a JOIN clients c ON c.id=a.client_id JOIN application_policies p ON p.id=a.policy_id "
)


def load_application(connection: sqlite3.Connection, reference: int | str) -> sqlite3.Row | None:
    column = "id" if isinstance(reference, int) else "slug"
    return connection.execute(APPLICATION_QUERY + f"WHERE a.{column}=?", (reference,)).fetchone()


def copy_targets(connection: sqlite3.Connection, policy_id: int, main_id: int | None) -> list[sqlite3.Row]:
    """Return the targets that get a copy besides the main place; the main place itself is none."""
    return connection.execute(
        "SELECT t.*,c.every_hours,c.keep,c.keep_days,c.keep_minimum "
        "FROM application_policy_copies c JOIN storage_targets t ON t.id=c.target_id "
        "WHERE c.policy_id=? AND t.id<>? ORDER BY t.name", (policy_id, main_id or 0),
    ).fetchall()


def load_sources(connection: sqlite3.Connection, application_id: int) -> list[sqlite3.Row]:
    return connection.execute(
        "SELECT * FROM application_sources WHERE application_id=? "
        "ORDER BY CASE kind WHEN 'mariadb' THEN 1 WHEN 'postgresql' THEN 2 WHEN 'path' THEN 3 WHEN 'volume' THEN 4 "
        "WHEN 'container' THEN 5 ELSE 6 END,container,value",
        (application_id,),
    ).fetchall()


def next_slot(application: Any, now: datetime | None = None) -> datetime | None:
    if not application["active"] or not application["client_active"]:
        return None
    window = schedule_window(application, now or local_now())
    return window[1] if window else None


def enqueue_due_runs(now: datetime | None = None) -> None:
    """Queue every application whose slot is open and not yet served.

    A slot counts only from the moment on the schedule was in force: a new
    application waits for its first time instead of starting at once. A slot
    missed because the server was away is made up for as soon as it is back.
    """
    now = now or local_now()
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        rows = connection.execute(
            APPLICATION_QUERY + "WHERE a.active=1 AND c.active=1 AND c.agent_token_hash IS NOT NULL "
            "AND p.schedule_mode<>'manual' AND EXISTS "
            "(SELECT 1 FROM application_sources s WHERE s.application_id=a.id AND s.kind<>'exclude')"
        ).fetchall()
        for application in rows:
            try:
                window = schedule_window(application, now)
            except ValueError as exc:
                # One unusable policy must not keep the other applications from starting.
                LOG.error("Kein geplantes Backup fuer Applikation %s: %s", application["slug"], exc)
                continue
            slot = window[0].astimezone(timezone.utc)
            since = [parsed_timestamp(application[key]) for key in ("schedule_since", "policy_since")]
            if any(moment and slot < moment for moment in since):
                continue
            key = f"{application['id']}:{slot.isoformat()}"
            if connection.execute("SELECT 1 FROM application_runs WHERE schedule_key=?", (key,)).fetchone():
                continue
            if open_run(connection, application["id"]):
                continue
            latest = connection.execute(
                "SELECT MAX(started_at) FROM application_runs WHERE application_id=? AND status='success'",
                (application["id"],),
            ).fetchone()[0]
            if latest and parsed_timestamp(latest) >= slot:
                continue
            connection.execute(
                "INSERT INTO application_runs(application_id,client_id,reason,status,due_at,schedule_key,requested_at) "
                "VALUES(?,?,'schedule','queued',?,?,?)",
                (application["id"], application["client_id"], slot.isoformat(), key, now_iso()),
            )


# Orders


def open_run(connection: sqlite3.Connection, application_id: int) -> sqlite3.Row | None:
    return connection.execute(
        "SELECT * FROM application_runs WHERE application_id=? AND status IN ('queued','claimed','running') "
        "ORDER BY id DESC LIMIT 1",
        (application_id,),
    ).fetchone()


def request_run(
    connection: sqlite3.Connection, application: sqlite3.Row, reason: str, *,
    user_id: int | None = None, via: str = "",
) -> tuple[int, bool]:
    """Order a backup now and return its run and whether it is a new one.

    An order that is already open is returned instead of a second one: it has
    not read anything yet, or is doing so right now.
    """
    if not application["client_active"] or not application["agent_token_hash"]:
        raise ApplicationError("Der Server hat keinen Agent; zuerst den Server onboarden")
    if not any(row["kind"] != "exclude" for row in load_sources(connection, application["id"])):
        raise ApplicationError("Die Applikation hat noch keine Quelle, die gesichert werden könnte")
    existing = open_run(connection, application["id"])
    if existing:
        return int(existing["id"]), False
    return int(connection.execute(
        "INSERT INTO application_runs(application_id,client_id,reason,status,requested_by,requested_via,requested_at) "
        "VALUES(?,?,?,'queued',?,?,?)",
        (application["id"], application["client_id"], reason, user_id, via[:80], now_iso()),
    ).lastrowid), True


def server_backup_waiting(connection: sqlite3.Connection, client_id: int) -> bool:
    """Tell whether the server backup of a host is due or running; it always goes first."""
    return connection.execute(
        "SELECT 1 FROM backup_commands WHERE client_id=? AND status IN ('queued','claimed','running') UNION ALL "
        "SELECT 1 FROM clients WHERE id=? AND last_event='started' LIMIT 1",
        (client_id, client_id),
    ).fetchone() is not None


def target_names(paths: list[str]) -> dict[str, str]:
    """Give each folder a unique archive name made from its last part."""
    names: dict[str, str] = {}
    for path in paths:
        base = re.sub(r"[^a-z0-9_-]+", "-", path.rstrip("/").rsplit("/", 1)[-1].lower()).strip("-") or "ordner"
        name, number = base, 2
        while name in names.values():
            name, number = f"{base}-{number}", number + 1
        names[path] = name
    return names


def direct_target(connection: sqlite3.Connection, application: sqlite3.Row) -> sqlite3.Row | None:
    """Return the target the agent may write to itself, or None if this host takes the backup."""
    if not application["direct"] or not application["effective_target_id"]:
        return None
    target = connection.execute("SELECT * FROM storage_targets WHERE id=?", (application["effective_target_id"],)).fetchone()
    return target if target and not tickets.obstacle(target) else None


def run_payload(connection: sqlite3.Connection, application: sqlite3.Row, run: sqlite3.Row) -> dict[str, Any]:
    """Build the order as the agent gets it; it needs no configuration of its own."""
    sources = load_sources(connection, application["id"])
    names = target_names([row["value"] for row in sources if row["kind"] == "path"])
    mail = bool(smtp_configuration()["enabled"])
    return {
        "id": int(run["id"]),
        "reason": run["reason"],
        "application": {"id": int(application["id"]), "slug": application["slug"], "name": application["name"]},
        "policy": {"id": int(application["policy_id"]), "name": application["policy_name"]},
        # Where it goes without a ticket; an agent that cannot use one knows no other way.
        "target": str(application_directory(application["slug"])),
        "direct": direct_target(connection, application) is not None,
        "sources": [
            {"kind": row["kind"], "container": row["container"], "value": row["value"],
             **({"target_name": names[row["value"]]} if row["kind"] == "path" else {})}
            for row in sources if row["kind"] != "exclude"
        ],
        "exclude_patterns": [row["value"] for row in sources if row["kind"] == "exclude"],
        "mail_on_success": mail and bool(application["mail_on_success"]),
        "mail_on_failure": mail and bool(application["mail_on_failure"]),
    }


def claim_run(
    connection: sqlite3.Connection, client_id: int, application_id: int | None = None,
) -> dict[str, Any] | None:
    """Hand the oldest open order of a host to its agent, unless the server backup is due.

    The caller holds the write lock of the database.
    """
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=CLAIM_TIMEOUT_MINUTES)).isoformat()
    connection.execute(
        "UPDATE application_runs SET status='queued',claimed_at=NULL WHERE client_id=? AND status='claimed' "
        "AND claimed_at<?",
        (client_id, cutoff),
    )
    if server_backup_waiting(connection, client_id):
        return None
    while True:
        run = connection.execute(
            "SELECT * FROM application_runs WHERE client_id=? AND status='queued' AND (? IS NULL OR application_id=?) "
            "ORDER BY id LIMIT 1",
            (client_id, application_id, application_id),
        ).fetchone()
        if not run:
            return None
        application = load_application(connection, int(run["application_id"]))
        try:
            ensure_store(application["slug"], application["username"])
            payload = run_payload(connection, application, run)
        except (OSError, KeyError, RuntimeError) as exc:
            # Only this order ends; the next one may well have a usable store.
            LOG.error("Applikations-Backup %s nicht ausgegeben: %s", application["slug"], exc)
            finish_run(connection, run["id"], "failure", message=f"Zielordner nicht nutzbar: {exc}")
            continue
        connection.execute(
            "UPDATE application_runs SET status='claimed',claimed_at=? WHERE id=?", (now_iso(), run["id"])
        )
        return payload


def finish_run(connection: sqlite3.Connection, run_id: int, status: str, *, message: str) -> None:
    connection.execute(
        "UPDATE application_runs SET status=?,finished_at=?,message=? WHERE id=?",
        (status, now_iso(), message[:2000], run_id),
    )


def close_dead_runs(connection: sqlite3.Connection, client_id: int, message: str) -> None:
    """Settle runs whose agent ended without reporting the outcome.

    The report can be lost while the backup is complete, for example when the
    portal restarts at that moment. The marker on disk decides. A run that went
    straight to a target counts if it was signed off there; if not, it is looked at
    there later, which may turn it around.
    """
    rows = connection.execute(
        "SELECT r.id,r.run_id,a.slug,(SELECT COUNT(*) FROM storage_tickets k WHERE k.application_run_id=r.id "
        "AND k.closed_at IS NULL) AS tickets,(SELECT b.size_bytes FROM storage_tickets k JOIN backups b ON b.kind=k.kind "
        "AND b.slug=k.slug AND b.run_id=k.run_id AND b.target_id=k.target_id WHERE k.application_run_id=r.id "
        "AND k.outcome='sealed') AS sealed_bytes FROM application_runs r JOIN applications a ON a.id=r.application_id "
        "WHERE r.client_id=? AND r.status='running'",
        (client_id,),
    ).fetchall()
    for row in rows:
        try:
            marker = read_marker(row["slug"], row["run_id"])
        except OSError as exc:
            # The next poll decides; this one still has to bring the server backup.
            LOG.warning("Abschluss von %s/%s nicht lesbar: %s", row["slug"], row["run_id"], exc)
            continue
        if marker is None and row["sealed_bytes"] is not None:
            marker = {"logical_run_bytes": row["sealed_bytes"]}
        if marker is None:
            finish_run(connection, row["id"], "failure", message=message + (
                "; ob am Ziel ein vollständiges Backup liegt, wird noch geprüft" if row["tickets"] else ""))
            if row["tickets"]:
                APPLICATION_WAKEUP.set()
            continue
        connection.execute(
            "UPDATE application_runs SET status='success',finished_at=?,message=?,size_bytes=?,duration_seconds=? "
            "WHERE id=?",
            (now_iso(), "Backup vollständig; die Abschlussmeldung des Agenten ging verloren",
             whole_number(marker.get("logical_run_bytes")), seconds(marker.get("duration_seconds")), row["id"]),
        )


def release_silent_runs(hours: int) -> None:
    """Close runs of agents that vanished; a late report still overrides the result."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        for row in connection.execute(
            "SELECT DISTINCT client_id FROM application_runs WHERE status='running' AND started_at<?", (cutoff,)
        ).fetchall():
            close_dead_runs(connection, row["client_id"], f"Agent hat sich seit {hours} Stunden nicht gemeldet")


def whole_number(value: Any) -> int | None:
    return value if type(value) is int and 0 <= value < 2**63 else None


def seconds(value: Any) -> float | None:
    return float(value) if type(value) in (int, float) and 0 <= value < 10**9 else None


# Store

DIRECTORY_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)


# The marker is not there, or something else is in its place.
MARKER_ABSENT = {errno.ENOENT, errno.ENOTDIR, errno.ELOOP}


def application_directory(slug: str) -> Path:
    if not SLUG_RE.fullmatch(slug):
        raise RuntimeError(f"ungueltiger Applikationsname: {slug!r}")
    return HOME_ROOT / APPLICATION_STORE / slug


def account_ids(username: str) -> tuple[int, int]:
    account = pwd.getpwnam(username)
    return account.pw_uid, account.pw_gid


def ensure_store(slug: str, username: str) -> Path:
    """Create the folder of an application, writable for the account of its server alone.

    The parent belongs to root, so the account can fill its own folder but
    neither replace it nor see which others exist.
    """
    directory = application_directory(slug)
    uid, gid = account_ids(username)
    for path, mode in ((directory.parent, 0o711), (directory, 0o700)):
        try:
            os.mkdir(path, mode)
        except FileExistsError:
            pass
    descriptor = os.open(directory.parent, DIRECTORY_FLAGS)
    try:
        os.fchmod(descriptor, 0o711)
    finally:
        os.close(descriptor)
    descriptor = os.open(directory, DIRECTORY_FLAGS)
    try:
        os.fchown(descriptor, uid, gid)
        os.fchmod(descriptor, 0o700)
    finally:
        os.close(descriptor)
    return directory


def foreign_store(slug: str, username: str) -> bool:
    """Tell whether backups of another server already lie under this name."""
    try:
        return application_directory(slug).lstat().st_uid != account_ids(username)[0]
    except FileNotFoundError:
        return False
    except KeyError:
        return True


def read_marker(slug: str, run_id: str | None) -> dict[str, Any] | None:
    """Return the signed-off report of a run, or None if the run is not complete.

    The folder belongs to the source server, so a link or a pipe may lie there
    instead of the file. Any other failure to read is raised: a full table of
    open files or a bad disk says nothing about the backup.
    """
    if not run_id or not RUN_RE.fullmatch(run_id):
        return None
    descriptors: list[int] = []
    try:
        descriptors.append(os.open(application_directory(slug), DIRECTORY_FLAGS))
        descriptors.append(os.open(run_id, DIRECTORY_FLAGS, dir_fd=descriptors[-1]))
        descriptors.append(os.open(MARKER, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptors[-1]))
        details = os.fstat(descriptors[-1])
        if not statlib.S_ISREG(details.st_mode) or details.st_size > MARKER_LIMIT:
            return None
        with os.fdopen(descriptors.pop(), "rb") as handle:
            payload = json.loads(handle.read(MARKER_LIMIT + 1).decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    except OSError as exc:
        if exc.errno in MARKER_ABSENT:
            return None
        raise
    finally:
        for descriptor in descriptors:
            os.close(descriptor)
    if not isinstance(payload, dict) or payload.get("status") != "ok" or payload.get("run_id") != run_id:
        return None
    return {**payload, "completed_at": details.st_mtime}


def stored_runs(slug: str) -> list[str]:
    """Name the run folders of an application, newest first, complete or not."""
    try:
        return sorted((
            entry.name for entry in os.scandir(application_directory(slug))
            if RUN_RE.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False)
        ), reverse=True)
    except FileNotFoundError:
        return []


def public_run(run: sqlite3.Row) -> dict[str, Any]:
    """Describe a run for the API and for the agent."""
    return {
        "id": int(run["id"]), "status": run["status"], "finished": run["status"] not in OPEN_STATES,
        "reason": run["reason"], "backup_id": run["run_id"], "requested_at": run["requested_at"],
        "started_at": run["started_at"], "finished_at": run["finished_at"],
        "duration_seconds": run["duration_seconds"], "size_bytes": run["size_bytes"], "message": run["message"],
    }
