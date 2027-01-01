"""The copies of the server backups: what is due, bringing it to the storage targets and keeping track of it.

A policy names the targets its servers get a copy at, how often and what stays
there. One job covers everything that is due at one target. A copy only ever
touches the accounts of the servers with its policy, and it never follows a
home that looks damaged: the copy may be the only one left.
"""

from __future__ import annotations

import codecs
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
from collections.abc import Callable, Collection, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import mirror

from core import (
    HOME_ROOT, LOG, application_settings, db, format_size, now_iso, parsed_timestamp, system_account_exists,
)
from storage import remove_folder
from storage_adapters import connect, target_values


COPY_STOP = threading.Event()
COPY_WAKEUP = threading.Event()

# A copy that was idle for weeks has a lot to catch up on, which takes many hours on a slow line. The limit
# only catches a hung transfer.
TIMEOUT_SECONDS = 86400
RETRY_HOURS = 12
# A copy after every backup looks this often for something new.
FOLLOW_MINUTES = 15
HOMES_SECONDS = 3600
# Below this a target cannot even hold rsync's temporary files.
MIN_FREE_BYTES = 1024 ** 3
# du walks the whole copy; on a large store that takes a while.
DU_TIMEOUT_SECONDS = 1800
REMOTE_TIMEOUT_SECONDS = 1800
OUTPUT_LIMIT = 250_000
PUBLISH_SECONDS = 2.0
JOBS_KEPT = 50

# The target a server (s) with its policy (p) has as its main place; nothing stands for this host.
MAIN_TARGET = "NULLIF(COALESCE(s.target_override,p.target_id,0),0)"
# Servers with their main place elsewhere are none of this worker's business: see application_inventory.
COPY_QUERY = (
    "SELECT c.*,p.name AS policy_name,p.interval_hours AS policy_interval_hours,t.name AS target_name,t.paused,"
    f"(SELECT COUNT(*) FROM clients s WHERE s.policy_id=p.id AND {MAIN_TARGET} IS NULL) AS servers,"
    f"(SELECT COUNT(*) FROM clients s WHERE s.policy_id=p.id AND s.active=1 AND {MAIN_TARGET} IS NULL) AS active_servers "
    "FROM backup_policy_copies c JOIN backup_policies p ON p.id=c.policy_id "
    "JOIN storage_targets t ON t.id=c.target_id "
)


def obstacle(target: sqlite3.Row) -> str:
    """Say why a storage target cannot hold copies of servers, or nothing if it can."""
    if target["adapter"] != "sftp":
        return "Kopien von Servern brauchen ein Ziel mit SSH-Zugang"
    try:
        values = target_values(target)
    except (RuntimeError, ValueError):
        return "Die Zugangsdaten des Speicherziels sind nicht lesbar"
    if values["login"] != "key":
        return "Kopien von Servern brauchen die Anmeldung mit privatem Schlüssel"
    if not values["path"].startswith("/"):
        return "Kopien von Servern brauchen einen absoluten Zielordner"
    if not values.get("private_key", "").strip():
        return "Für das Speicherziel ist kein privater Schlüssel hinterlegt"
    if not str(target["pin"]).strip():
        return "Für das Speicherziel ist noch kein Hostschlüssel hinterlegt"
    return ""


# Connecting


def credentials(target: sqlite3.Row) -> tuple[Path, Path]:
    """Materialise key and known_hosts for one connection, readable only by root."""
    stamp = f"{os.getpid()}-{int(target['id'])}-{threading.get_ident()}"
    paths: list[Path] = []
    for name, payload in (("key", target_values(target)["private_key"]), ("known-hosts", target["pin"])):
        path = Path(f"/run/backup-portal-copy-{name}-{stamp}")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(str(payload).strip() + "\n")
        paths.append(path)
    return paths[0], paths[1]


def discard_stale_credentials() -> None:
    """Remove key material a killed portal could not clean up itself; the files of this process are in use."""
    for pattern in ("backup-portal-copy-*", "backup-portal-mirror-*"):
        for path in Path("/run").glob(pattern):
            if f"-{os.getpid()}-" in path.name:
                continue
            try:
                path.unlink()
                LOG.info("Zurueckgebliebene Zugangsdatei entfernt: %s", path.name)
            except OSError:
                LOG.warning("Zurueckgebliebene Zugangsdatei blieb liegen: %s", path.name)


@dataclass
class Remote:
    """A target with a shell, for as long as its key lies on this host."""

    target: sqlite3.Row
    transport: dict[str, Any]
    path: str

    @property
    def host(self) -> str:
        return str(self.transport["host"])

    def run(self, command: str, timeout: int = REMOTE_TIMEOUT_SECONDS) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            mirror.ssh_command(remote_command=command, **self.transport),
            capture_output=True, text=True, errors="replace", timeout=timeout, check=False,
        )

    def ask(self, command: str, timeout: int = REMOTE_TIMEOUT_SECONDS) -> str:
        """Run a command that has to succeed and return its output."""
        process = self.run(command, timeout)
        if process.returncode != 0:
            raise RuntimeError((process.stderr or f"Status {process.returncode}").strip()[:300])
        return process.stdout


@contextmanager
def connected(target: sqlite3.Row) -> Iterator[Remote]:
    if reason := obstacle(target):
        raise RuntimeError(reason)
    values = target_values(target)
    paths = credentials(target)
    try:
        yield Remote(target, {
            "username": values["username"], "host": values["host"], "port": int(values["port"]),
            "key_path": str(paths[0]), "known_hosts_path": str(paths[1]),
        }, values["path"])
    finally:
        for path in paths:
            path.unlink(missing_ok=True)


# What this host has to offer


@dataclass
class Plan:
    """What a job brings to a target, and what it must leave alone there."""

    selection: dict[str, list[str]] = field(default_factory=dict)
    # Accounts whose older runs stay at the target until the retention of their copy removes them.
    copies: dict[str, sqlite3.Row] = field(default_factory=dict)
    kept: dict[str, str] = field(default_factory=dict)
    # Runs from the time the target was the main place of a server. They lie nowhere on this host, so they
    # stay there until the retention of the policy ends them; the second part names those it has ended.
    former: dict[str, set[str]] = field(default_factory=dict)
    outlived: dict[str, set[str]] = field(default_factory=dict)
    problem: str = ""

    @property
    def keep_others(self) -> list[str]:
        return [account for account in self.selection if self.copies[account]["keep"] == "days"]


def outside_accounts(connection: sqlite3.Connection, target_id: int | None = None) -> set[str]:
    """Name the accounts of the servers with their main place elsewhere, or those with anything to do with one target."""
    return {row["username"] for row in connection.execute(
        f"SELECT s.username FROM clients s JOIN backup_policies p ON p.id=s.policy_id WHERE {MAIN_TARGET} IS NOT NULL "
        f"AND (? IS NULL OR {MAIN_TARGET}=? OR EXISTS (SELECT 1 FROM backup_policy_copies c WHERE c.policy_id=p.id "
        "AND c.target_id=?) OR EXISTS (SELECT 1 FROM backups b WHERE b.kind='server' AND b.slug=s.username "
        "AND b.target_id=?))", (target_id, target_id, target_id, target_id))}


def main_places(connection: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    """Return the main place of every server that has it elsewhere, and how much lies there."""
    return {row["username"]: dict(row) for row in connection.execute(
        "SELECT s.username,t.id,t.name,(SELECT SUM(b.size_bytes) FROM backups b WHERE b.kind='server' "
        "AND b.slug=s.username AND b.target_id=t.id AND b.state='stored') AS size_bytes FROM clients s "
        f"JOIN backup_policies p ON p.id=s.policy_id JOIN storage_targets t ON t.id={MAIN_TARGET}")}


# The accounts a job of this worker or application_inventory works with right now, and which of the two. The main place
# of a server can change at any time; whoever began is done before the other one starts.
HELD: dict[str, str] = {}
HELD_LOCK = threading.Lock()


@contextmanager
def held(account: str, by: str) -> Iterator[bool]:
    """Take a server for oneself; the block learns whether that worked."""
    with HELD_LOCK:
        free = account not in HELD
        if free:
            HELD[account] = by
    try:
        yield free
    finally:
        if free:
            with HELD_LOCK:
                del HELD[account]


def account_prefix() -> str:
    return str(application_settings()["username_prefix"])


def shortened(names: Collection[str], limit: int = 5) -> str:
    """List some names for a one-line message and count the rest."""
    more = len(names) - limit
    return ", ".join(sorted(names)[:limit]) + (f" und {more} weitere" if more > 0 else "")


def chosen_runs(runs: dict[str, float | None], copy: sqlite3.Row, now: float | None = None) -> list[str]:
    """Name the complete runs a copy holds, as far as this host still has them."""
    complete = sorted(run for run, finished in runs.items() if finished is not None)
    if copy["keep"] == "latest":
        return complete[-1:]
    if copy["keep"] == "same":
        return complete
    return [run for run in complete if run not in expired_runs(runs, copy, now)]


def expired_runs(runs: dict[str, float | None], copy: sqlite3.Row, now: float | None = None) -> set[str]:
    """Name the complete runs that outlived the retention of a copy; its newest ones stay whatever their age."""
    complete = sorted(run for run, finished in runs.items() if finished is not None)
    cutoff = (now or time.time()) - int(copy["keep_days"]) * 86400
    return {run for run in complete[:-max(1, int(copy["keep_minimum"]))] if runs[run] < cutoff}


def source_runs(prefix: str) -> tuple[dict[str, dict[str, float | None]], dict[str, str], str]:
    """Read what this host has to offer before a copy follows it.

    To rsync a home that is missing looks like a deleted one. Returns the runs
    of every account, the accounts whose copies have to stay as they are, each
    with the reason, and the reason not to copy at all.
    """
    homes = mirror.account_homes(HOME_ROOT, prefix)
    with db() as connection:
        # The newest run each server reported as complete, if it ever did.
        reported = {
            str(row["username"]): str(row["run_id"] or "") for row in connection.execute(
                "SELECT c.username,(SELECT e.run_id FROM status_events e WHERE e.client_id=c.id "
                "AND e.event='success' AND e.run_id IS NOT NULL ORDER BY e.id DESC LIMIT 1) AS run_id FROM clients c"
            ) if str(row["username"]).startswith(prefix)
        }
    if not homes:
        return {}, {}, f"Unter {HOME_ROOT} liegt kein Konto mit dem Präfix {prefix}, " + (
            "vermutlich ist das Dateisystem nicht eingehängt" if reported
            else "im Portal ist auch kein solcher Server registriert"
        )
    missing = sorted(name for name in reported if not mirror.is_home(HOME_ROOT / name))
    # A Linux account without its home hints at a disk that is not there. Without
    # the account the server was taken down or this host was set up again.
    lost = [name for name in missing if system_account_exists(name)]
    if lost:
        return {}, {}, f"Home-Verzeichnis fehlt unter {HOME_ROOT}: {shortened(lost)}"
    runs: dict[str, dict[str, float | None]] = {}
    kept = {name: "Home-Verzeichnis und Linux-Konto fehlen" for name in missing}
    for home in homes:
        run_id = reported.get(home.name, "")
        try:
            if home.is_symlink():
                kept[home.name] = "Home-Verzeichnis ist ein Link, dem rsync nicht folgt"
                continue
            runs[home.name] = mirror.home_runs(home)
        except OSError as exc:
            # The source server can cause this, so it must not stop the others.
            kept[home.name] = f"Home-Verzeichnis nicht lesbar ({exc.strerror})"
            continue
        newest = max((run for run, finished in runs[home.name].items() if finished is not None), default="")
        if not newest:
            kept[home.name] = "kein vollständiger Lauf"
        elif mirror.AGENT_RUN_PATTERN.fullmatch(run_id) and newest < run_id:
            # An old state, such as one below the mount point of /home.
            kept[home.name] = f"der zuletzt gemeldete Lauf {run_id} fehlt im Home-Verzeichnis"
    return runs, kept, ""


def planned(copies: Iterable[sqlite3.Row]) -> Plan:
    """Work out which runs of which accounts the given copies of one target want to have there."""
    prefix = account_prefix()
    runs, kept, problem = source_runs(prefix)
    plan = Plan(problem=problem)
    by_policy = {row["policy_id"]: row for row in copies}
    with db() as connection:
        outside = outside_accounts(connection)
        servers = [row for row in connection.execute("SELECT username,policy_id FROM clients ORDER BY username").fetchall()
                   if row["username"] not in outside]
    for server in servers:
        account, copy = str(server["username"]), by_policy.get(server["policy_id"])
        if copy is None or not account.startswith(prefix):
            continue
        plan.copies[account] = copy
        if account in kept:
            plan.kept[account] = kept[account]
        elif not problem:
            plan.selection[account] = chosen_runs(runs[account], copy)
            if copy["keep"] != "days":
                add_former(plan, account, copy, runs[account])
    return plan


def add_former(plan: Plan, account: str, copy: sqlite3.Row, here: dict[str, float | None]) -> None:
    """Find what a target still holds of the time it was the main place of a server."""
    with db() as connection:
        # Only the inventory of a main place counts the files.
        rows = connection.execute(
            "SELECT run_id,completed_at FROM backups WHERE kind='server' AND slug=? AND target_id=? AND state='stored' "
            "AND file_count IS NOT NULL", (account, copy["target_id"])).fetchall()
        policy = connection.execute(
            "SELECT cleanup_enabled,retention_days AS keep_days,minimum_snapshots_to_keep AS keep_minimum "
            "FROM backup_policies WHERE id=?", (copy["policy_id"],)).fetchone()
    former: dict[str, float | None] = {}
    for row in rows:
        completed = parsed_timestamp(row["completed_at"])
        if here.get(row["run_id"]) is None and mirror.RUN_NAME_PATTERN.fullmatch(row["run_id"]):
            former[row["run_id"]] = completed.timestamp() if completed else time.time()
    if former:
        plan.former[account] = set(former)
        plan.outlived[account] = set(former) & expired_runs({**here, **former}, policy) if policy["cleanup_enabled"] else set()


# The inventory


def run_sizes(connection: sqlite3.Connection, accounts: Collection[str]) -> dict[tuple[str, str], int]:
    """Return what the agents reported about the size of their runs."""
    sizes: dict[tuple[str, str], int] = {}
    for row in connection.execute(
        "SELECT c.username,e.run_id,e.payload FROM status_events e JOIN clients c ON c.id=e.client_id "
        "WHERE e.event='success' AND e.run_id IS NOT NULL"
    ):
        if row["username"] in accounts:
            try:
                sizes[(row["username"], row["run_id"])] = int(json.loads(row["payload"])["logical_run_bytes"])
            except (KeyError, TypeError, ValueError):
                continue
    return sizes


def enter_runs(
    target_id: int | None, runs: dict[tuple[str, str], float | None],
    may_be_gone: Callable[[sqlite3.Row], bool], unread: Collection[str] = (),
) -> None:
    """Bring the inventory of one place in line with the runs that are there.

    A complete run nobody was supposed to delete, as ``may_be_gone`` tells,
    stays visible as missing. Nothing is known about the accounts in
    ``unread``, so theirs stay as they are.
    """
    with db() as connection:
        if target_id is not None:
            # Theirs are compared file by file, and some are being written or deleted right now.
            outside = outside_accounts(connection)
            runs = {key: finished for key, finished in runs.items() if key[0] not in outside}
            unread = {*unread, *outside}
        known = {(row["slug"], row["run_id"]): row for row in connection.execute(
            "SELECT * FROM backups WHERE kind='server' AND target_id IS ?", (target_id,)
        ).fetchall() if row["slug"] not in unread}
        # Its deletion has begun and gets finished, whatever is left of it.
        going = {key for key, row in known.items() if row["state"] == "deleting"}
        runs = {key: finished for key, finished in runs.items() if key not in going}
        known = {key: row for key, row in known.items() if key not in going}
        unsized = {account for (account, run), finished in runs.items()
                   if finished is not None and (not (row := known.get((account, run))) or row["size_bytes"] is None)}
        sizes = run_sizes(connection, unsized) if unsized else {}
        for (account, run), finished in runs.items():
            completed = datetime.fromtimestamp(finished, timezone.utc).isoformat() if finished is not None else None
            connection.execute(
                "INSERT INTO backups(kind,slug,run_id,target_id,state,completed_at,size_bytes,first_seen_at,seen_at) "
                "VALUES('server',?,?,?,?,?,?,?,?) ON CONFLICT(kind,slug,run_id,COALESCE(target_id,0)) DO UPDATE SET "
                "state=excluded.state,completed_at=excluded.completed_at,note='',"
                "size_bytes=COALESCE(excluded.size_bytes,size_bytes),seen_at=excluded.seen_at",
                (account, run, target_id, "stored" if completed else "incomplete", completed,
                 sizes.get((account, run)), now_iso(), now_iso()),
            )
        for key, row in known.items():
            if key in runs:
                continue
            if row["state"] in ("stored", "missing") and not may_be_gone(row):
                connection.execute(
                    "UPDATE backups SET state='missing',note='Am Ziel nicht mehr gefunden' WHERE id=?", (row["id"],))
            else:
                connection.execute("DELETE FROM backups WHERE id=?", (row["id"],))


def index_homes() -> None:
    """Refresh the inventory of the server backups on this host."""
    runs, kept, problem = source_runs(account_prefix())
    if problem:
        LOG.warning("Server-Backups nicht indiziert: %s", problem)
        return
    enter_runs(
        None, {(account, run): finished for account, found in runs.items() for run, finished in found.items()},
        lambda _row: True, unread=set(kept) - set(runs),
    )


def index_target(target: sqlite3.Row) -> int | None:
    """Read the server backups at a target and return how many are complete; None if nothing was looked at."""
    target_id = int(target["id"])
    with db() as connection:
        if connection.execute(
            "SELECT 1 FROM storage_jobs WHERE target_id=? AND status='running'", (target_id,)
        ).fetchone():
            # It rearranges what would be read, and it enters the result itself.
            return None
        wanted = connection.execute(
            "SELECT 1 FROM backup_policy_copies WHERE target_id=? UNION ALL "
            "SELECT 1 FROM backups WHERE kind='server' AND target_id=?", (target_id, target_id)).fetchone()
    if not wanted or obstacle(target):
        return None
    with connected(target) as remote:
        runs = mirror.parse_runs(remote.ask(mirror.runs_command(remote.path, account_prefix())))
    enter_runs(target_id, runs, lambda _row: False)
    return sum(finished is not None for finished in runs.values())


# The jobs


def load_copies(connection: sqlite3.Connection, where: str = "1=1", *params: Any) -> list[sqlite3.Row]:
    return connection.execute(COPY_QUERY + f"WHERE {where} ORDER BY p.name,t.name", params).fetchall()


def queue_job(
    connection: sqlite3.Connection, target_id: int, copy_ids: Iterable[int], mode: str,
    requested_by: int | None = None, *, account: str = "",
) -> int | None:
    """Queue a job for a target; None if it already has one."""
    if connection.execute(
        "SELECT 1 FROM storage_jobs WHERE target_id=? AND status IN ('queued','running')", (target_id,)
    ).fetchone():
        return None
    return connection.execute(
        "INSERT INTO storage_jobs(target_id,kind,account,copy_ids,mode,status,requested_by,requested_at) "
        "VALUES(?,?,?,?,?,'queued',?,?)",
        (target_id, "remove" if account else "copy", account, json.dumps(sorted(copy_ids)), mode, requested_by, now_iso()),
    ).lastrowid


def lacking(copy: sqlite3.Row) -> bool:
    """Tell whether a target lacks a run that a copy after every backup should have brought there."""
    if copy["last_status"] not in (None, "success"):
        # Its marker may have arrived although one of the other files did not.
        return True
    plan = planned([copy])
    with db() as connection:
        there = {(row["slug"], row["run_id"]) for row in connection.execute(
            "SELECT slug,run_id FROM backups WHERE kind='server' AND target_id=? AND state='stored'", (copy["target_id"],)
        )}
    return bool(plan.problem) or any(
        (account, run) not in there for account, runs in plan.selection.items() for run in runs)


def enqueue_due() -> None:
    now = datetime.now(timezone.utc)
    with db() as connection:
        targets = {row["id"]: row for row in connection.execute("SELECT * FROM storage_targets").fetchall()}
        copies = load_copies(connection, "t.paused=0")
    due: dict[int, list[sqlite3.Row]] = {}
    for copy in copies:
        following = parsed_timestamp(copy["next_run_at"])
        if not copy["servers"] or (following and following.astimezone(timezone.utc) > now):
            continue
        # One that never ran is still being set up; any other shall fail and be noticed.
        if not copy["last_status"] and obstacle(targets[copy["target_id"]]):
            continue
        if copy["every_hours"] or lacking(copy):
            due.setdefault(int(copy["target_id"]), []).append(copy)
    for target_id, wanted in due.items():
        ids = {int(copy["id"]) for copy in wanted}
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            pending = connection.execute(
                "SELECT copy_ids FROM storage_jobs WHERE target_id=? AND kind='copy' AND status IN ('queued','running')",
                (target_id,),
            ).fetchone()
            if pending:
                # What it covers is done with it; the rest stays due until the target is free.
                ids &= set(json.loads(pending["copy_ids"]))
            elif not queue_job(connection, target_id, ids, "scheduled"):
                continue
            for copy in wanted:
                if copy["id"] in ids:
                    pause = timedelta(hours=copy["every_hours"]) if copy["every_hours"] \
                        else timedelta(minutes=FOLLOW_MINUTES)
                    connection.execute(
                        "UPDATE backup_policy_copies SET next_run_at=? WHERE id=?", ((now + pause).isoformat(), copy["id"]))


def claim_job() -> sqlite3.Row | None:
    """Take the next job. There is one at a time: this host has one disk and one line for all of them."""
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if connection.execute("SELECT 1 FROM storage_jobs WHERE status='running'").fetchone():
            return None
        # One for a target that is held waits until it goes on.
        job = connection.execute(
            "SELECT j.id FROM storage_jobs j JOIN storage_targets t ON t.id=j.target_id "
            "WHERE j.status='queued' AND t.paused=0 ORDER BY j.id LIMIT 1").fetchone()
        if not job:
            return None
        connection.execute(
            "UPDATE storage_jobs SET status='running',started_at=? WHERE id=?", (now_iso(), job["id"]))
        return connection.execute("SELECT * FROM storage_jobs WHERE id=?", (job["id"],)).fetchone()


def note_result(connection: sqlite3.Connection, copy_ids: Collection[int], status: str, summary: str) -> None:
    """Enter the result of a job at its copies and pull the next attempt forward if it failed."""
    marks = ",".join("?" for _ in copy_ids)
    connection.execute(
        f"UPDATE backup_policy_copies SET last_status=?,last_run_at=?,last_message=?,"
        f"last_success_at=CASE WHEN ?='success' THEN ? ELSE last_success_at END WHERE id IN ({marks})",
        (status, now_iso(), summary[:1000], status, now_iso(), *copy_ids),
    )
    if status != "success":
        retry_at = (datetime.now(timezone.utc) + timedelta(hours=RETRY_HOURS)).isoformat()
        connection.execute(
            # A copy after every backup waits as long too; it would fail every few minutes otherwise.
            f"UPDATE backup_policy_copies SET next_run_at=? WHERE id IN ({marks}) AND (next_run_at>? OR every_hours=0)",
            (retry_at, *copy_ids, retry_at),
        )


def finish_job(
    job: sqlite3.Row, status: str, *, summary: str, output: str = "",
    exit_code: int | None = None, transferred: int | None = None,
) -> None:
    with db() as connection:
        connection.execute(
            "UPDATE storage_jobs SET status=?,finished_at=?,exit_code=?,transferred_bytes=?,summary=?,output=? WHERE id=?",
            (status, now_iso(), exit_code, transferred, summary[:1000], output[-OUTPUT_LIMIT:], job["id"]),
        )
        note_result(connection, json.loads(job["copy_ids"]), status, summary)
        connection.execute(
            "DELETE FROM storage_jobs WHERE id IN "
            "(SELECT id FROM storage_jobs WHERE target_id=? ORDER BY id DESC LIMIT -1 OFFSET ?)",
            (job["target_id"], JOBS_KEPT),
        )


def reset_interrupted() -> None:
    """Close the jobs the last process did not finish."""
    summary = "Portal wurde waehrend des Laufs beendet"
    with db() as connection:
        for job in connection.execute("SELECT * FROM storage_jobs WHERE status='running'").fetchall():
            connection.execute(
                "UPDATE storage_jobs SET status='interrupted',finished_at=?,summary=? WHERE id=?",
                (now_iso(), summary, job["id"]),
            )
            note_result(connection, json.loads(job["copy_ids"]), "interrupted", summary)


class Refused(RuntimeError):
    """A job that did not start; whatever lies at the target stays as it is."""


class Transfer:
    """One copy job while it runs."""

    def __init__(self, job: sqlite3.Row, remote: Remote, copies: list[sqlite3.Row]) -> None:
        self.job, self.remote, self.copies = job, remote, copies
        self.sections: list[str] = []
        self.removed: list[str] = []
        self.busy = False
        self.quota = int(remote.target["quota_bytes"]) if remote.target["quota_bytes"] else None

    def publish(self, *more: str) -> None:
        """Make the output of the running job visible right away."""
        try:
            with db() as connection:
                connection.execute(
                    "UPDATE storage_jobs SET output=? WHERE id=?",
                    ("\n".join(part for part in (*self.sections, *more) if part)[-OUTPUT_LIMIT:], self.job["id"]),
                )
        except sqlite3.Error:
            LOG.debug("Zwischenstand der Kopie konnte nicht gespeichert werden", exc_info=True)

    def free_space(self) -> int | None:
        try:
            total, free = mirror.parse_disk_usage(self.remote.ask(mirror.disk_usage_command(self.remote.path), 60))
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            self.sections.append(f"Zielspeicher konnte nicht gelesen werden: {exc}")
            return None
        with db() as connection:
            connection.execute(
                "UPDATE storage_targets SET total_bytes=?,free_bytes=?,space_checked_at=? WHERE id=?",
                (total, free, now_iso(), self.job["target_id"]),
            )
        self.sections.append(f"Zielspeicher: {format_size(free)} frei von {format_size(total)}")
        return free

    def used_space(self) -> int | None:
        try:
            used = mirror.parse_used_space(
                self.remote.ask(mirror.used_space_command(self.remote.path), DU_TIMEOUT_SECONDS))
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            self.sections.append(f"Belegter Platz konnte nicht gemessen werden: {exc}")
            return None
        with db() as connection:
            connection.execute(
                "UPDATE storage_targets SET used_bytes=?,used_checked_at=? WHERE id=?",
                (used, now_iso(), self.job["target_id"]),
            )
        self.sections.append(
            f"Von RAVEN belegt: {format_size(used)}" + (f" von {format_size(self.quota)} Kontingent" if self.quota else ""))
        return used

    def check_room(self) -> None:
        """Refuse a target that is full.

        Some hosts show the whole disk of their hypervisor; the quota is what
        the provider actually grants, so it is checked before the transfer.
        """
        free = self.free_space()
        used = self.used_space() if self.quota else None
        _total, usable = mirror.effective_space(None, free, used, self.quota)
        if usable is None or usable >= MIN_FREE_BYTES:
            return
        if self.quota and used is not None and (free is None or self.quota - used <= free):
            raise Refused(f"Speicherkontingent auf {self.remote.host} ist ausgeschöpft "
                          f"({format_size(used)} von {format_size(self.quota)} belegt); nichts kopiert")
        raise Refused(f"Zielspeicher auf {self.remote.host} ist voll ({format_size(free)} frei); nichts kopiert")

    def describe(self, plan: Plan) -> None:
        if plan.selection:
            self.sections.append("Stände je Server:\n" + "\n".join(
                f"{account}: {', '.join(runs)}" for account, runs in sorted(plan.selection.items())))
        if plan.kept:
            self.sections.append("Nicht abgeglichen:\n" + "\n".join(
                f"{account}: {reason}, Kopie bleibt unverändert" for account, reason in sorted(plan.kept.items())))

    def seed(self, plan: Plan) -> None:
        """Let every new run start from the newest one at the target."""
        process = self.remote.run(mirror.seed_command(self.remote.path, plan.selection))
        seeded, present = mirror.parse_seed_output(process.stdout)
        if present:
            self.sections.append(
                f"Bereits auf dem Ziel vorhanden, wird nur abgeglichen ({len(present)}):\n" + "\n".join(present))
        if seeded:
            self.sections.append(f"Als Basis vom vorherigen Stand übernommen ({len(seeded)}):\n" + "\n".join(seeded))
        elif not present:
            self.sections.append("Kein vorheriger Stand als Basis übernommen")
        if process.returncode != 0:
            self.sections.append(f"Vorbereitung auf dem Ziel endete mit Status {process.returncode}: {process.stderr.strip()}")

    def transfer(self, plan: Plan) -> tuple[int, str]:
        command = mirror.rsync_command(
            source_path=str(HOME_ROOT), remote_path=self.remote.path, selection=plan.selection,
            keep_others=plan.keep_others, former=plan.former, bandwidth_mbytes=self.remote.target["bandwidth_mbytes"], **self.remote.transport,
        )
        LOG.info("Kopie nach %s gestartet", self.remote.target["name"])
        self.publish("rsync laeuft ...")
        code, output = run_streaming(command, TIMEOUT_SECONDS, self.publish)
        self.sections.append(output.strip())
        self.publish()
        return code, output

    def runs_there(self) -> dict[tuple[str, str], float | None]:
        return mirror.parse_runs(self.remote.ask(mirror.runs_command(self.remote.path, account_prefix())))

    def leave_complete(self, plan: Plan) -> None:
        """Take out of a copy with a retention of its own what is complete there already.

        This host may remove such a run at any moment, and the transfer must
        not follow. After a failure everything is compared once more.
        """
        settled = [account for account in plan.keep_others if plan.copies[account]["last_status"] == "success"]
        if not settled:
            return
        there = self.runs_there()
        for account in settled:
            runs = plan.selection[account]
            plan.selection[account] = [run for run in runs if there.get((account, run)) is None] or runs[-1:]

    def may_be_gone(self, plan: Plan, removed: Collection[str]) -> Callable[[sqlite3.Row], bool]:
        """Return what tells whether this job, or the retention it follows, is why a run is not there any more."""
        def told(row: sqlite3.Row) -> bool:
            account, run = str(row["slug"]), str(row["run_id"])
            if account not in plan.selection:
                return False
            copy = plan.copies[account]
            if run in plan.former.get(account, ()):
                return f"{account}/{run}" in removed
            if copy["keep"] != "days":
                return run not in plan.selection[account] or not (HOME_ROOT / account / run / mirror.MARKER).is_file()
            completed = parsed_timestamp(row["completed_at"])
            return f"{account}/{run}" in removed or bool(
                completed and completed.timestamp() < time.time() - int(copy["keep_days"]) * 86400)
        return told

    def expire(self, plan: Plan, there: dict[tuple[str, str], float | None]) -> dict[tuple[str, str], float | None]:
        """Apply the retention of the copies that have one of their own, and that of former main places; return what is left."""
        self.removed = []
        going: list[tuple[str, str]] = []
        for account in plan.keep_others:
            runs = {run: finished for (owner, run), finished in there.items() if owner == account}
            old = expired_runs(runs, plan.copies[account])
            # Without its marker it is the rest of a transfer whose source is gone by now.
            old |= {run for run, finished in runs.items() if finished is None}
            going += [(account, run) for run in sorted(old - set(plan.selection[account]))]
        going += [(account, run) for account, runs in sorted(plan.outlived.items()) for run in sorted(runs) if (account, run) in there]
        if not going:
            return there
        self.removed = removed = self.remote.ask(mirror.remove_runs_command(self.remote.path, going)).split()
        self.sections.append(f"Nach Ablauf der Frist entfernt ({len(removed)}):\n" + "\n".join(removed))
        return {key: finished for key, finished in there.items() if "/".join(key) not in removed}

    def execute(self) -> tuple[str, str, int | None, int | None]:
        """Bring the target in line with its copies; return status, summary, exit code and transferred bytes."""
        self.check_room()
        with HELD_LOCK:
            plan = planned(self.copies)
            for account in HELD:
                if plan.copies.pop(account, None):
                    self.busy = True
                    plan.selection.pop(account, None)
                    plan.kept[account] = "wird gerade noch ausgelagert"
            mine = set(plan.copies)
            HELD.update(dict.fromkeys(mine, "copies"))
        try:
            return self.bring(plan)
        finally:
            with HELD_LOCK:
                for account in mine:
                    del HELD[account]

    def bring(self, plan: Plan) -> tuple[str, str, int | None, int | None]:
        if plan.problem:
            raise Refused(f"{plan.problem}; nichts kopiert, die Kopien bleiben unverändert")
        self.leave_complete(plan)
        self.describe(plan)
        skipped = f"; nicht abgeglichen: {shortened(plan.kept)}" if plan.kept else ""
        if not plan.selection:
            return "success", f"Nichts zu kopieren{skipped}", None, 0
        self.seed(plan)
        code, output = self.transfer(plan)
        transferred = mirror.parse_transferred_bytes(output)
        # rsync reports 24 when a file vanished on the way; this host does that whenever it cleans up.
        if code not in {0, 24}:
            self.used_space()
            return "failure", f"rsync endete mit Status {code}", code, transferred
        there = self.expire(plan, self.runs_there())
        enter_runs(int(self.job["target_id"]), there, self.may_be_gone(plan, self.removed))
        absent = [
            f"{account}/{run}" for account, runs in plan.selection.items() for run in runs
            if there.get((account, run)) is None and (HOME_ROOT / account / run / mirror.MARKER).is_file()
        ]
        used = self.used_space()
        summary = f"Kopie nach {self.remote.host} abgeschlossen" + transfer_note(transferred, output) + skipped
        if absent:
            return "failure", f"Am Ziel nicht vollständig: {shortened(absent)}", code, transferred
        if self.quota and used is not None and used > self.quota:
            # The provider may suspend a box beyond its quota, so this alarms although the data arrived.
            summary += f"; Speicherkontingent überschritten: {format_size(used)} von {format_size(self.quota)} belegt"
            return "failure", summary, code, transferred
        return "success", summary, code, transferred


def has_copy(connection: sqlite3.Connection, account: str, target_id: int) -> bool:
    """Tell whether a server still goes to a target, as its main place or as a copy."""
    return connection.execute(
        "SELECT 1 FROM clients s JOIN backup_policies p ON p.id=s.policy_id WHERE s.username=? "
        f"AND ({MAIN_TARGET}=? OR EXISTS (SELECT 1 FROM backup_policy_copies c WHERE c.policy_id=p.id AND c.target_id=?))",
        (account, target_id, target_id),
    ).fetchone() is not None


def remove_account(job: sqlite3.Row, target: sqlite3.Row) -> str:
    """Delete what a target still holds of a server that does not go there any more."""
    account = str(job["account"])
    with held(account, "copies") as free:
        with db() as connection:
            covered = has_copy(connection, account, int(job["target_id"]))
            runs = [str(row["run_id"]) for row in connection.execute(
                "SELECT run_id FROM backups WHERE kind='server' AND slug=? AND target_id=? ORDER BY run_id",
                (account, job["target_id"]))]
        if covered or not free or not account.startswith(account_prefix()):
            raise Refused(f"{account} wird weiterhin hierher gesichert; nichts gelöscht")
        if obstacle(target):
            # Without a shell there only what RAVEN knows of can go.
            with connect(target, COPY_STOP) as there:
                for run_id in runs:
                    remove_folder(there, f"{account}/{run_id}", mirror.MARKER)
        else:
            with connected(target) as remote:
                remote.ask(mirror.remove_account_command(remote.path, account))
    with db() as connection:
        connection.execute(
            "DELETE FROM backups WHERE kind='server' AND slug=? AND target_id=?", (account, job["target_id"]))
    return f"Alle Stände von {account} am Ziel gelöscht"


def execute_job(job: sqlite3.Row) -> None:
    with db() as connection:
        target = connection.execute("SELECT * FROM storage_targets WHERE id=?", (job["target_id"],)).fetchone()
        ids = json.loads(job["copy_ids"])
        copies = load_copies(connection, f"c.target_id=? AND c.id IN ({','.join('?' for _ in ids)})", job["target_id"], *ids)
    if not target:
        # Its jobs went with it.
        return
    if job["kind"] == "copy" and not copies:
        finish_job(job, "failure", summary="Diese Kopien sind in keiner Policy mehr eingetragen")
        return
    transfer: Transfer | None = None

    def output(*more: str) -> str:
        return "\n\n".join([*(transfer.sections if transfer else []), *more])

    try:
        if job["kind"] == "remove":
            finish_job(job, "success", summary=remove_account(job, target))
            return
        with connected(target) as remote:
            transfer = Transfer(job, remote, copies)
            status, summary, code, transferred = transfer.execute()
        finish_job(job, status, summary=summary, output=output(), exit_code=code, transferred=transferred)
        if transfer.busy:
            soon = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
            with db() as connection:
                connection.execute(
                    f"UPDATE backup_policy_copies SET next_run_at=? WHERE next_run_at>? AND id IN ({','.join('?' for _ in ids)})",
                    (soon, soon, *ids))
        LOG.info("Kopie nach %s beendet: %s", target["name"], summary)
    except subprocess.TimeoutExpired as exc:
        partial = exc.output.decode("utf-8", "replace") if isinstance(exc.output, bytes) else (exc.output or "")
        finish_job(job, "failure", exit_code=124, output=output(partial),
                   summary=f"Zeitlimit von {exc.timeout:.0f} Sekunden ueberschritten")
        LOG.error("Kopie nach %s hat das Zeitlimit ueberschritten", target["name"])
    except Refused as exc:
        finish_job(job, "failure", summary=str(exc), output=output())
        LOG.error("Kopie nach %s: %s", target["name"], exc)
    except Exception as exc:
        finish_job(job, "failure", exit_code=2, summary=f"{type(exc).__name__}: {exc}", output=output())
        LOG.exception("Kopie nach %s fehlgeschlagen", target["name"])


def transfer_note(transferred: int | None, output: str) -> str:
    """Describe what a finished transfer changed at the target.

    "0 B uebertragen" alone reads like a failure, although it only means that
    everything was there already.
    """
    created, deleted = mirror.parse_file_counts(output)
    if transferred == 0 and not created:
        note = ", Ziel war bereits aktuell"
    elif transferred is not None:
        note = f", {format_size(transferred)} uebertragen"
    else:
        note = ""
    if deleted:
        count = f"{deleted:,}".replace(",", ".")
        note += f", {count} Einträge auf dem Ziel gelöscht"
    return note


def run_streaming(command: list[str], timeout: int, publish: Any) -> tuple[int, str]:
    """Run a command and hand its output on while it is still running.

    Output is read in chunks rather than by line so a carriage return progress
    display arrives as well, and only the tail is kept so a chatty transfer
    cannot grow without a bound.
    """
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
    timed_out = threading.Event()
    timer = threading.Timer(timeout, lambda: (timed_out.set(), process.kill()))
    timer.start()
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    lines: list[str] = []
    pending = ""
    size = 0
    truncated = False
    published_at = 0.0

    def collected() -> str:
        body = "\n".join(lines)
        return "[... aeltere Zeilen wegen Groessenlimit entfernt ...]" + "\n" + body if truncated else body

    try:
        assert process.stdout is not None
        while True:
            data = os.read(process.stdout.fileno(), 65536)
            if not data:
                break
            pending += decoder.decode(data)
            *complete, pending = re.split(r"\r\n|\r|\n", pending)
            for line in complete:
                lines.append(line)
                size += len(line) + 1
            while size > OUTPUT_LIMIT and lines:
                size -= len(lines.pop(0)) + 1
                truncated = True
            now = time.monotonic()
            if complete and now - published_at >= PUBLISH_SECONDS:
                published_at = now
                publish(collected())
        if pending.strip():
            lines.append(pending)
        return_code = process.wait(timeout=60)
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
            process.wait()
        if process.stdout:
            process.stdout.close()
    if timed_out.is_set():
        raise subprocess.TimeoutExpired(command, timeout, output=collected().encode("utf-8", "replace"))
    return return_code, collected()


def copy_loop() -> None:
    indexed_at = float("-inf")
    while not COPY_STOP.is_set():
        try:
            if time.monotonic() - indexed_at >= HOMES_SECONDS:
                indexed_at = time.monotonic()
                index_homes()
            enqueue_due()
            if job := claim_job():
                execute_job(job)
                continue
        except Exception:
            LOG.exception("Kopier-Worker fehlgeschlagen")
        COPY_WAKEUP.wait(30)
        COPY_WAKEUP.clear()


def checker_copy_states() -> dict[str, Any]:
    """Return the worst copy of every target, so that one that fails or stays out alarms like a stale backup."""
    now = datetime.now(timezone.utc)
    worst: dict[str, tuple[tuple[bool, float], dict[str, Any]]] = {}
    with db() as connection:
        missing = {row["target_id"]: row["n"] for row in connection.execute(
            "SELECT target_id,COUNT(*) AS n FROM backups WHERE kind='server' AND state='missing' GROUP BY target_id")}
        copies = [copy for copy in load_copies(connection, "t.paused=0") if copy["active_servers"]]
    for copy in copies:
        interval = int(copy["every_hours"] or copy["policy_interval_hours"])
        success = parsed_timestamp(copy["last_success_at"])
        overdue = (now - success).total_seconds() / 3600 - 2 * interval if success else 0.0
        rank = (copy["last_status"] in ("failure", "interrupted"), overdue)
        name = str(copy["target_name"])
        if name not in worst or rank > worst[name][0]:
            worst[name] = (rank, {
                "name": name, "interval_hours": interval, "last_status": copy["last_status"],
                "last_message": copy["last_message"], "last_run_at": copy["last_run_at"],
                "last_success_at": copy["last_success_at"], "missing": missing.get(copy["target_id"], 0),
            })
    return {"copies": [state for _rank, state in worst.values()]}
