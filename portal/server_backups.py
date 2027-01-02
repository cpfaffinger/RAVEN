"""The backup of a whole server: an entry of its own next to the applications, at most one per server.

A server without one is complete: its agent polls, and its applications are
backed up. What the agent reported about its runs stays with the server.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any

import backup_schedule

from core import now_iso, parsed_timestamp


# The servers (s) that have a backup (g), with its policy (p). Joined, never merged into the server itself.
SERVERS = (
    "clients s JOIN server_backups g ON g.client_id=s.id JOIN backup_policies p ON p.id=g.policy_id"
)
# The target such a backup has as its main place; nothing stands for this host.
MAIN_TARGET = "NULLIF(COALESCE(g.target_override,p.target_id,0),0)"
# Every server with what its backup says; without one policy_id is empty.
CLIENT_QUERY = (
    "SELECT c.*,g.policy_id,g.target_override,g.retention_error,g.active AS backup_active,g.since AS backup_since "
    "FROM clients c LEFT JOIN server_backups g ON g.client_id=c.id "
)


class BackupError(Exception):
    """Something about a backup that is not possible right now, said for people."""


def load_client(connection: sqlite3.Connection, client_id: int) -> sqlite3.Row | None:
    return connection.execute(CLIENT_QUERY + "WHERE c.id=?", (client_id,)).fetchone()


def renew_config(connection: sqlite3.Connection, client_id: int) -> None:
    """Let the agent fetch its configuration again; it names the policy."""
    connection.execute(
        "UPDATE clients SET agent_config_version=agent_config_version+1,agent_config_updated_at=? WHERE id=?",
        (now_iso(), client_id),
    )


def renew_policy_configs(connection: sqlite3.Connection, policy_id: int) -> None:
    connection.execute(
        "UPDATE clients SET agent_config_version=agent_config_version+1,agent_config_updated_at=? "
        "WHERE id IN (SELECT client_id FROM server_backups WHERE policy_id=?)",
        (now_iso(), policy_id),
    )


def create(connection: sqlite3.Connection, client_id: int, policy_id: int) -> None:
    """Give a server its backup; what an earlier one left behind belongs to it again."""
    try:
        connection.execute(
            "INSERT INTO server_backups(client_id,policy_id,since,created_at,updated_at) VALUES(?,?,?,?,?)",
            (client_id, policy_id, now_iso(), now_iso(), now_iso()),
        )
    except sqlite3.IntegrityError as exc:
        raise BackupError("Dieser Server hat bereits eine Sicherung; je Server gibt es höchstens eine") from exc
    allow_retry(connection, client_id)
    renew_config(connection, client_id)


def allow_retry(connection: sqlite3.Connection, client_id: int) -> None:
    """Let the current slot start once more even if it has failed before; somebody just asked for backups."""
    connection.execute(
        "UPDATE backup_commands SET schedule_key=NULL WHERE client_id=? AND status IN ('failure','skipped')", (client_id,))


def assign_policy(connection: sqlite3.Connection, client_id: int, policy_id: int) -> None:
    connection.execute(
        "UPDATE server_backups SET policy_id=?,updated_at=? WHERE client_id=?", (policy_id, now_iso(), client_id))
    renew_config(connection, client_id)


def set_active(connection: sqlite3.Connection, client_id: int, active: bool) -> None:
    """Pause a backup or let it go on. A run that has begun is finished either way."""
    changed = connection.execute(
        "UPDATE server_backups SET active=?,since=CASE WHEN ? THEN ? ELSE since END,updated_at=? "
        "WHERE client_id=? AND active<>?", (active, active, now_iso(), now_iso(), client_id, active)).rowcount
    if active and changed:
        allow_retry(connection, client_id)
    if not active:
        # Taken back, not refused: the same slot may come up again once the backup goes on.
        connection.execute(
            "DELETE FROM backup_commands WHERE client_id=? AND status='queued' AND reason='schedule'", (client_id,))


def release_claims(connection: sqlite3.Connection, client_id: int, before: str) -> None:
    """Offer orders again that an agent took and never began, unless their backup was paused since."""
    connection.execute(
        "DELETE FROM backup_commands WHERE client_id=? AND status='claimed' AND claimed_at<? AND reason='schedule' "
        "AND NOT EXISTS (SELECT 1 FROM server_backups g WHERE g.client_id=backup_commands.client_id AND g.active=1)",
        (client_id, before))
    connection.execute(
        "UPDATE backup_commands SET status='queued',claimed_at=NULL,message='Claim timeout; erneut freigegeben' "
        "WHERE client_id=? AND status='claimed' AND claimed_at<?", (client_id, before))


def running(connection: sqlite3.Connection, client_id: int) -> bool:
    return connection.execute(
        "SELECT 1 FROM backup_commands WHERE client_id=? AND status IN ('claimed','running') UNION ALL "
        "SELECT 1 FROM clients WHERE id=? AND last_event='started' LIMIT 1", (client_id, client_id),
    ).fetchone() is not None


def remove(connection: sqlite3.Connection, client_id: int) -> None:
    """Forget the backup of a server. What it stored stays where it is, and nobody cleans up there any more."""
    if running(connection, client_id):
        raise BackupError("Das Backup dieses Servers läuft gerade")
    connection.execute("DELETE FROM backup_commands WHERE client_id=? AND status='queued'", (client_id,))
    connection.execute("DELETE FROM server_backups WHERE client_id=?", (client_id,))
    renew_config(connection, client_id)


def awaited(client: Any, interval_hours: int, offset_minutes: int, now: datetime | None = None) -> bool:
    """Tell whether an old or missing backup of a server is worth an alarm.

    Not without a backup, not while it is paused, and not before a new one had
    the time its policy allows.
    """
    if client["policy_id"] is None or not client["backup_active"] or not client["active"]:
        return False
    since = parsed_timestamp(client["backup_since"])
    if not since:
        return True
    last_success = parsed_timestamp(client["last_success_at"])
    if last_success and last_success >= since:
        return True
    grace = timedelta(hours=backup_schedule.checker_max_age_hours(interval_hours, offset_minutes))
    return (now or datetime.now(timezone.utc)) - since > grace
