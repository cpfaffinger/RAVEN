"""The scheduler, checker, snapshot and storage loops and the work they execute."""

from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import stat as statlib
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import application_inventory
import applications
import backup_schedule
import copies
import server_backups
import snapshots
from runtime_config import effective_settings
from snapshot_providers import PROVIDERS

from core import (
    CHECKER_CONFIG_PATH, CHECKER_CONFIG_SECTION, CHECKER_SCRIPT, CONFIG, HOME_ROOT, LOG,
    checker_cleanup_configuration, db, decrypt_deployment_token, format_size,
    now_iso, parsed_timestamp, smtp_configuration,
)


SCHEDULER_STOP = threading.Event()
CHECKER_STOP = threading.Event()
CHECKER_WAKEUP = threading.Event()
SNAPSHOT_STOP = threading.Event()
SNAPSHOT_WAKEUP = threading.Event()
STORAGE_STOP = threading.Event()
STORAGE_WAKEUP = threading.Event()
STORAGE_STATE_LOCK = threading.Lock()
STORAGE_STATE: dict[str, Any] = {
    "running": False, "started_at": None, "finished_at": None,
    "measured": 0, "errors": 0, "message": "Noch keine Messung",
}

SNAPSHOT_RETRY_HOURS = 2
SNAPSHOT_INTERVAL_HOURS = 24
SILENT_AGENT_HOURS = 48


def policy_payload(connection: sqlite3.Connection, policy_id: int | None) -> dict[str, Any]:
    policy = connection.execute(
        "SELECT * FROM backup_policies WHERE id=? AND active=1",
        (policy_id,),
    ).fetchone()
    if not policy:
        raise RuntimeError("Client besitzt keine aktive Backup-Policy")
    paths = connection.execute(
        "SELECT source_path,target_name,mode FROM policy_paths WHERE policy_id=? ORDER BY sort_order,id",
        (policy["id"],),
    ).fetchall()
    exclusions = connection.execute(
        "SELECT pattern FROM policy_exclusions WHERE policy_id=? ORDER BY sort_order,id", (policy["id"],)
    ).fetchall()
    return {
        "id": policy["id"],
        "name": policy["name"],
        "mariadb_enabled": bool(policy["mariadb_databases_enabled"] or policy["mariadb_users_enabled"]),
        "mariadb_databases_enabled": bool(policy["mariadb_databases_enabled"]),
        "mariadb_users_enabled": bool(policy["mariadb_users_enabled"]),
        "postgresql_databases_enabled": bool(policy["postgresql_databases_enabled"]),
        "postgresql_roles_enabled": bool(policy["postgresql_roles_enabled"]),
        "crontab_enabled": bool(policy["crontab_enabled"]),
        "sqlite_enabled": bool(policy["sqlite_enabled"]),
        "docker_volumes_enabled": bool(policy["docker_volumes_enabled"]),
        "schedule_hour": int(policy["schedule_hour"]),
        "schedule_minute": int(policy["schedule_minute"]),
        "interval_hours": int(policy["interval_hours"]),
        "start_offset_minutes": int(policy["start_offset_minutes"]),
        "mail_on_success": bool(policy["mail_on_success"]),
        "mail_on_failure": bool(policy["mail_on_failure"]),
        "mail_on_skipped": bool(policy["mail_on_skipped"]),
        "cleanup_enabled": bool(policy["cleanup_enabled"]),
        "retention_days": int(policy["retention_days"]),
        "minimum_snapshots_to_keep": int(policy["minimum_snapshots_to_keep"]),
        "paths": [dict(row) for row in paths],
        "exclude_patterns": [row["pattern"] for row in exclusions],
    }


# What an agent without a backup of its server is told: nothing to save, and nothing to report about it.
NO_POLICY: dict[str, Any] = {
    "id": 0, "name": "", "mariadb_enabled": False, "mariadb_databases_enabled": False, "mariadb_users_enabled": False,
    "postgresql_databases_enabled": False, "postgresql_roles_enabled": False, "crontab_enabled": False,
    "sqlite_enabled": False, "docker_volumes_enabled": False, "mail_on_success": False, "mail_on_failure": False,
    "mail_on_skipped": False, "paths": [], "exclude_patterns": [],
}


def policy_schedule(connection: sqlite3.Connection, policy_id: int | None) -> tuple[int, int, int, int]:
    """Return hour, minute, interval and start offset of a policy with defaults."""
    policy = connection.execute(
        "SELECT schedule_hour,schedule_minute,interval_hours,start_offset_minutes "
        "FROM backup_policies WHERE id=?",
        (policy_id,),
    ).fetchone()
    if not policy:
        defaults = effective_settings(CONFIG)
        return (
            int(defaults["default_schedule_hour"]),
            int(defaults["default_schedule_minute"]),
            int(defaults["default_interval_hours"]),
            0,
        )
    return (
        int(policy["schedule_hour"]),
        int(policy["schedule_minute"]),
        int(policy["interval_hours"]),
        int(policy["start_offset_minutes"]),
    )


def client_schedule_state(
    connection: sqlite3.Connection, client: sqlite3.Row, now: datetime | None = None
) -> dict[str, Any] | None:
    """Return the live schedule of a server's backup including its next due time, or None if it has no backup."""
    if client["policy_id"] is None:
        return None
    hour, minute, interval_hours, offset = policy_schedule(connection, client["policy_id"])
    state = backup_schedule.schedule_state(
        now or backup_schedule.local_time(datetime.now().astimezone()),
        parsed_timestamp(client["last_success_at"]),
        hour,
        minute,
        interval_hours,
        offset,
        str(client["slug"]),
    )
    state["description"] = backup_schedule.describe(hour, minute, interval_hours, offset)
    state["next_due_display"] = datetime.fromisoformat(state["next_due_at"]).strftime("%d.%m.%Y %H:%M")
    return state


def order_backup(
    connection: sqlite3.Connection, client: sqlite3.Row, reason: str, force: bool, user_id: int | None = None,
) -> int:
    """Queue a backup of a whole server because somebody asked for it, and return the order."""
    return int(connection.execute(
        "INSERT INTO backup_commands(client_id,reason,status,force,due_at,policy_snapshot,requested_by,requested_at) "
        "VALUES(?,?,'queued',?,?,?,?,?)",
        (
            client["id"], reason, force, client_schedule_state(connection, client)["current_slot"],
            json.dumps(policy_payload(connection, client["policy_id"]), ensure_ascii=False), user_id, now_iso(),
        ),
    ).lastrowid)


def enqueue_due_schedules() -> None:
    local_now = backup_schedule.local_time(datetime.now().astimezone())
    with db() as connection:
        # Short intervals produce one bookkeeping row per slot; drop the old ones
        # so the command history stays readable and bounded.
        connection.execute(
            "DELETE FROM backup_commands WHERE status='satisfied' AND requested_at<?",
            ((local_now - timedelta(days=30)).isoformat(),),
        )
        clients = connection.execute(
            server_backups.CLIENT_QUERY + "WHERE c.active=1 AND g.active=1 AND c.agent_token_hash IS NOT NULL"
        ).fetchall()
        for client in clients:
            if connection.execute(
                "SELECT 1 FROM policy_cleanup_runs WHERE policy_id=? AND status IN ('queued','running')",
                (client["policy_id"],),
            ).fetchone():
                continue
            hour, minute, interval_hours, offset = policy_schedule(connection, client["policy_id"])
            plan = backup_schedule.slot_plan(
                local_now, hour, minute, interval_hours, offset, str(client["slug"])
            )
            current_slot = plan["window_start"]
            last_success = parsed_timestamp(client["last_success_at"])
            due = last_success is None or last_success < current_slot
            schedule_key = f"{client['id']}:{current_slot.isoformat()}"
            if connection.execute("SELECT 1 FROM backup_commands WHERE schedule_key=?", (schedule_key,)).fetchone():
                continue
            # With a start offset the slot opens before its planned moment; wait
            # for that moment so the sources do not all begin at once.
            if due and local_now < plan["planned_start"]:
                continue
            if not due:
                connection.execute(
                    "INSERT OR IGNORE INTO backup_commands(client_id,reason,status,due_at,schedule_key,"
                    "requested_at,finished_at,message) VALUES(?, 'schedule', 'satisfied', ?, ?, ?, ?, ?)",
                    (
                        client["id"], current_slot.isoformat(), schedule_key, now_iso(), now_iso(),
                        "Backup fuer dieses Intervall bereits erfolgreich",
                    ),
                )
                continue
            active = connection.execute(
                "SELECT 1 FROM backup_commands WHERE client_id=? AND status IN ('queued','claimed','running')",
                (client["id"],),
            ).fetchone()
            if active or client["last_event"] == "started":
                continue
            try:
                policy = policy_payload(connection, client["policy_id"])
            except RuntimeError as exc:
                # One host without a usable policy must not keep the others from starting.
                LOG.error("Kein geplantes Backup fuer %s: %s", client["slug"], exc)
                continue
            connection.execute(
                "INSERT OR IGNORE INTO backup_commands(client_id,reason,status,due_at,schedule_key,"
                "policy_snapshot,requested_at) VALUES(?, 'schedule', 'queued', ?, ?, ?, ?)",
                (
                    client["id"],
                    current_slot.isoformat(),
                    schedule_key,
                    json.dumps(policy, ensure_ascii=False),
                    now_iso(),
                ),
            )


def checker_next_time(interval_minutes: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=interval_minutes)).isoformat()


def enqueue_checker_run(mode: str, requested_by: int | None = None) -> int | None:
    if mode not in {"normal", "force", "dry_run", "smtp_check", "smtp_test"}:
        raise ValueError("Ungueltiger Checker-Modus")
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        active = connection.execute(
            "SELECT id FROM checker_runs WHERE status IN ('queued','running') ORDER BY id LIMIT 1"
        ).fetchone()
        cleanup_active = connection.execute(
            "SELECT id FROM policy_cleanup_runs WHERE status IN ('queued','running') ORDER BY id LIMIT 1"
        ).fetchone()
        if active or cleanup_active:
            return None
        cursor = connection.execute(
            "INSERT INTO checker_runs(mode,status,requested_by,requested_at) VALUES(?,'queued',?,?)",
            (mode, requested_by, now_iso()),
        )
        run_id = int(cursor.lastrowid)
    CHECKER_WAKEUP.set()
    return run_id


def enqueue_due_checker() -> None:
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        settings = connection.execute("SELECT * FROM checker_settings WHERE id=1").fetchone()
        if not settings or not settings["enabled"]:
            return
        due = parsed_timestamp(settings["next_run_at"])
        now = datetime.now(timezone.utc)
        if due and due.astimezone(timezone.utc) > now:
            return
        active = connection.execute(
            "SELECT 1 FROM checker_runs WHERE status IN ('queued','running')"
        ).fetchone()
        cleanup_active = connection.execute(
            "SELECT 1 FROM policy_cleanup_runs WHERE status IN ('queued','running')"
        ).fetchone()
        if not active and not cleanup_active:
            connection.execute(
                "INSERT INTO checker_runs(mode,status,requested_at) VALUES('normal','queued',?)",
                (now_iso(),),
            )
        interval = max(5, min(1440, int(settings["interval_minutes"])))
        connection.execute(
            "UPDATE checker_settings SET next_run_at=?,updated_at=? WHERE id=1",
            (checker_next_time(interval), now_iso()),
        )


def claim_checker_run() -> sqlite3.Row | None:
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if connection.execute("SELECT 1 FROM checker_runs WHERE status='running'").fetchone():
            return None
        if connection.execute("SELECT 1 FROM policy_cleanup_runs WHERE status='running'").fetchone():
            return None
        run = connection.execute(
            "SELECT * FROM checker_runs WHERE status='queued' ORDER BY id LIMIT 1"
        ).fetchone()
        if not run:
            return None
        connection.execute(
            "UPDATE checker_runs SET status='running',started_at=? WHERE id=? AND status='queued'",
            (now_iso(), run["id"]),
        )
        return connection.execute("SELECT * FROM checker_runs WHERE id=?", (run["id"],)).fetchone()


def write_run_payload(name: str, run: sqlite3.Row, payload: dict[str, Any]) -> Path:
    """Hand a root-only JSON payload to the checker process."""
    path = Path(f"/run/backup-portal-{name}-{os.getpid()}-{int(run['id'])}.json")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False)
        handle.write("\n")
    return path


def checker_snapshot_states() -> dict[str, Any]:
    """Return the enabled snapshot targets so a missing snapshot alarms like a stale backup."""
    with db() as connection:
        rows = connection.execute(
            "SELECT t.name,t.last_status,t.last_message,t.created_at,"
            "(SELECT MAX(r.finished_at) FROM snapshot_runs r WHERE r.target_id=t.id AND r.status='success') "
            "AS last_success_at FROM snapshot_targets t WHERE t.enabled=1 ORDER BY t.id"
        ).fetchall()
    return {"snapshots": [dict(row) for row in rows]}


def checker_age_limits() -> dict[str, float]:
    """Return the backup age after which the checker alarms, per target account a backup is awaited in."""
    with db() as connection:
        clients = connection.execute(server_backups.CLIENT_QUERY + "WHERE g.client_id IS NOT NULL").fetchall()
        limits: dict[str, float] = {}
        for client in clients:
            _hour, _minute, interval_hours, offset = policy_schedule(connection, client["policy_id"])
            if not server_backups.awaited(client, interval_hours, offset):
                continue
            limits[str(client["username"])] = backup_schedule.checker_max_age_hours(interval_hours, offset)
    return limits


def checker_server_states() -> list[dict[str, Any]]:
    """Return the servers whose home says nothing about their backups.

    Those with their main place elsewhere are judged by the inventory. Those
    nobody awaits a backup of are only named, so the checker leaves them alone,
    unless moving or cleaning up went wrong: that goes on during a pause.
    """
    with db() as connection:
        outside = copies.outside_accounts(connection)
    if outside:
        try:
            copies.index_homes()
        except Exception:
            # What did not get on its way yet counts by the last look.
            LOG.exception("Server-Backups nicht indiziert")
    states = []
    with db() as connection:
        places = copies.main_places(connection)
        for client in connection.execute(server_backups.CLIENT_QUERY + "ORDER BY c.username").fetchall():
            account = str(client["username"])
            _hour, _minute, interval_hours, offset = policy_schedule(connection, client["policy_id"])
            awaited = server_backups.awaited(client, interval_hours, offset)
            if account not in outside or not client["active"]:
                if not awaited:
                    states.append({"name": account, "active": False})
                continue
            newest = connection.execute(
                "SELECT b.completed_at,t.name FROM backups b LEFT JOIN storage_targets t ON t.id=b.target_id WHERE b.kind='server' "
                "AND b.slug=? AND b.state='stored' ORDER BY b.run_id DESC,b.target_id IS NULL LIMIT 1", (account,)).fetchone()
            stuck = connection.execute(
                # Nothing is moved to a target on hold, and the error of the last try says nothing any more.
                "SELECT transfer_error FROM backups WHERE kind='server' AND slug=? AND transfer_error<>'' AND NOT EXISTS ("
                "SELECT 1 FROM storage_targets t WHERE t.id=? AND t.paused=1 AND backups.target_id IS NULL) "
                "ORDER BY run_id DESC LIMIT 1", (account, places.get(account, {}).get("id"))).fetchone()
            if not awaited and not stuck and not client["retention_error"]:
                states.append({"name": account, "active": False})
                continue
            states.append({
                "name": account, "active": True,
                "max_age_hours": backup_schedule.checker_max_age_hours(interval_hours, offset) if awaited else None,
                "last_success_at": newest["completed_at"] if newest else None,
                "place": (newest["name"] or "RAVEN-Server") if newest else places.get(account, {}).get("name", ""),
                "transfer_error": str(stuck["transfer_error"])[:300] if stuck else "",
                "retention_error": str(client["retention_error"] or "")[:300],
            })
    return states


def checker_alert_settings() -> dict[str, Any]:
    """Return the portal-managed mail triggers of the checker."""
    with db() as connection:
        row = connection.execute("SELECT * FROM checker_settings WHERE id=1").fetchone()
    if not row:
        return {}
    return {
        "mail_on_problem": bool(row["mail_on_problem"]),
        "mail_on_recovery": bool(row["mail_on_recovery"]),
        "mail_on_clean_run": bool(row["mail_on_clean_run"]),
        "alarm_on_unchanged": bool(row["alarm_on_unchanged"]),
        "reminder_hours": int(row["reminder_hours"]),
    }


def checker_cleanup_policies() -> dict[str, dict[str, Any]]:
    """Return retention settings per isolated backup target account."""
    with db() as connection:
        rows = connection.execute(
            "SELECT s.username,p.cleanup_enabled,p.retention_days,p.minimum_snapshots_to_keep "
            f"FROM {server_backups.SERVERS} WHERE s.active=1"
        ).fetchall()
        outside = copies.outside_accounts(connection)
    return {
        str(row["username"]): {
            # Elsewhere the retention counts over all places; see application_inventory.
            "enabled": bool(row["cleanup_enabled"]) and row["username"] not in outside,
            "retention_days": int(row["retention_days"]),
            "minimum_snapshots_to_keep": int(row["minimum_snapshots_to_keep"]),
        }
        for row in rows
    }


def enqueue_policy_cleanup_run(
    policy_id: int, requested_by: int, *, dry_run: bool,
) -> tuple[int | None, str]:
    """Queue one policy-scoped cleanup while excluding checker and backup races."""
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        policy = connection.execute(
            "SELECT id,name,retention_days,minimum_snapshots_to_keep FROM backup_policies WHERE id=?",
            (policy_id,),
        ).fetchone()
        if not policy:
            return None, "not_found"
        client_count = int(connection.execute(
            f"SELECT COUNT(*) FROM {server_backups.SERVERS} WHERE p.id=? AND s.active=1", (policy_id,)
        ).fetchone()[0])
        if client_count == 0:
            return None, "no_clients"
        active_maintenance = connection.execute(
            "SELECT 1 FROM checker_runs WHERE status IN ('queued','running') UNION ALL "
            "SELECT 1 FROM policy_cleanup_runs WHERE status IN ('queued','running') LIMIT 1"
        ).fetchone()
        if active_maintenance:
            return None, "maintenance_busy"
        active_backup = connection.execute(
            f"SELECT 1 FROM {server_backups.SERVERS} WHERE p.id=? AND s.active=1 AND "
            "(s.last_event='started' OR EXISTS (SELECT 1 FROM backup_commands bc WHERE bc.client_id=s.id "
            "AND bc.status IN ('queued','claimed','running'))) LIMIT 1",
            (policy_id,),
        ).fetchone()
        if active_backup:
            return None, "backup_active"
        cursor = connection.execute(
            "INSERT INTO policy_cleanup_runs(policy_id,policy_name,dry_run,status,requested_by,requested_at) "
            "VALUES(?,?,?,'queued',?,?)",
            (policy_id, str(policy["name"]), bool(dry_run), requested_by, now_iso()),
        )
        run_id = int(cursor.lastrowid)
    CHECKER_WAKEUP.set()
    return run_id, "queued"


def claim_policy_cleanup_run() -> sqlite3.Row | None:
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if connection.execute(
            "SELECT 1 FROM policy_cleanup_runs WHERE status='running'"
        ).fetchone():
            return None
        if connection.execute("SELECT 1 FROM checker_runs WHERE status='running'").fetchone():
            return None
        run = connection.execute(
            "SELECT * FROM policy_cleanup_runs WHERE status='queued' ORDER BY id LIMIT 1"
        ).fetchone()
        if not run:
            return None
        connection.execute(
            "UPDATE policy_cleanup_runs SET status='running',started_at=? WHERE id=? AND status='queued'",
            (now_iso(), run["id"]),
        )
        return connection.execute(
            "SELECT * FROM policy_cleanup_runs WHERE id=?", (run["id"],)
        ).fetchone()


def policy_cleanup_payload(policy_id: int) -> dict[str, dict[str, Any]]:
    """Build a strictly scoped manual cleanup map; manual execution overrides auto-disable."""
    with db() as connection:
        rows = connection.execute(
            "SELECT s.username,p.retention_days,p.minimum_snapshots_to_keep "
            f"FROM {server_backups.SERVERS} WHERE s.active=1 AND p.id=? ORDER BY s.username",
            (policy_id,),
        ).fetchall()
        outside = copies.outside_accounts(connection)
    return {
        str(row["username"]): {
            "enabled": True,
            "retention_days": int(row["retention_days"]),
            "minimum_snapshots_to_keep": int(row["minimum_snapshots_to_keep"]),
        }
        for row in rows if row["username"] not in outside
    }


def execute_policy_cleanup_run(run: sqlite3.Row) -> None:
    payload_path: Path | None = None
    timeout = max(60, min(7200, int(CHECKER_CONFIG_SECTION.get("timeout_seconds", 1800))))
    try:
        policy_id = run["policy_id"]
        if policy_id is None:
            raise RuntimeError("Policy wurde vor dem Cleanup entfernt")
        payload = policy_cleanup_payload(int(policy_id))
        if not payload:
            raise RuntimeError("Policy hat keine aktiven Zielkonten")
        payload_path = write_run_payload("policy-cleanup", run, payload)
        command = [
            sys.executable, str(CHECKER_SCRIPT), "--config", str(CHECKER_CONFIG_PATH),
            "--cleanup-json-file", str(payload_path), "--cleanup-only",
        ]
        if run["dry_run"]:
            command.append("--dry-run")
        process = subprocess.run(
            command, cwd=str(CHECKER_SCRIPT.parent), capture_output=True, text=True,
            errors="replace", timeout=timeout, check=False,
        )
        output = (process.stdout + ("\n" if process.stdout and process.stderr else "") + process.stderr).strip()
        result_payload: dict[str, Any] = {}
        for line in reversed(output.splitlines()):
            if line.startswith("CLEANUP_RESULT_JSON="):
                try:
                    parsed = json.loads(line.split("=", 1)[1])
                    if isinstance(parsed, dict):
                        result_payload = parsed
                except json.JSONDecodeError:
                    pass
                break
        summary = str(result_payload.get("detail") or (
            next((line.strip() for line in reversed(output.splitlines()) if line.strip()), "")
            or f"Cleanup endete mit Status {process.returncode}"
        ))[:1000]
        reclaimed = result_payload.get("volume_bytes")
        reclaimed_bytes = int(reclaimed) if isinstance(reclaimed, int) and reclaimed >= 0 else None
        status = "success" if process.returncode == 0 else "error"
        with db() as connection:
            connection.execute(
                "UPDATE policy_cleanup_runs SET status=?,finished_at=?,exit_code=?,reclaimed_bytes=?,"
                "summary=?,output=? WHERE id=?",
                (status, now_iso(), process.returncode, reclaimed_bytes, summary, output[-250_000:], run["id"]),
            )
            connection.execute(
                "DELETE FROM policy_cleanup_runs WHERE id IN (SELECT id FROM policy_cleanup_runs "
                "ORDER BY id DESC LIMIT -1 OFFSET 100)"
            )
        if status == "success" and not run["dry_run"]:
            STORAGE_WAKEUP.set()
        LOG.info("Policy-Cleanup #%s beendet: %s (%s)", run["id"], status, summary)
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        with db() as connection:
            connection.execute(
                "UPDATE policy_cleanup_runs SET status='error',finished_at=?,exit_code=124,summary=?,output=? WHERE id=?",
                (now_iso(), f"Zeitlimit von {timeout} Sekunden überschritten", (stdout + "\n" + stderr)[-250_000:], run["id"]),
            )
    except Exception as exc:
        with db() as connection:
            connection.execute(
                "UPDATE policy_cleanup_runs SET status='error',finished_at=?,exit_code=2,summary=?,output='' WHERE id=?",
                (now_iso(), f"{type(exc).__name__}: {exc}"[:1000], run["id"]),
            )
        LOG.exception("Policy-Cleanup #%s konnte nicht ausgeführt werden", run["id"])
    finally:
        if payload_path:
            try:
                payload_path.unlink()
            except FileNotFoundError:
                pass


def execute_checker_run(run: sqlite3.Row) -> None:
    flags = {
        "normal": ["--verbose"],
        "force": ["--force", "--verbose"],
        "dry_run": ["--dry-run"],
        "smtp_check": ["--check-smtp"],
        "smtp_test": ["--send-test"],
    }
    payload_paths: list[Path] = []
    timeout = max(60, min(7200, int(CHECKER_CONFIG_SECTION.get("timeout_seconds", 1800))))
    try:
        smtp_path = write_run_payload("smtp", run, smtp_configuration())
        payload_paths.append(smtp_path)
        schedule_path = write_run_payload("schedule", run, checker_age_limits())
        payload_paths.append(schedule_path)
        alerts_path = write_run_payload("alerts", run, checker_alert_settings())
        payload_paths.append(alerts_path)
        cleanup_path = write_run_payload("cleanup", run, checker_cleanup_policies())
        payload_paths.append(cleanup_path)
        copies_path = write_run_payload("copies", run, copies.checker_copy_states())
        payload_paths.append(copies_path)
        snapshots_path = write_run_payload("snapshots", run, checker_snapshot_states())
        payload_paths.append(snapshots_path)
        applications_path = write_run_payload(
            "applications", run, {**application_inventory.checker_application_states(), "servers": checker_server_states()})
        payload_paths.append(applications_path)
        command = [
            sys.executable,
            str(CHECKER_SCRIPT),
            "--config",
            str(CHECKER_CONFIG_PATH),
            "--smtp-json-file",
            str(smtp_path),
            "--schedule-json-file",
            str(schedule_path),
            "--alerts-json-file",
            str(alerts_path),
            "--cleanup-json-file",
            str(cleanup_path),
            "--copies-json-file",
            str(copies_path),
            "--snapshots-json-file",
            str(snapshots_path),
            "--applications-json-file",
            str(applications_path),
            *flags[str(run["mode"])],
        ]
        process = subprocess.run(
            command,
            cwd=str(CHECKER_SCRIPT.parent),
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        output = (process.stdout + ("\n" if process.stdout and process.stderr else "") + process.stderr).strip()
        lines = [line.strip() for line in output.splitlines() if line.strip()]
        summary = (lines[-1] if lines else f"Checker endete mit Status {process.returncode}")[:1000]
        if process.returncode == 0:
            status = "success"
        elif process.returncode == 1 and run["mode"] in {"normal", "force", "dry_run"}:
            status = "problems"
        else:
            status = "error"
        with db() as connection:
            connection.execute(
                "UPDATE checker_runs SET status=?,finished_at=?,exit_code=?,summary=?,output=? WHERE id=?",
                (status, now_iso(), process.returncode, summary, output[-250_000:], run["id"]),
            )
            connection.execute(
                "DELETE FROM checker_runs WHERE id IN (SELECT id FROM checker_runs ORDER BY id DESC LIMIT -1 OFFSET 100)"
            )
        LOG.info("Checker-Lauf #%s beendet: %s (%s)", run["id"], status, summary)
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        output = (stdout + "\n" + stderr).strip()
        with db() as connection:
            connection.execute(
                "UPDATE checker_runs SET status='error',finished_at=?,exit_code=124,summary=?,output=? WHERE id=?",
                (now_iso(), f"Zeitlimit von {timeout} Sekunden ueberschritten", output[-250_000:], run["id"]),
            )
        LOG.error("Checker-Lauf #%s hat das Zeitlimit ueberschritten", run["id"])
    except Exception as exc:
        with db() as connection:
            connection.execute(
                "UPDATE checker_runs SET status='error',finished_at=?,exit_code=2,summary=?,output=? WHERE id=?",
                (now_iso(), f"{type(exc).__name__}: {exc}"[:1000], "", run["id"]),
            )
        LOG.exception("Checker-Lauf #%s konnte nicht ausgefuehrt werden", run["id"])
    finally:
        for path in payload_paths:
            try:
                path.unlink()
            except FileNotFoundError:
                pass


def snapshot_account_values(account: sqlite3.Row) -> dict[str, str]:
    """Return the decrypted values of an account, or nothing if they cannot be read."""
    try:
        return json.loads(decrypt_deployment_token(account["values_ciphertext"]))
    except (RuntimeError, ValueError):
        LOG.error("Snapshot-Profil %s kann nicht entschluesselt werden", account["name"])
        return {}


def snapshot_provider(account: sqlite3.Row) -> snapshots.Provider:
    provider = PROVIDERS.get(account["provider"])
    if not provider:
        raise RuntimeError(f"Unbekannter Snapshot-Anbieter: {account['provider']}")
    values = snapshot_account_values(account)
    missing = [field.label for field in provider.fields if not values.get(field.key)]
    if missing:
        raise RuntimeError("Zugangsdaten unvollständig: " + ", ".join(missing))
    return provider(values)


def next_snapshot_slot(hour: int, minute: int, now: datetime | None = None) -> str:
    local_now = now or datetime.now().astimezone()
    _current, upcoming = backup_schedule.schedule_window(local_now, hour, minute, SNAPSHOT_INTERVAL_HOURS)
    # Resolve the local time again, so the slot keeps its wall-clock time over a DST change.
    return upcoming.replace(tzinfo=None).astimezone(timezone.utc).isoformat()


def enqueue_due_snapshots() -> None:
    now = datetime.now(timezone.utc)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        for target in connection.execute("SELECT * FROM snapshot_targets WHERE enabled=1").fetchall():
            due = parsed_timestamp(target["next_run_at"])
            if due and due.astimezone(timezone.utc) > now:
                continue
            pending = connection.execute(
                "SELECT 1 FROM snapshot_runs WHERE target_id=? AND status IN ('queued','running')",
                (target["id"],),
            ).fetchone()
            # A target without a slot was never scheduled; it waits for its first night.
            if due and not pending:
                connection.execute(
                    "INSERT INTO snapshot_runs(target_id,mode,status,requested_at) VALUES(?,'scheduled','queued',?)",
                    (target["id"], now_iso()),
                )
            connection.execute(
                "UPDATE snapshot_targets SET next_run_at=? WHERE id=?",
                (next_snapshot_slot(int(target["schedule_hour"]), int(target["schedule_minute"])), target["id"]),
            )


def claim_snapshot_run() -> sqlite3.Row | None:
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if connection.execute("SELECT 1 FROM snapshot_runs WHERE status='running'").fetchone():
            return None
        run = connection.execute(
            "SELECT * FROM snapshot_runs WHERE status='queued' ORDER BY id LIMIT 1"
        ).fetchone()
        if not run:
            return None
        connection.execute(
            "UPDATE snapshot_runs SET status='running',started_at=? WHERE id=? AND status='queued'",
            (now_iso(), run["id"]),
        )
        return connection.execute("SELECT * FROM snapshot_runs WHERE id=?", (run["id"],)).fetchone()


def schedule_snapshot_retry(connection: sqlite3.Connection, target_id: int) -> None:
    retry_at = (datetime.now(timezone.utc) + timedelta(hours=SNAPSHOT_RETRY_HOURS)).isoformat()
    connection.execute(
        "UPDATE snapshot_targets SET next_run_at=? WHERE id=? AND next_run_at>?",
        (retry_at, target_id, retry_at),
    )


def finish_snapshot_run(run_id: int, target_id: int, status: str, *, summary: str, output: str) -> None:
    with db() as connection:
        connection.execute(
            "UPDATE snapshot_runs SET status=?,finished_at=?,summary=?,output=? WHERE id=?",
            (status, now_iso(), summary[:1000], output[-250_000:], run_id),
        )
        connection.execute(
            "UPDATE snapshot_targets SET last_status=?,last_run_at=?,last_message=? WHERE id=?",
            (status, now_iso(), summary[:1000], target_id),
        )
        if status == "success":
            # A success also settles the retry an earlier failure had asked for.
            target = connection.execute("SELECT * FROM snapshot_targets WHERE id=?", (target_id,)).fetchone()
            connection.execute(
                "UPDATE snapshot_targets SET next_run_at=? WHERE id=?",
                (next_snapshot_slot(int(target["schedule_hour"]), int(target["schedule_minute"])), target_id),
            )
        else:
            schedule_snapshot_retry(connection, target_id)
        connection.execute(
            "DELETE FROM snapshot_runs WHERE target_id=? AND id IN "
            "(SELECT id FROM snapshot_runs WHERE target_id=? ORDER BY id DESC LIMIT -1 OFFSET 100)",
            (target_id, target_id),
        )


def execute_snapshot_run(run: sqlite3.Row) -> None:
    """Rotate the snapshot of one server at its provider."""
    run_id = int(run["id"])
    target_id = int(run["target_id"])
    lines: list[str] = []

    def log(text: str) -> None:
        lines.append(f"{datetime.now().astimezone():%H:%M:%S}  {text}")
        try:
            with db() as connection:
                connection.execute("UPDATE snapshot_runs SET output=? WHERE id=?", ("\n".join(lines), run_id))
        except sqlite3.Error:
            LOG.debug("Zwischenstand des Snapshot-Laufs konnte nicht gespeichert werden", exc_info=True)

    def wait(seconds: float) -> None:
        if SNAPSHOT_STOP.wait(seconds):
            raise snapshots.RotationStopped

    with db() as connection:
        target = connection.execute("SELECT * FROM snapshot_targets WHERE id=?", (target_id,)).fetchone()
        account = target and connection.execute(
            "SELECT * FROM snapshot_accounts WHERE id=?", (target["account_id"],)
        ).fetchone()
    if not target:
        return
    try:
        summary = snapshots.rotate(snapshot_provider(account), str(target["instance_ref"]), log=log, wait=wait)
        status = "success"
    except snapshots.RotationStopped:
        summary, status = "Portal wurde waehrend des Laufs beendet", "interrupted"
    except RuntimeError as exc:
        summary, status = str(exc), "failure"
    except Exception as exc:
        summary, status = f"{type(exc).__name__}: {exc}", "failure"
        LOG.exception("Snapshot-Lauf #%s fehlgeschlagen", run_id)
    log(summary)
    finish_snapshot_run(run_id, target_id, status, summary=summary, output="\n".join(lines))
    LOG.log(
        logging.INFO if status == "success" else logging.ERROR,
        "Snapshot %s beendet: %s (%s)", target["name"], status, summary,
    )


def snapshot_loop() -> None:
    while not SNAPSHOT_STOP.is_set():
        try:
            enqueue_due_snapshots()
            run = claim_snapshot_run()
            if run:
                execute_snapshot_run(run)
                continue
        except Exception:
            LOG.exception("Snapshot-Worker fehlgeschlagen")
        SNAPSHOT_WAKEUP.wait(30)
        SNAPSHOT_WAKEUP.clear()


def measure_client_storage(client: sqlite3.Row) -> int:
    """Measure allocated bytes below one direct, non-symlinked backup home."""
    root = HOME_ROOT.resolve(strict=True)
    home = Path(str(client["home_path"]))
    metadata = home.lstat()
    if statlib.S_ISLNK(metadata.st_mode) or not statlib.S_ISDIR(metadata.st_mode):
        raise RuntimeError("Backup-Home ist kein direktes Verzeichnis")
    if home.parent.resolve(strict=True) != root or home.name != str(client["username"]):
        raise RuntimeError("Backup-Home liegt nicht direkt unter dem Home-Root")
    process = subprocess.run(
        ["/usr/bin/du", "--summarize", "--block-size=1", "--one-file-system", "--", str(home)],
        capture_output=True, text=True, errors="replace", timeout=600, check=False,
    )
    if process.returncode != 0:
        raise RuntimeError((process.stderr or f"du endete mit Status {process.returncode}").strip()[:500])
    try:
        return int(process.stdout.split(maxsplit=1)[0])
    except (IndexError, ValueError) as exc:
        raise RuntimeError("Ungültige du-Ausgabe") from exc


def refresh_client_storage() -> None:
    started_at = now_iso()
    with STORAGE_STATE_LOCK:
        STORAGE_STATE.update(
            {"running": True, "started_at": started_at, "measured": 0, "errors": 0, "message": "Messung läuft"}
        )
    measured = 0
    errors = 0
    with db() as connection:
        clients = connection.execute(
            "SELECT id,username,home_path FROM clients WHERE active=1 ORDER BY username"
        ).fetchall()
    for client in clients:
        if STORAGE_STOP.is_set():
            break
        checked_at = now_iso()
        try:
            storage_bytes = measure_client_storage(client)
            with db() as connection:
                connection.execute(
                    "UPDATE clients SET storage_bytes=?,storage_checked_at=?,storage_error='' WHERE id=?",
                    (storage_bytes, checked_at, client["id"]),
                )
            measured += 1
        except Exception as exc:
            with db() as connection:
                connection.execute(
                    "UPDATE clients SET storage_checked_at=?,storage_error=? WHERE id=?",
                    (checked_at, f"{type(exc).__name__}: {exc}"[:500], client["id"]),
                )
            errors += 1
            LOG.warning("Speichermessung für %s fehlgeschlagen: %s", client["username"], exc)
    finished_at = now_iso()
    with STORAGE_STATE_LOCK:
        STORAGE_STATE.update(
            {
                "running": False, "finished_at": finished_at, "measured": measured, "errors": errors,
                "message": f"{measured} Homes gemessen, {errors} Fehler",
            }
        )


def storage_loop() -> None:
    while not STORAGE_STOP.is_set():
        try:
            refresh_client_storage()
        except Exception:
            LOG.exception("Storage-Worker fehlgeschlagen")
            with STORAGE_STATE_LOCK:
                STORAGE_STATE.update({"running": False, "finished_at": now_iso(), "message": "Worker-Fehler"})
        STORAGE_WAKEUP.wait(3600)
        STORAGE_WAKEUP.clear()


def storage_worker_state() -> dict[str, Any]:
    with STORAGE_STATE_LOCK:
        return dict(STORAGE_STATE)


def backup_target_storage() -> dict[str, Any]:
    usage = shutil.disk_usage(HOME_ROOT)
    used = usage.total - usage.free
    free_percent = usage.free / usage.total * 100 if usage.total else 0.0
    threshold = float(checker_cleanup_configuration()["minimum_free_percent"])
    return {
        "path": str(HOME_ROOT),
        "total_bytes": usage.total,
        "used_bytes": used,
        "free_bytes": usage.free,
        "total": format_size(usage.total),
        "used": format_size(used),
        "free": format_size(usage.free),
        "free_percent": round(free_percent, 1),
        "used_percent": round(100.0 - free_percent, 1),
        "minimum_free_percent": threshold,
        "status": "ok" if free_percent >= threshold else "error",
    }


def checker_loop() -> None:
    while not CHECKER_STOP.is_set():
        try:
            enqueue_due_checker()
            cleanup_run = claim_policy_cleanup_run()
            if cleanup_run:
                execute_policy_cleanup_run(cleanup_run)
                continue
            run = claim_checker_run()
            if run:
                execute_checker_run(run)
                continue
        except Exception:
            LOG.exception("Portal-Checker-Worker fehlgeschlagen")
        CHECKER_WAKEUP.wait(10)
        CHECKER_WAKEUP.clear()


def close_dead_run(connection: sqlite3.Connection, client_id: int, message: str) -> None:
    """Release a host whose agent ended a run without reporting its outcome.

    The scheduler and the manual trigger refuse a host with an open run, so an
    agent killed mid-run would otherwise block that host for good. A backup that
    was signed off at its target is complete all the same.
    """
    sealed = connection.execute(
        "SELECT b.id,b.run_id,COALESCE(k.completed_at,k.closed_at) AS completed_at FROM backup_commands b "
        "JOIN storage_tickets k ON k.command_id=b.id AND k.run_id=b.run_id AND k.outcome='sealed' "
        "WHERE b.client_id=? AND b.status='running' LIMIT 1", (client_id,)
    ).fetchone()
    if sealed:
        message = "Backup vollständig; die Abschlussmeldung des Agenten ging verloren"
        connection.execute(
            "UPDATE backup_commands SET status='success',finished_at=?,message=? WHERE id=?", (now_iso(), message, sealed["id"]))
        connection.execute(
            "UPDATE clients SET last_event='success',last_event_at=?,"
            "last_success_at=MAX(COALESCE(last_success_at,''),?) WHERE id=?", (now_iso(), sealed["completed_at"], client_id))
        connection.execute(
            "INSERT INTO status_events(client_id,event,run_id,payload,created_at) VALUES(?,'success',?,?,?)",
            (client_id, sealed["run_id"], json.dumps({"message": message}, ensure_ascii=False), now_iso()))
        return
    closed = connection.execute(
        "UPDATE backup_commands SET status='failure',finished_at=?,message=? WHERE client_id=? AND status='running'",
        (now_iso(), message, client_id),
    ).rowcount
    closed += connection.execute(
        "UPDATE clients SET last_event='failure',last_event_at=? WHERE id=? AND last_event='started'",
        (now_iso(), client_id),
    ).rowcount
    if closed:
        connection.execute(
            "INSERT INTO status_events(client_id,event,run_id,payload,created_at) VALUES(?, 'failure', NULL, ?, ?)",
            (client_id, json.dumps({"error": message}, ensure_ascii=False), now_iso()),
        )


def release_silent_agents() -> None:
    """Close runs of agents that vanished; a late report still overrides the result."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=SILENT_AGENT_HOURS)).isoformat()
    with db() as connection:
        rows = connection.execute(
            "SELECT c.id FROM clients c WHERE (c.last_event='started' AND c.last_event_at<?) OR EXISTS "
            "(SELECT 1 FROM backup_commands bc WHERE bc.client_id=c.id AND bc.status='running' AND bc.started_at<?)",
            (cutoff, cutoff),
        ).fetchall()
        for row in rows:
            close_dead_run(
                connection, row["id"], f"Agent hat sich seit {SILENT_AGENT_HOURS} Stunden nicht gemeldet"
            )
        # An order nobody began waits again, so that it can be taken back.
        for row in connection.execute(
            "SELECT DISTINCT client_id FROM backup_commands WHERE status='claimed' AND claimed_at<?", (cutoff,)
        ).fetchall():
            server_backups.release_claims(connection, row["client_id"], cutoff)


def scheduler_loop() -> None:
    while not SCHEDULER_STOP.wait(30):
        try:
            release_silent_agents()
            enqueue_due_schedules()
        except Exception:
            LOG.exception("Zentraler Backup-Scheduler fehlgeschlagen")
        try:
            # After the server backups, so that one due at the same moment is queued first.
            applications.release_silent_runs(SILENT_AGENT_HOURS)
            applications.enqueue_due_runs()
        except Exception:
            LOG.exception("Scheduler der Applikations-Backups fehlgeschlagen")
