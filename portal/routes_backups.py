"""The backup of a whole server: its page, and giving, pausing and removing it."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import applications
import copies
import server_backups

from core import client_already_deployed, db, format_size, now_iso
from auth import audit, require_user, verify_csrf
from rendering import policy_mail_summary, render
from routes_copies import back, choose_target, main_place_message, target_choices
from routes_dashboard import backup_entries
from workers import client_schedule_state, policy_payload


router = APIRouter()

RUNS_SHOWN = 20


def page(client_id: int, tab: str = "") -> str:
    return f"/clients/{client_id}/backup" + (f"?tab={tab}" if tab else "")


def require_backup(connection: sqlite3.Connection, client_id: int) -> sqlite3.Row:
    """Return a server together with its backup."""
    client = server_backups.load_client(connection, client_id)
    if not client:
        raise HTTPException(404, "Server nicht gefunden")
    if client["policy_id"] is None:
        raise HTTPException(409, "Dieser Server hat keine Sicherung")
    return client


def active_policies(connection: sqlite3.Connection) -> list[sqlite3.Row]:
    return connection.execute("SELECT * FROM backup_policies WHERE active=1 ORDER BY name").fetchall()


@router.get("/backups/new", response_class=HTMLResponse)
def backup_new(request: Request, client: str = ""):
    """Choose what a new backup is about: a whole server, or an application on one."""
    require_user(request, admin=True)
    with db() as connection:
        free = connection.execute(
            "SELECT id,slug,source_hostname FROM clients c WHERE active=1 "
            "AND NOT EXISTS (SELECT 1 FROM server_backups g WHERE g.client_id=c.id) ORDER BY slug").fetchall()
        chosen = connection.execute(
            "SELECT id,slug,agent_token_hash FROM clients WHERE id=? AND active=1", (int(client) if client.isdigit() else 0,)
        ).fetchone()
        servers = connection.execute("SELECT COUNT(*) FROM clients WHERE active=1").fetchone()[0]
        policies = active_policies(connection)
    return render(request, "backup_new.html", {
        "free": free, "chosen": chosen, "servers": servers, "policies": policies,
        "covered": bool(chosen) and all(row["id"] != chosen["id"] for row in free),
        "default_policy_id": next((policy["id"] for policy in policies if policy["is_default"]), None),
    })


def next_start(connection: sqlite3.Connection, client_id: int) -> str:
    """Say when the schedule starts the next backup; one that is due does not wait for its time."""
    schedule = client_schedule_state(connection, server_backups.load_client(connection, client_id))
    return "in den nächsten Minuten" if schedule["ready"] else f"am {schedule['next_due_display']}"


@router.post("/backups/new")
def backup_create(request: Request, client_id: int = Form(...), policy_id: int = Form(...), csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = connection.execute("SELECT * FROM clients WHERE id=? AND active=1", (client_id,)).fetchone()
        policy = connection.execute("SELECT * FROM backup_policies WHERE id=? AND active=1", (policy_id,)).fetchone()
        if not client or not policy:
            raise HTTPException(404, "Server oder Policy nicht gefunden")
        try:
            server_backups.create(connection, client_id, policy_id)
        except server_backups.BackupError as exc:
            raise HTTPException(409, str(exc)) from exc
        start = next_start(connection, client_id)
    audit(request, "server_backup.create", client["slug"], f"policy={policy['name']}", user_id=user["id"])
    return back(page(client_id), (
        f"Sicherung angelegt; das nächste Backup startet {start}" if client_already_deployed(client)
        else "Sicherung angelegt; das erste Backup startet, sobald der Agent ausgeliefert ist"))


def recent_runs(connection: sqlite3.Connection, client_id: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return the last orders and the last logs, each order with the log that belongs to it."""
    logs = [{**dict(row), "log_size": format_size(row["log_bytes"])} for row in connection.execute(
        "SELECT id,command_id,run_id,status,source_hostname,phase,finished_at,log_level,log_bytes,truncated,received_at "
        "FROM backup_run_logs WHERE client_id=? ORDER BY id DESC LIMIT ?", (client_id, RUNS_SHOWN))]
    # Older agents reported no command, so their log is found through the run it belongs to.
    by_command = {item["command_id"]: item["id"] for item in logs if item["command_id"]}
    by_run = {item["run_id"]: item["id"] for item in logs if item["run_id"]}
    commands = [
        {**dict(row), "log_id": by_command.get(row["id"]) or by_run.get(row["run_id"])}
        for row in connection.execute(
            "SELECT * FROM backup_commands WHERE client_id=? ORDER BY id DESC LIMIT ?", (client_id, RUNS_SHOWN))]
    return commands, logs


@router.get("/clients/{client_id}/backup", response_class=HTMLResponse)
def backup_detail(request: Request, client_id: int):
    require_user(request)
    with db() as connection:
        client = server_backups.load_client(connection, client_id)
        if not client:
            raise HTTPException(404, "Server nicht gefunden")
        if client["policy_id"] is None:
            # Links in the activity and in logs outlive the backup.
            return RedirectResponse(f"/clients/{client_id}", status_code=303)
        _clients, entries = backup_entries(connection, client_id)
        entry = next(item for item in entries if item["kind"] == "server")
        commands, run_logs = recent_runs(connection, client_id)
        active_command = connection.execute(
            "SELECT * FROM backup_commands WHERE client_id=? AND status IN ('queued','claimed','running') "
            "ORDER BY id DESC LIMIT 1", (client_id,)).fetchone()
        policy = connection.execute("SELECT * FROM backup_policies WHERE id=?", (client["policy_id"],)).fetchone()
        paths = connection.execute(
            "SELECT * FROM policy_paths WHERE policy_id=? ORDER BY sort_order,id", (client["policy_id"],)).fetchall()
        targets = target_choices(connection)
        policies = active_policies(connection)
        schedule = client_schedule_state(connection, client)
        running = server_backups.running(connection, client_id)
    try:
        payload = json.loads(client["last_payload"] or "{}")
    except (TypeError, json.JSONDecodeError):
        payload = {}
    return render(request, "backup_detail.html", {
        "client": dict(client), "entry": entry, "result": entry["result"], "agent": entry["client"]["agent"],
        "duration": payload.get("duration_seconds") if isinstance(payload, dict) else None,
        "commands": commands, "run_logs": run_logs, "running": running,
        "active_command": dict(active_command) if active_command else None,
        "policy": dict(policy), "policy_paths": paths, "policies": policies, "targets": targets, "schedule": schedule,
        "policy_mail_summary": policy_mail_summary(policy),
        "policy_place": next((item["name"] for item in targets if item["id"] == policy["target_id"]), "RAVEN-Server"),
        "message": request.query_params.get("message", ""),
    })


@router.post("/clients/{client_id}/backup/policy")
def backup_policy(request: Request, client_id: int, policy_id: int = Form(...), csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = require_backup(connection, client_id)
        policy = connection.execute("SELECT * FROM backup_policies WHERE id=? AND active=1", (policy_id,)).fetchone()
        if not policy:
            raise HTTPException(404, "Policy nicht gefunden")
        if client["policy_id"] == policy_id:
            return back(page(client_id, "settings"), "Diese Policy ist bereits zugewiesen")
        server_backups.assign_policy(connection, client_id, policy_id)
    audit(
        request, "client.policy_assign", client["slug"],
        f"old_policy_id={client['policy_id']} new_policy_id={policy_id} policy={policy['name']}", user_id=user["id"])
    return back(page(client_id, "settings"), "Backup-Policy wurde zugewiesen")


@router.post("/clients/{client_id}/backup/target")
def backup_target(request: Request, client_id: int, target_id: str = Form(""), csrf_token: str = Form(...)):
    """Let a server back up to another place than its policy says."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = require_backup(connection, client_id)
        former = copies.main_places(connection).get(client["username"], {}).get("name")
        override = None if not target_id.strip() else choose_target(connection, target_id) or 0
        connection.execute(
            "UPDATE server_backups SET target_override=?,updated_at=? WHERE client_id=?", (override, now_iso(), client_id))
        name = copies.main_places(connection).get(client["username"], {}).get("name")
    audit(request, "client.target", client["slug"], f"{name or 'RAVEN-Server'}{' (Policy)' if override is None else ''}",
          user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    copies.COPY_WAKEUP.set()
    return back(page(client_id, "settings"),
                "Hauptziel gespeichert" if name == former else main_place_message(name, former))


@router.post("/clients/{client_id}/backup/active")
def backup_active(request: Request, client_id: int, active: int = Form(...), csrf_token: str = Form(...)):
    """Pause the backup of a server, or let it go on."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = require_backup(connection, client_id)
        server_backups.set_active(connection, client_id, bool(active))
        start = next_start(connection, client_id)
    audit(request, "server_backup.resume" if active else "server_backup.pause", client["slug"], user_id=user["id"])
    return back(page(client_id), (
        f"Sicherung fortgesetzt; das nächste Backup startet {start}" if active
        else "Sicherung pausiert; bis zum Fortsetzen gibt es nur Backups auf Anforderung und keinen Alarm"))


@router.post("/clients/{client_id}/backup/remove")
def backup_remove(request: Request, client_id: int, csrf_token: str = Form(...)):
    """Take the backup from a server. Everything it stored stays where it is."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = require_backup(connection, client_id)
        try:
            server_backups.remove(connection, client_id)
        except server_backups.BackupError as exc:
            raise HTTPException(409, str(exc)) from exc
    audit(request, "server_backup.remove", client["slug"], f"policy_id={client['policy_id']}", user_id=user["id"])
    return back(f"/clients/{client_id}", "Sicherung entfernt; die vorhandenen Backups bleiben liegen und werden nicht mehr aufgeräumt")


@router.post("/clients/{client_id}/backup/trigger")
def trigger_backup(request: Request, client_id: int, csrf_token: str = Form(...), force: str | None = Form(None)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    forced = bool(force)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = require_backup(connection, client_id)
        if not client["active"]:
            raise HTTPException(404)
        if not client["agent_token_hash"]:
            raise HTTPException(409, "Client muss zuerst onboarded werden")
        if connection.execute(
            "SELECT 1 FROM policy_cleanup_runs WHERE policy_id=? AND status IN ('queued','running')",
            (client["policy_id"],),
        ).fetchone():
            raise HTTPException(409, "Für diese Policy läuft gerade ein Cleanup")
        queued = connection.execute(
            "SELECT 1 FROM backup_commands WHERE client_id=? AND status='queued'", (client_id,)).fetchone()
        if queued or server_backups.running(connection, client_id):
            raise HTTPException(409, "Backup ist bereits queued oder aktiv")
        command_id = connection.execute(
            "INSERT INTO backup_commands(client_id,reason,status,force,due_at,policy_snapshot,"
            "requested_by,requested_at) VALUES(?, 'manual', 'queued', ?, ?, ?, ?, ?)",
            (
                client_id, forced, client_schedule_state(connection, client)["current_slot"],
                json.dumps(policy_payload(connection, client["policy_id"]), ensure_ascii=False),
                user["id"], now_iso(),
            ),
        ).lastrowid
    audit(request, "backup.trigger", client["slug"], f"command_id={command_id} force={forced}", user_id=user["id"])
    return back(page(client_id), (
        "Backup wurde beauftragt" if forced
        else "Backup wurde beauftragt; der Agent lehnt es ab, solange das Intervall noch nicht abgelaufen ist"))
