"""Source servers: onboarding, detail pages and deployment tokens."""

from __future__ import annotations

import json
import os
import pwd
import secrets
import sqlite3
import subprocess
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import applications as application_backups
import copies
import home_side

from core import (
    HOME_ROOT, HOST_RE, USERNAME_RE, application_settings, client_already_deployed, db,
    decrypt_deployment_token, encrypt_deployment_token, format_size, now_iso, now_ts,
    open_ssh_directory, system_account_exists, token_hash,
)
from auth import audit, require_user, verify_csrf
from routes_applications import client_applications
from routes_copies import back, target_choices
from storage import StorageError
from rendering import checker_results, policy_mail_summary, render
from routes_dashboard import agent_script_digest, agent_state, backup_history, backup_volume
from workers import client_schedule_state, policy_payload


router = APIRouter()


def active_policies() -> list[sqlite3.Row]:
    with db() as connection:
        return connection.execute(
            "SELECT * FROM backup_policies WHERE active=1 ORDER BY name"
        ).fetchall()


def onboarding_context(error: str = "", settings: Any = None) -> dict[str, Any]:
    """Template values of the onboarding form, with the default policy preselected."""
    policies = active_policies()
    default = next((policy["id"] for policy in policies if policy["is_default"]), None)
    return {
        "error": error,
        "defaults": settings or application_settings(),
        "policies": policies,
        "default_policy_id": default,
    }


@router.get("/clients/new", response_class=HTMLResponse)
def client_new_page(request: Request):
    require_user(request, admin=True)
    return render(request, "client_new.html", onboarding_context())


def provision_system_user(username: str, home: Path) -> None:
    try:
        existing = pwd.getpwnam(username)
        if Path(existing.pw_dir) != home:
            raise RuntimeError(f"Systembenutzer existiert mit anderem Home: {existing.pw_dir}")
    except KeyError:
        subprocess.run(
            ["/usr/sbin/useradd", "--create-home", "--home-dir", str(home), "--shell", "/bin/sh", username],
            check=True,
            capture_output=True,
            text=True,
        )
    account = pwd.getpwnam(username)
    os.chown(home, account.pw_uid, account.pw_gid)
    os.chmod(home, 0o700)
    os.close(open_ssh_directory(account))


@router.post("/clients/new", response_class=HTMLResponse)
def client_create(
    request: Request,
    slug: str = Form(...),
    source_hostname: str = Form(""),
    policy_id: int = Form(...),
    agent_log_level: str = Form("INFO"),
    agent_log_local: str | None = Form(None),
    agent_log_portal: str | None = Form(None),
    agent_log_traceback: str | None = Form(None),
    agent_log_max_kb: int = Form(256),
    run_initial_backup: str | None = Form(None),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    settings = application_settings()
    slug = slug.strip().lower()
    source_hostname = source_hostname.strip()
    if not USERNAME_RE.fullmatch(slug):
        return render(request, "client_new.html", onboarding_context("Slug muss 2–24 sichere Kleinbuchstaben/Ziffern enthalten.", settings), 400)
    if source_hostname and not HOST_RE.fullmatch(source_hostname):
        return render(request, "client_new.html", onboarding_context("Quellhostname ist ungueltig.", settings), 400)
    agent_log_level = agent_log_level.upper().strip()
    if agent_log_level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        raise HTTPException(400, "Ungueltiger Agent-Loglevel")
    if not 16 <= agent_log_max_kb <= 512:
        raise HTTPException(400, "Agent-Portallog muss zwischen 16 und 512 KB liegen")
    prefix = str(settings["username_prefix"])
    username = prefix + slug
    if len(username) > 31:
        raise HTTPException(400, "Systembenutzername ist zu lang")
    home = HOME_ROOT / username
    with db() as connection:
        if not connection.execute(
            "SELECT 1 FROM backup_policies WHERE id=? AND active=1", (policy_id,)
        ).fetchone():
            raise HTTPException(400, "Ungueltige Backup-Policy")
        if connection.execute("SELECT 1 FROM clients WHERE slug=? OR username=?", (slug, username)).fetchone():
            raise HTTPException(409, "Client existiert bereits")
    provision_system_user(username, home)
    with db() as connection:
        cursor = connection.execute(
            "INSERT INTO clients(slug,username,source_hostname,home_path,policy_id,"
            "agent_log_level,agent_log_local,agent_log_portal,"
            "agent_log_traceback,agent_log_max_bytes,run_initial_backup,receiver,receiver_since,agent_config_updated_at,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                slug, username, source_hostname or None, str(home), policy_id,
                agent_log_level, bool(agent_log_local),
                bool(agent_log_portal), bool(agent_log_traceback), agent_log_max_kb * 1024,
                bool(run_initial_backup), home_side.TRYING, now_iso(), now_iso(), now_iso(),
            ),
        )
        client_id = cursor.lastrowid
    audit(request, "client.create", slug, f"username={username}")
    return RedirectResponse(f"/clients/{client_id}", status_code=303)


def places_of(connection: sqlite3.Connection, username: str) -> list[str]:
    """Name the storage targets that hold backups of a server."""
    return [str(row["name"]) for row in connection.execute(
        "SELECT DISTINCT t.name FROM backups b JOIN storage_targets t ON t.id=b.target_id "
        "WHERE b.kind='server' AND b.slug=? AND b.state='stored' ORDER BY t.name", (username,)
    ).fetchall()]


@router.get("/clients/{client_id}", response_class=HTMLResponse)
def client_detail(request: Request, client_id: int):
    require_user(request)
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        events = connection.execute("SELECT * FROM status_events WHERE client_id=? ORDER BY id DESC LIMIT 20", (client_id,)).fetchall()
        copied_to = places_of(connection, str(client["username"])) if client else []
        place = copies.main_places(connection).get(client["username"]) if client else None
        targets = target_choices(connection)
        active_deployment = connection.execute(
            "SELECT expires_at,rotate_ssh_key FROM deployment_tokens WHERE client_id=? AND used_at IS NULL "
            "AND expires_at>=? AND token_ciphertext IS NOT NULL ORDER BY created_at DESC LIMIT 1",
            (client_id, now_ts()),
        ).fetchone()
        commands = connection.execute(
            "SELECT * FROM backup_commands WHERE client_id=? ORDER BY id DESC LIMIT 20",
            (client_id,),
        ).fetchall()
        run_log_rows = connection.execute(
            "SELECT id,command_id,run_id,status,source_hostname,phase,finished_at,log_level,log_bytes,truncated,received_at "
            "FROM backup_run_logs WHERE client_id=? ORDER BY id DESC LIMIT 20",
            (client_id,),
        ).fetchall()
        run_logs = []
        for row in run_log_rows:
            item = dict(row)
            item["log_size"] = format_size(item["log_bytes"])
            run_logs.append(item)
        active_command = connection.execute(
            "SELECT * FROM backup_commands WHERE client_id=? AND status IN ('queued','claimed','running') "
            "ORDER BY id DESC LIMIT 1",
            (client_id,),
        ).fetchone()
        policy = connection.execute("SELECT * FROM backup_policies WHERE id=?", (client["policy_id"],)).fetchone() if client else None
        policy_paths = connection.execute(
            "SELECT * FROM policy_paths WHERE policy_id=? ORDER BY sort_order,id", (client["policy_id"],)
        ).fetchall() if client else []
        policies = connection.execute(
            "SELECT * FROM backup_policies WHERE active=1 ORDER BY name"
        ).fetchall()
        if not client:
            raise HTTPException(404)
        schedule_state = client_schedule_state(connection, client)
        history = backup_history(connection, client_id)[client_id]
        applications = client_applications(connection, client_id)
    result = checker_results().get(client["username"], {}).get("result", {})
    try:
        agent_payload = json.loads(client["last_payload"] or "{}")
    except (TypeError, json.JSONDecodeError):
        agent_payload = {}
    if not isinstance(agent_payload, dict):
        agent_payload = {}
    # Older agents reported no command, so their log is found through the run it belongs to.
    log_by_command = {item["command_id"]: item["id"] for item in run_logs if item["command_id"]}
    log_by_run = {item["run_id"]: item["id"] for item in run_logs if item["run_id"]}
    volume = backup_volume(result, agent_payload)
    backup_running = bool(active_command and active_command["status"] in {"claimed", "running"}) or client["last_event"] == "started"
    return render(
        request,
        "client_detail.html",
        {
            "client": dict(client),
            "events": events,
            "result": result,
            "agent_payload": agent_payload,
            "history": history,
            "agent": agent_state(dict(client), agent_script_digest()),
            "last_backup_at": result.get("latest") or client["last_success_at"],
            "volume": format_size(volume) if volume is not None else "–",
            "active_deployment": dict(active_deployment) if active_deployment else None,
            "already_deployed": client_already_deployed(client),
            "commands": [
                {**dict(row), "log_id": log_by_command.get(row["id"]) or log_by_run.get(row["run_id"])}
                for row in commands
            ],
            "run_logs": run_logs,
            "active_command": dict(active_command) if active_command else None,
            "backup_running": backup_running,
            "policy": dict(policy) if policy else None,
            "policy_paths": policy_paths,
            "applications": applications,
            "policy_mail_summary": policy_mail_summary(policy) if policy else "unbekannt",
            "retention_summary": (
                f"{int(policy['retention_days'])} Tage; mindestens {int(policy['minimum_snapshots_to_keep'])} Stände"
                if policy and policy["cleanup_enabled"] else "Cleanup deaktiviert"
            ),
            "place": place,
            "targets": targets,
            "policy_place": next((item["name"] for item in targets if policy and item["id"] == policy["target_id"]), "RAVEN-Server"),
            "storage_size": format_size(int(place["size_bytes"] or 0) if place else client["storage_bytes"]),
            "storage_checked_at": client["storage_checked_at"],
            "storage_error": "" if place else client["storage_error"],
            "policies": policies,
            "schedule": schedule_state,
            "account_exists": system_account_exists(client["username"]),
            "home_exists": Path(client["home_path"]).is_dir(),
            "copied_to": copied_to,
            "message": request.query_params.get("message", ""),
            **foreign_access(client),
        },
    )


def foreign_access(client: sqlite3.Row) -> dict[str, Any]:
    """Name what somebody else left at the account of a server; it leads past everything RAVEN does."""
    found: dict[str, Any] = {"foreign_keys": [], "foreign_traces": [], "foreign_problem": ""}
    try:
        found["foreign_traces"] = home_side.traces(client["username"])
        found["foreign_keys"] = home_side.foreign_keys(client)
    except (KeyError, FileNotFoundError):
        pass
    except (OSError, RuntimeError) as exc:
        found["foreign_problem"] = str(exc)
    return found


@contextmanager
def switching() -> Iterator[None]:
    try:
        with home_side.held(home_side.SWITCH_LOCK, 10):
            yield
    except StorageError as exc:
        raise HTTPException(409, str(exc)) from exc


def prove_receiver(client_id: int) -> None:
    """Sign in with a ticket here before a server is asked to."""
    with db() as connection:
        client = connection.execute("SELECT username FROM clients WHERE id=?", (client_id,)).fetchone()
    if not client:
        raise HTTPException(404)
    home_side.check(client["username"])


@router.post("/clients/{client_id}/receiver")
def client_receiver(request: Request, client_id: int, mode: str = Form(...), csrf_token: str = Form(...)):
    """Move a server from its login with a shell to tickets, or back."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    if mode not in {"on", "off"}:
        raise HTTPException(400, "Ungültige Auswahl")
    if mode == "on":
        try:
            prove_receiver(client_id)
        except (KeyError, OSError, RuntimeError) as exc:
            raise HTTPException(409, f"Der Empfänger nimmt für diesen Server noch nichts an: {exc}") from exc
    with switching(), db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        if not client:
            raise HTTPException(404)
        if mode == "off" and client["receiver"] != home_side.SHELL:
            # Always, not only once it is gone for good: a change that was interrupted may have taken the key already.
            try:
                key = client["shell_key"] or home_side.shell_key(client["username"], client_id)
                if not key:
                    raise HTTPException(
                        409, "RAVEN kennt den Schlüssel dieses Servers nicht; bitte den Agenten erneut ausliefern")
                home_side.open_shell(client["username"], client_id, key)
            except (KeyError, OSError, RuntimeError) as exc:
                raise HTTPException(409, f"Der Schlüssel ließ sich nicht eintragen: {exc}") from exc
        if (mode == "on") == (client["receiver"] == home_side.SHELL):
            connection.execute(
                "UPDATE clients SET receiver=?,receiver_since=? WHERE id=?",
                (home_side.TRYING if mode == "on" else home_side.SHELL, now_iso(), client_id))
    audit(request, "client.receiver", client["slug"], mode, user_id=user["id"])
    return back(f"/clients/{client_id}?tab=settings", (
        "Das nächste Backup kommt über den Empfänger. Ist es vollständig, entzieht RAVEN den dauerhaften Schlüssel"
        if mode == "on" else "Der Server meldet sich wieder mit seinem dauerhaften Schlüssel an"))


@router.post("/clients/{client_id}/foreign-keys")
def client_foreign_keys(
    request: Request, client_id: int, fingerprint: list[str] = Form(...), csrf_token: str = Form(...),
):
    """Remove the keys the page listed; one that came later stays until somebody has seen it."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
    if not client:
        raise HTTPException(404)
    try:
        removed = home_side.remove_foreign_keys(client, fingerprint)
    except (KeyError, OSError, RuntimeError) as exc:
        raise HTTPException(409, f"Die Schlüssel ließen sich nicht entfernen: {exc}") from exc
    # A public key is no secret, and this is the only way to put one back.
    audit(request, "client.foreign_keys", client["slug"], " | ".join(removed), user_id=user["id"])
    return back(f"/clients/{client_id}?tab=settings", f"{len(removed)} fremde Schlüssel entfernt")


@router.post("/storage/receiver")
def every_receiver(request: Request, csrf_token: str = Form(...)):
    """Move all servers that still have a shell to tickets; each keeps its key until it has shown that it works."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        waiting = connection.execute(
            "SELECT id,slug FROM clients WHERE receiver='shell' AND active=1 AND agent_token_hash IS NOT NULL ORDER BY slug"
        ).fetchall()
    changed, refused = 0, []
    for client in waiting:
        try:
            prove_receiver(client["id"])
        except (KeyError, OSError, RuntimeError) as exc:
            refused.append(f"{client['slug']}: {exc}")
            continue
        with switching(), db() as connection:
            changed += connection.execute(
                "UPDATE clients SET receiver='trying',receiver_since=? WHERE id=? AND receiver='shell'", (now_iso(), client["id"])
            ).rowcount
    audit(request, "storage.receiver", "RAVEN-Server", f"{changed} Server", user_id=user["id"])
    application_backups.APPLICATION_WAKEUP.set()
    return back("/storage", "; ".join([f"{changed} Server kommen ab dem nächsten Backup über den Empfänger", *refused]))


@router.post("/clients/{client_id}/agent-config")
def client_agent_config_update(
    request: Request,
    client_id: int,
    agent_log_level: str = Form("INFO"),
    agent_log_local: str | None = Form(None),
    agent_log_portal: str | None = Form(None),
    agent_log_traceback: str | None = Form(None),
    agent_log_max_kb: int = Form(256),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    level = agent_log_level.upper().strip()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR"} or not 16 <= agent_log_max_kb <= 512:
        raise HTTPException(400, "Ungueltige Agent-Konfiguration")
    with db() as connection:
        updated = connection.execute(
            "UPDATE clients SET agent_log_level=?,agent_log_local=?,"
            "agent_log_portal=?,agent_log_traceback=?,agent_log_max_bytes=?,"
            "agent_config_version=agent_config_version+1,agent_config_updated_at=? WHERE id=?",
            (
                level, bool(agent_log_local),
                bool(agent_log_portal), bool(agent_log_traceback), agent_log_max_kb * 1024,
                now_iso(), client_id,
            ),
        ).rowcount
    if not updated:
        raise HTTPException(404)
    audit(request, "client.agent_config", str(client_id), f"level={level} portal_log={bool(agent_log_portal)}", user_id=user["id"])
    return RedirectResponse(
        f"/clients/{client_id}?tab=settings&message={quote('Protokollierung gespeichert')}", status_code=303
    )


@router.get("/clients/{client_id}/logs/{log_id}", response_class=HTMLResponse)
def client_run_log_detail(request: Request, client_id: int, log_id: int):
    require_user(request, admin=True)
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        run_log = connection.execute(
            "SELECT * FROM backup_run_logs WHERE id=? AND client_id=?", (log_id, client_id)
        ).fetchone()
    if not client or not run_log:
        raise HTTPException(404)
    try:
        report = json.loads(run_log["report_json"] or "{}")
    except json.JSONDecodeError:
        report = {}
    return render(
        request,
        "run_log_detail.html",
        {"client": dict(client), "run_log": dict(run_log), "report": report, "log_size": format_size(run_log["log_bytes"])},
    )


@router.post("/clients/{client_id}/policy")
def client_policy_assign(
    request: Request, client_id: int, policy_id: int = Form(...), csrf_token: str = Form(...)
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        policy = connection.execute(
            "SELECT * FROM backup_policies WHERE id=? AND active=1", (policy_id,)
        ).fetchone()
        if not client or not policy:
            raise HTTPException(404)
        previous_policy_id = int(client["policy_id"])
        if previous_policy_id == policy_id:
            return RedirectResponse(
                f"/clients/{client_id}?tab=settings&message={quote('Diese Policy ist bereits zugewiesen')}", status_code=303
            )
        connection.execute(
            "UPDATE clients SET policy_id=?,agent_config_version=agent_config_version+1,agent_config_updated_at=? WHERE id=?",
            (policy_id, now_iso(), client_id),
        )
    audit(
        request, "client.policy_assign", client["slug"],
        f"old_policy_id={previous_policy_id} new_policy_id={policy_id} policy={policy['name']}", user_id=user["id"],
    )
    return RedirectResponse(
        f"/clients/{client_id}?tab=settings&message={quote('Backup-Policy wurde zugewiesen')}", status_code=303
    )


@router.post("/clients/{client_id}/hostname")
def client_hostname_update(
    request: Request, client_id: int, source_hostname: str = Form(...), csrf_token: str = Form(...)
):
    """Accept a renamed source server without onboarding it again.

    The agent pins the hostname it was deployed for and the portal refuses polls
    from any other name. Changing it here bumps the configuration version, so
    the agent's next poll under the new name passes and receives a config that
    expects the new name as well; token, SSH key and backups stay as they are.
    """
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    hostname = source_hostname.strip()
    if not HOST_RE.fullmatch(hostname):
        raise HTTPException(400, "Ungueltiger Hostname")
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        if not client:
            raise HTTPException(404)
        previous = client["source_hostname"]
        if previous == hostname:
            return RedirectResponse(
                f"/clients/{client_id}?tab=settings&message={quote('Der Hostname ist bereits hinterlegt')}", status_code=303
            )
        connection.execute(
            "UPDATE clients SET source_hostname=?,reported_hostname=NULL,reported_hostname_at=NULL,"
            "agent_config_version=agent_config_version+1,agent_config_updated_at=? WHERE id=?",
            (hostname, now_iso(), client_id),
        )
    audit(request, "client.hostname", str(client["slug"]), f"old={previous} new={hostname}", user_id=user["id"])
    return RedirectResponse(
        f"/clients/{client_id}?tab=settings&message={quote('Quellhostname geändert; der Agent übernimmt ihn beim nächsten Poll')}",
        status_code=303,
    )


@router.post("/clients/{client_id}/delete")
def client_delete(request: Request, client_id: int, csrf_token: str = Form(...)):
    """Remove a server whose Linux target account no longer exists.

    As long as the account is present the entry is authoritative: the agent may
    still deliver, and the startup import would recreate the row anyway. Only an
    orphaned entry can be dropped, and only from the database — whatever is left
    in the home directory stays untouched.
    """
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        if not client:
            raise HTTPException(404)
        username = str(client["username"])
        if system_account_exists(username):
            raise HTTPException(
                409,
                f"Systemkonto {username} existiert noch; der Server kann erst nach dem Entfernen des Kontos "
                "aus dem Portal geloescht werden",
            )
        connection.execute("DELETE FROM clients WHERE id=?", (client_id,))
        copied_to = places_of(connection, username)
    home_left = Path(str(client["home_path"])).is_dir()
    audit(
        request, "client.delete", str(client["slug"]),
        f"username={username} home_left={home_left}", user_id=user["id"],
    )
    message = f"Server {client['slug']} wurde aus dem Portal entfernt"
    if home_left:
        message += f"; {client['home_path']} enthält weiterhin Daten und bleibt unverändert"
    if copied_to:
        message += f"; die Stände auf {', '.join(copied_to)} bleiben und lassen sich dort löschen"
    return RedirectResponse(f"/?message={quote(message)}", status_code=303)


@router.post("/clients/{client_id}/backup/trigger")
def trigger_backup(
    request: Request,
    client_id: int,
    csrf_token: str = Form(...),
    force: str | None = Form(None),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    forced = bool(force)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = connection.execute("SELECT * FROM clients WHERE id=? AND active=1", (client_id,)).fetchone()
        if not client:
            raise HTTPException(404)
        if not client["agent_token_hash"]:
            raise HTTPException(409, "Client muss zuerst onboarded werden")
        if connection.execute(
            "SELECT 1 FROM policy_cleanup_runs WHERE policy_id=? AND status IN ('queued','running')",
            (client["policy_id"],),
        ).fetchone():
            raise HTTPException(409, "Für diese Policy läuft gerade ein Cleanup")
        active = connection.execute(
            "SELECT * FROM backup_commands WHERE client_id=? AND status IN ('queued','claimed','running')",
            (client_id,),
        ).fetchone()
        if active or client["last_event"] == "started":
            raise HTTPException(409, "Backup ist bereits queued oder aktiv")
        schedule_state = client_schedule_state(connection, client)
        cursor = connection.execute(
            "INSERT INTO backup_commands(client_id,reason,status,force,due_at,policy_snapshot,"
            "requested_by,requested_at) VALUES(?, 'manual', 'queued', ?, ?, ?, ?, ?)",
            (
                client_id,
                forced,
                schedule_state["current_slot"],
                json.dumps(policy_payload(connection, client["policy_id"]), ensure_ascii=False),
                user["id"],
                now_iso(),
            ),
        )
        command_id = cursor.lastrowid
    audit(request, "backup.trigger", client["slug"], f"command_id={command_id} force={forced}", user_id=user["id"])
    message = (
        "Backup wurde beauftragt"
        if forced
        else "Backup wurde beauftragt; der Agent lehnt es ab, solange das Intervall noch nicht abgelaufen ist"
    )
    return RedirectResponse(f"/clients/{client_id}?message={quote(message)}", status_code=303)


def build_deployment_command(raw: str) -> str:
    base = str(application_settings()["public_base_url"]).rstrip("/")
    return (
        f"curl -fsS --retry 3 --retry-all-errors --proto '=https' --tlsv1.2 "
        f"'{base}/bootstrap' -H 'Authorization: Bearer {raw}' | python3"
    )


@router.post("/clients/{client_id}/token", response_class=HTMLResponse)
def create_deployment_token(
    request: Request,
    client_id: int,
    csrf_token: str = Form(...),
    run_initial_backup: str | None = Form(None),
    rotate_ssh_key: str | None = Form(None),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    raw = secrets.token_urlsafe(32)
    minutes = int(application_settings()["deployment_token_minutes"])
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=? AND active=1", (client_id,)).fetchone()
        if not client:
            raise HTTPException(404)
        start_immediately = bool(run_initial_backup)
        # A fresh key pair only makes sense for a source that already holds one;
        # a first deployment generates its key anyway.
        rotate_key = bool(rotate_ssh_key) and client_already_deployed(client)
        connection.execute(
            "UPDATE clients SET run_initial_backup=? WHERE id=?",
            (start_immediately, client_id),
        )
        connection.execute("DELETE FROM deployment_tokens WHERE client_id=? AND used_at IS NULL", (client_id,))
        connection.execute(
            "INSERT INTO deployment_tokens(token_hash,client_id,token_ciphertext,expires_at,rotate_ssh_key,"
            "created_by,created_at) VALUES(?,?,?,?,?,?,?)",
            (
                token_hash(raw),
                client_id,
                encrypt_deployment_token(raw),
                now_ts() + minutes * 60,
                rotate_key,
                user["id"],
                now_iso(),
            ),
        )
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
    audit(
        request,
        "deployment_token.create",
        client["slug"],
        f"expires={minutes}m initial_backup={start_immediately} rotate_ssh_key={rotate_key}",
    )
    return RedirectResponse(f"/clients/{client_id}/deployment", status_code=303)


@router.get("/clients/{client_id}/deployment", response_class=HTMLResponse)
def deployment_command_page(request: Request, client_id: int):
    require_user(request, admin=True)
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=? AND active=1", (client_id,)).fetchone()
        token = connection.execute(
            "SELECT * FROM deployment_tokens WHERE client_id=? AND used_at IS NULL AND expires_at>=? "
            "AND token_ciphertext IS NOT NULL ORDER BY created_at DESC LIMIT 1",
            (client_id, now_ts()),
        ).fetchone()
    if not client:
        raise HTTPException(404)
    command = ""
    expires_at = ""
    rotate_key = False
    if token:
        command = build_deployment_command(decrypt_deployment_token(token["token_ciphertext"]))
        expires_at = datetime.fromtimestamp(token["expires_at"], timezone.utc).astimezone().strftime("%d.%m.%Y %H:%M:%S %Z")
        rotate_key = bool(token["rotate_ssh_key"])
        audit(request, "deployment_token.view", client["slug"], f"expires_at={expires_at}")
    return render(
        request,
        "token_created.html",
        {
            "client": dict(client),
            "command": command,
            "minutes": int(application_settings()["deployment_token_minutes"]),
            "expires_at": expires_at,
            "start_immediately": bool(client["run_initial_backup"]),
            "rotate_ssh_key": rotate_key,
            "already_deployed": client_already_deployed(client),
        },
    )


@router.post("/clients/{client_id}/deployment/revoke")
def revoke_deployment_token(request: Request, client_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        if not client:
            raise HTTPException(404)
        connection.execute(
            "UPDATE deployment_tokens SET used_at=? WHERE client_id=? AND used_at IS NULL",
            ("revoked:" + now_iso(), client_id),
        )
    audit(request, "deployment_token.revoke", client["slug"], user_id=user["id"])
    return RedirectResponse(f"/clients/{client_id}", status_code=303)
