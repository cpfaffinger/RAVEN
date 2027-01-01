"""The pages for application backups: applications, their policies, runs and API tokens."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import applications
import backup_schedule

from application_inventory import index_local, inventory
from core import db, now_iso, token_hash
from auth import audit, require_user, verify_csrf
from routes_copies import APPLICATIONS, application_copies, free_targets
from rendering import render, validated_schedule
from routes_policies import validated_exclusion, validated_policy_path, validated_retention


router = APIRouter()

CONTAINER_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$")
DATABASE_RE = re.compile(r"^[^\x00-\x1f\x7f/\\`'\"]{1,64}$")
SOURCES_PER_APPLICATION = 50
RUNS_SHOWN = 50
SCHEDULE_FIELDS = ("schedule_mode", "schedule_times", "schedule_hour", "schedule_minute", "interval_hours")


def back(path: str, message: str) -> RedirectResponse:
    joiner = "&" if "?" in path else "?"
    return RedirectResponse(f"{path}{joiner}message={quote(message)}", status_code=303)


def validated_name(value: str) -> str:
    name = value.strip()
    if not 2 <= len(name) <= 80 or any(ord(char) < 32 for char in name):
        raise HTTPException(400, "Der Name muss 2 bis 80 Zeichen lang sein")
    return name


def validated_source(kind: str, value: str, container: str) -> tuple[str, str, str]:
    """Check one source the way the agent reads it and return kind, container and value."""
    value, container = value.strip(), container.strip()
    if kind in applications.DATABASE_KINDS:
        value = value or "*"
        if container and not CONTAINER_RE.fullmatch(container):
            raise HTTPException(400, "Kein gültiger Containername")
        if value != "*" and (not DATABASE_RE.fullmatch(value) or value in {".", ".."} or value.startswith("-")):
            raise HTTPException(400, "Kein gültiger Datenbankname; * steht für alle Datenbanken")
        return kind, container, value
    if kind == "path":
        return kind, "", validated_policy_path(value, "ordner", "tar")[0]
    if kind in {"volume", "container"}:
        if not CONTAINER_RE.fullmatch(value):
            raise HTTPException(400, f"Kein gültiger Name für: {applications.SOURCE_LABELS[kind]}")
        return kind, "", value
    if kind == "exclude":
        return kind, "", validated_exclusion(value)
    raise HTTPException(400, "Unbekannte Art von Quelle")


def validated_policy(form: dict[str, Any]) -> dict[str, Any]:
    """Check the form of an application policy and return its columns."""
    mode = form["schedule_mode"]
    if mode not in {"times", "interval", "manual"}:
        raise HTTPException(400, "Unbekannter Zeitplan")
    times = ""
    if mode == "times":
        try:
            times = ",".join(backup_schedule.normalized_times(form["schedule_times"]))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    hour, minute, interval, _offset = validated_schedule(
        form["schedule_hour"], form["schedule_minute"], form["interval_hours"]
    )
    cleanup, days, minimum = validated_retention(
        form["cleanup_enabled"], form["retention_days"], form["minimum_backups_to_keep"]
    )
    return {
        "name": validated_name(form["name"]), "description": form["description"].strip()[:1000],
        "schedule_mode": mode, "schedule_times": times, "schedule_hour": hour, "schedule_minute": minute,
        "interval_hours": interval, "cleanup_enabled": int(cleanup), "retention_days": days,
        "minimum_backups_to_keep": minimum, "mail_on_success": int(bool(form["mail_on_success"])),
        "mail_on_failure": int(bool(form["mail_on_failure"])),
    }


def choose_target(connection: sqlite3.Connection, value: str) -> int | None:
    """Read the field for a storage target; empty or 0 means this host."""
    target_id = optional_number(value, 0, 2**62, "Speicherziel") or None
    if target_id and not connection.execute("SELECT 1 FROM storage_targets WHERE id=?", (target_id,)).fetchone():
        raise HTTPException(404, "Speicherziel nicht gefunden")
    return target_id


def copy_names(connection: sqlite3.Connection, policy_id: int, main_id: int | None) -> list[str]:
    return [str(row["name"]) for row in applications.copy_targets(connection, policy_id, main_id)]


def target_choices(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    return [dict(row) for row in connection.execute("SELECT id,name FROM storage_targets ORDER BY name").fetchall()]


def optional_number(value: str, lowest: int, highest: int, label: str) -> int | None:
    """Read a field that falls back to the policy when it is empty."""
    if not value.strip():
        return None
    try:
        number = int(value)
    except ValueError as exc:
        raise HTTPException(400, f"{label}: keine Zahl") from exc
    if not lowest <= number <= highest:
        raise HTTPException(400, f"{label} muss zwischen {lowest} und {highest} liegen")
    return number


def require_application(connection: sqlite3.Connection, application_id: int) -> sqlite3.Row:
    application = applications.load_application(connection, application_id)
    if not application:
        raise HTTPException(404, "Applikation nicht gefunden")
    return application


def require_policy(connection: sqlite3.Connection, policy_id: int) -> sqlite3.Row:
    policy = connection.execute("SELECT * FROM application_policies WHERE id=?", (policy_id,)).fetchone()
    if not policy:
        raise HTTPException(404, "Policy für Applikationen nicht gefunden")
    return policy


def retention_text(source: Any, days: str = "retention_days", minimum: str = "minimum_backups_to_keep") -> str:
    if not source["cleanup_enabled"]:
        return "unbegrenzt"
    return f"{source[days]} Tage, mind. {source[minimum]} Stände"


def target_name(connection: sqlite3.Connection, target_id: int | None) -> str | None:
    row = connection.execute("SELECT name FROM storage_targets WHERE id=?", (target_id,)).fetchone()
    return str(row["name"]) if row else None


def application_entry(connection: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    """Collect what the overview and the page of a server show about one application."""
    latest = connection.execute(
        "SELECT * FROM application_runs WHERE application_id=? ORDER BY id DESC LIMIT 1", (row["id"],)
    ).fetchone()
    success = connection.execute(
        "SELECT finished_at,size_bytes FROM application_runs WHERE application_id=? AND status='success' "
        "ORDER BY id DESC LIMIT 1", (row["id"],),
    ).fetchone()
    return {
        **dict(row), "latest": dict(latest) if latest else None, "success": dict(success) if success else None,
        "schedule": applications.describe_schedule(row), "next_slot": applications.next_slot(row),
        "sources": [dict(item) for item in applications.load_sources(connection, row["id"])],
        "retention": retention_text(row, "effective_retention_days", "effective_minimum_backups"),
        "target": target_name(connection, row["effective_target_id"]),
        "copies": copy_names(connection, row["policy_id"], row["effective_target_id"]),
    }


def client_applications(connection: sqlite3.Connection, client_id: int) -> list[dict[str, Any]]:
    return [
        application_entry(connection, row) for row in
        connection.execute(applications.APPLICATION_QUERY + "WHERE a.client_id=? ORDER BY a.name", (client_id,)).fetchall()
    ]


def overview(request: Request, admin: bool, new_token: dict[str, str] | None = None) -> HTMLResponse:
    with db() as connection:
        listed = [
            application_entry(connection, row) for row in
            connection.execute(applications.APPLICATION_QUERY + "ORDER BY a.name").fetchall()
        ]
        policies = [
            {**dict(row), "schedule": applications.describe_schedule(row), "retention": retention_text(row),
             "target": target_name(connection, row["target_id"]),
             "copies": copy_names(connection, row["id"], row["target_id"])}
            for row in connection.execute(
                "SELECT p.*,(SELECT COUNT(*) FROM applications a WHERE a.policy_id=p.id) AS application_count "
                "FROM application_policies p ORDER BY p.name"
            ).fetchall()
        ]
        targets = target_choices(connection)
        tokens = connection.execute(
            "SELECT t.*,a.name AS application_name,u.username AS created_by_name FROM api_tokens t "
            "LEFT JOIN applications a ON a.id=t.application_id LEFT JOIN users u ON u.id=t.created_by ORDER BY t.name"
        ).fetchall()
    return render(request, "applications.html", {
        "applications": listed, "policies": policies, "tokens": tokens, "new_token": new_token,
        "targets": targets if admin else [],
        "interval_choices": backup_schedule.INTERVAL_CHOICES,
        "message": request.query_params.get("message", ""),
    })


@router.get("/applications", response_class=HTMLResponse)
def application_list(request: Request):
    user = require_user(request)
    return overview(request, user["role"] == "admin")


@router.get("/applications/new", response_class=HTMLResponse)
def application_new(request: Request):
    require_user(request, admin=True)
    with db() as connection:
        clients = connection.execute(
            "SELECT id,slug,source_hostname FROM clients WHERE active=1 AND agent_token_hash IS NOT NULL ORDER BY slug"
        ).fetchall()
        policies = connection.execute("SELECT * FROM application_policies ORDER BY name").fetchall()
    return render(request, "application_new.html", {
        "clients": clients,
        "policies": [{**dict(row), "schedule": applications.describe_schedule(row)} for row in policies],
        "selected_client": request.query_params.get("client", ""),
    })


@router.post("/applications")
def application_create(
    request: Request,
    name: str = Form(...),
    slug: str = Form(...),
    client_id: int = Form(...),
    policy_id: int = Form(...),
    description: str = Form(""),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    name, slug = validated_name(name), slug.strip().lower()
    if not applications.SLUG_RE.fullmatch(slug):
        raise HTTPException(400, "Die Kennung beginnt mit einem Buchstaben und besteht aus a-z, 0-9, _ und - (2 bis 40 Zeichen)")
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = connection.execute("SELECT * FROM clients WHERE id=? AND active=1", (client_id,)).fetchone()
        if not client or not client["agent_token_hash"]:
            raise HTTPException(409, "Der Server ist nicht onboarded; Applikationen brauchen seinen Agent")
        require_policy(connection, policy_id)
        if connection.execute("SELECT 1 FROM applications WHERE slug=?", (slug,)).fetchone():
            raise HTTPException(409, "Diese Kennung ist bereits vergeben")
        if applications.foreign_store(slug, client["username"]):
            raise HTTPException(409, "Unter dieser Kennung liegen Backups eines anderen Servers; bitte eine andere wählen")
        try:
            applications.ensure_store(slug, client["username"])
        except (OSError, KeyError) as exc:
            raise HTTPException(500, f"Zielordner konnte nicht angelegt werden: {exc}") from exc
        application_id = connection.execute(
            "INSERT INTO applications(slug,name,description,client_id,policy_id,schedule_since,created_at,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (slug, name, description.strip()[:1000], client_id, policy_id, now_iso(), now_iso(), now_iso()),
        ).lastrowid
    audit(request, "application.create", slug, f"server={client['slug']}", user_id=user["id"])
    return back(f"/applications/{application_id}?tab=sources", "Applikation angelegt. Jetzt festlegen, was gesichert wird")


@router.get("/applications/runs/{run_id}", response_class=HTMLResponse)
def application_run_detail(request: Request, run_id: int):
    require_user(request)
    with db() as connection:
        run = connection.execute(
            "SELECT r.*,u.username AS requested_by_name FROM application_runs r "
            "LEFT JOIN users u ON u.id=r.requested_by WHERE r.id=?", (run_id,),
        ).fetchone()
        if not run:
            raise HTTPException(404, "Lauf nicht gefunden")
        application = require_application(connection, run["application_id"])
        places = inventory(connection, "b.slug=? AND b.run_id=?", application["slug"], run["run_id"] or "")
        ticket = connection.execute(
            "SELECT k.outcome,k.message,k.closed_at,k.expires_at,t.name AS target_name FROM storage_tickets k "
            "JOIN storage_targets t ON t.id=k.target_id WHERE k.application_run_id=? ORDER BY k.created_at DESC LIMIT 1",
            (run_id,),
        ).fetchone()
    try:
        report = json.loads(run["report_json"] or "{}")
    except ValueError:
        report = {}
    return render(request, "application_run.html", {
        "run": dict(run), "application": dict(application), "report": report,
        "reasons": applications.REASON_LABELS,
        "directory": str(applications.application_directory(application["slug"]) / str(run["run_id"] or "")),
        "places": places, "ticket": ticket,
    })


@router.post("/applications/policies")
def application_policy_create(
    request: Request,
    name: str = Form(...),
    description: str = Form(""),
    schedule_mode: str = Form("times"),
    schedule_times: str = Form(""),
    schedule_hour: int = Form(0),
    schedule_minute: int = Form(0),
    interval_hours: int = Form(12),
    cleanup_enabled: str | None = Form(None),
    retention_days: int = Form(7),
    minimum_backups_to_keep: int = Form(3),
    mail_on_success: str | None = Form(None),
    mail_on_failure: str | None = Form(None),
    csrf_token: str = Form(...),
):
    form = dict(locals())
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    values = {**validated_policy(form), "schedule_since": now_iso(), "created_at": now_iso(), "updated_at": now_iso()}
    try:
        with db() as connection:
            policy_id = connection.execute(
                f"INSERT INTO application_policies({','.join(values)}) VALUES({','.join('?' for _ in values)})",
                tuple(values.values()),
            ).lastrowid
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Eine Policy mit diesem Namen gibt es bereits") from exc
    audit(request, "application_policy.create", values["name"], user_id=user["id"])
    return back(f"/applications/policies/{policy_id}?tab=storage", "Policy angelegt. Jetzt die Ablage festlegen")


@router.get("/applications/policies/{policy_id}", response_class=HTMLResponse)
def application_policy_detail(request: Request, policy_id: int):
    require_user(request)
    with db() as connection:
        policy = require_policy(connection, policy_id)
        assigned = connection.execute(
            "SELECT id,name,slug FROM applications WHERE policy_id=? ORDER BY name", (policy_id,)
        ).fetchall()
        targets = target_choices(connection)
        place = target_name(connection, policy["target_id"])
        copies = application_copies(connection, policy_id)
        choices = free_targets(connection, APPLICATIONS, policy_id, policy["target_id"])
    window = applications.schedule_window(policy, applications.local_now())
    return render(request, "application_policy.html", {
        "policy": policy, "applications": assigned, "copies": copies, "choices": choices, "schedule": applications.describe_schedule(policy),
        "retention": retention_text(policy), "next_slot": window[1] if window else None,
        "targets": targets, "place": place,
        "interval_choices": backup_schedule.INTERVAL_CHOICES,
        "message": request.query_params.get("message", ""),
    })


@router.post("/applications/policies/{policy_id}")
def application_policy_update(
    request: Request,
    policy_id: int,
    name: str = Form(...),
    description: str = Form(""),
    schedule_mode: str = Form("times"),
    schedule_times: str = Form(""),
    schedule_hour: int = Form(0),
    schedule_minute: int = Form(0),
    interval_hours: int = Form(12),
    cleanup_enabled: str | None = Form(None),
    retention_days: int = Form(7),
    minimum_backups_to_keep: int = Form(3),
    mail_on_success: str | None = Form(None),
    mail_on_failure: str | None = Form(None),
    csrf_token: str = Form(...),
):
    form = dict(locals())
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    values = {**validated_policy(form), "updated_at": now_iso()}
    try:
        with db() as connection:
            policy = require_policy(connection, policy_id)
            if any(policy[field] != values[field] for field in SCHEDULE_FIELDS):
                # A new time applies from its next occurrence, not for the one already past.
                values["schedule_since"] = now_iso()
            connection.execute(
                f"UPDATE application_policies SET {','.join(f'{key}=?' for key in values)} WHERE id=?",
                (*values.values(), policy_id),
            )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Eine Policy mit diesem Namen gibt es bereits") from exc
    audit(request, "application_policy.update", values["name"], user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    return back(f"/applications/policies/{policy_id}?tab=settings", "Policy gespeichert")


@router.post("/applications/policies/{policy_id}/target")
def application_policy_target(
    request: Request, policy_id: int, target_id: str = Form(""), direct: str | None = Form(None), csrf_token: str = Form(...),
):
    """Set the main place of the backups; a copy that goes there already becomes it."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        policy = require_policy(connection, policy_id)
        chosen = choose_target(connection, target_id)
        connection.execute("UPDATE application_policies SET target_id=?,direct=?,updated_at=? WHERE id=?",
                           (chosen, direct is not None, now_iso(), policy_id))
        connection.execute("DELETE FROM application_policy_copies WHERE policy_id=? AND target_id=?", (policy_id, chosen))
        name = target_name(connection, chosen)
    audit(request, "application_policy.target", policy["name"], (name or "RAVEN-Server") + (", direkt" if direct is not None else ""),
          user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    return back(f"/applications/policies/{policy_id}?tab=storage", f"Hauptziel ist jetzt {name or 'der RAVEN-Server'}")


@router.post("/applications/policies/{policy_id}/delete")
def application_policy_delete(request: Request, policy_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        policy = require_policy(connection, policy_id)
        if connection.execute("SELECT 1 FROM applications WHERE policy_id=?", (policy_id,)).fetchone():
            raise HTTPException(409, "Die Policy wird noch von Applikationen verwendet")
        connection.execute("DELETE FROM application_policies WHERE id=?", (policy_id,))
    audit(request, "application_policy.delete", policy["name"], user_id=user["id"])
    return back("/applications?tab=policies", "Policy gelöscht")


@router.post("/applications/tokens")
def api_token_create(
    request: Request, name: str = Form(...), application_id: str = Form(""), csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    name = validated_name(name)
    scope = optional_number(application_id, 1, 2**62, "Applikation")
    raw = "raven_" + secrets.token_urlsafe(32)
    try:
        with db() as connection:
            if scope is not None:
                require_application(connection, scope)
            connection.execute(
                "INSERT INTO api_tokens(name,token_hash,application_id,created_by,created_at) VALUES(?,?,?,?,?)",
                (name, token_hash(raw), scope, user["id"], now_iso()),
            )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Ein Token mit diesem Namen gibt es bereits") from exc
    audit(request, "api_token.create", name, user_id=user["id"])
    # Shown in the answer itself and nowhere else: a redirect would put it into an address.
    return overview(request, True, {"name": name, "value": raw})


@router.post("/applications/tokens/{token_id}/delete")
def api_token_delete(request: Request, token_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        token = connection.execute("SELECT name FROM api_tokens WHERE id=?", (token_id,)).fetchone()
        if not token:
            raise HTTPException(404, "Token nicht gefunden")
        connection.execute("DELETE FROM api_tokens WHERE id=?", (token_id,))
    audit(request, "api_token.delete", token["name"], user_id=user["id"])
    return back("/applications?tab=api", "Token widerrufen")


@router.get("/applications/{application_id}", response_class=HTMLResponse)
def application_detail(request: Request, application_id: int):
    require_user(request)
    with db() as connection:
        listed = require_application(connection, application_id)
    index_local(listed["slug"])
    with db() as connection:
        entry = application_entry(connection, require_application(connection, application_id))
        runs = [dict(row) for row in connection.execute(
            "SELECT r.*,u.username AS requested_by_name FROM application_runs r "
            "LEFT JOIN users u ON u.id=r.requested_by WHERE r.application_id=? ORDER BY r.id DESC LIMIT ?",
            (application_id, RUNS_SHOWN),
        ).fetchall()]
        open_run = applications.open_run(connection, application_id)
        waiting = applications.server_backup_waiting(connection, entry["client_id"])
        policies = [
            {**dict(row), "schedule": applications.describe_schedule(row)}
            for row in connection.execute("SELECT * FROM application_policies ORDER BY name").fetchall()
        ]
        backups = inventory(connection, "b.slug=?", entry["slug"])
        targets = target_choices(connection)
    return render(request, "application_detail.html", {
        "application": entry, "runs": runs, "backups": backups, "targets": targets,
        "stored_size": sum(row["size_bytes"] or 0 for row in backups if row["state"] != "missing"),
        "open_run": dict(open_run) if open_run else None, "server_backup_waiting": waiting,
        "policies": policies, "labels": applications.SOURCE_LABELS, "reasons": applications.REASON_LABELS,
        "directory": str(applications.application_directory(entry["slug"])),
        "message": request.query_params.get("message", ""),
    })


@router.post("/applications/{application_id}")
def application_update(
    request: Request,
    application_id: int,
    name: str = Form(...),
    description: str = Form(""),
    policy_id: int = Form(...),
    active: str | None = Form(None),
    retention_days: str = Form(""),
    minimum_backups_to_keep: str = Form(""),
    target: str = Form("policy"),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    name = validated_name(name)
    days = optional_number(retention_days, 1, 3650, "Frist in Tagen")
    minimum = optional_number(minimum_backups_to_keep, 1, 100, "Mindestens behaltene Stände")
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        application = require_application(connection, application_id)
        require_policy(connection, policy_id)
        # "policy" follows the policy, 0 keeps the backups on this host.
        override = None if target in {"", "policy"} else choose_target(connection, target) or 0
        since = application["schedule_since"]
        if policy_id != application["policy_id"] or (active and not application["active"]):
            since = now_iso()
        connection.execute(
            "UPDATE applications SET name=?,description=?,policy_id=?,active=?,schedule_since=?,retention_days=?,"
            "minimum_backups_to_keep=?,target_override=?,updated_at=? WHERE id=?",
            (name, description.strip()[:1000], policy_id, int(bool(active)), since, days, minimum, override,
             now_iso(), application_id),
        )
    audit(request, "application.update", application["slug"], user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    return back(f"/applications/{application_id}?tab=settings", "Applikation gespeichert")


@router.post("/applications/{application_id}/sources")
def application_source_add(
    request: Request,
    application_id: int,
    kind: str = Form(...),
    value: str = Form(""),
    container: str = Form(""),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    kind, container, value = validated_source(kind, value, container)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        application = require_application(connection, application_id)
        existing = applications.load_sources(connection, application_id)
        if len(existing) >= SOURCES_PER_APPLICATION:
            raise HTTPException(409, f"Höchstens {SOURCES_PER_APPLICATION} Quellen je Applikation")
        if (kind, container, value) in {(row["kind"], row["container"], row["value"]) for row in existing}:
            raise HTTPException(409, "Diese Quelle ist bereits eingetragen")
        connection.execute(
            "INSERT INTO application_sources(application_id,kind,container,value) VALUES(?,?,?,?)",
            (application_id, kind, container, value),
        )
    audit(request, "application.source_add", application["slug"], f"{kind} {container} {value}", user_id=user["id"])
    return back(f"/applications/{application_id}?tab=sources", "Quelle hinzugefügt")


@router.post("/applications/{application_id}/sources/{source_id}/delete")
def application_source_delete(request: Request, application_id: int, source_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        application = require_application(connection, application_id)
        source = connection.execute(
            "SELECT * FROM application_sources WHERE id=? AND application_id=?", (source_id, application_id)
        ).fetchone()
        if not source:
            raise HTTPException(404, "Quelle nicht gefunden")
        connection.execute("DELETE FROM application_sources WHERE id=?", (source_id,))
    audit(
        request, "application.source_delete", application["slug"],
        f"{source['kind']} {source['container']} {source['value']}", user_id=user["id"],
    )
    return back(f"/applications/{application_id}?tab=sources", "Quelle entfernt")


@router.post("/applications/{application_id}/backup")
def application_backup(request: Request, application_id: int, csrf_token: str = Form(...)):
    """Order a backup now. Open to every user: it adds a backup and changes nothing else."""
    user = require_user(request)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        application = require_application(connection, application_id)
        try:
            run_id, created = applications.request_run(connection, application, "manual", user_id=user["id"])
        except applications.ApplicationError as exc:
            raise HTTPException(409, str(exc)) from exc
    audit(request, "application.trigger", application["slug"], f"run={run_id} via=web", user_id=user["id"])
    return back(
        f"/applications/{application_id}",
        "Backup angefordert; der Agent holt den Auftrag innerhalb einer Minute ab" if created
        else "Für diese Applikation ist bereits ein Backup offen",
    )


@router.post("/applications/{application_id}/delete")
def application_delete(request: Request, application_id: int, csrf_token: str = Form(...)):
    """Forget an application. Its backups stay on disk until somebody removes them there."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        application = require_application(connection, application_id)
        run = applications.open_run(connection, application_id)
        if run and run["status"] != "queued":
            raise HTTPException(409, "Das Backup der Applikation läuft gerade")
        connection.execute("DELETE FROM applications WHERE id=?", (application_id,))
    audit(request, "application.delete", application["slug"], user_id=user["id"])
    return back("/applications", f"Applikation entfernt; ihre Backups liegen weiter unter {applications.application_directory(application['slug'])}")
