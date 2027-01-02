"""Page rendering and the view helpers several route modules share."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

import backup_schedule

from core import BASE_DIR, CHECKER_STATE, age_text, format_size, format_stamp, hours_since
from auth import session_user


templates = Jinja2Templates(directory=BASE_DIR / "templates")
templates.env.filters["stamp"] = format_stamp
templates.env.filters["ago"] = lambda value: age_text(hours_since(value)) or "–"
templates.env.filters["size"] = lambda value: format_size(value) if value is not None else "–"

def duration_label(seconds: Any) -> str:
    try:
        total = int(float(seconds))
    except (TypeError, ValueError):
        return "–"
    if total < 60:
        return f"{total} s"
    if total < 3600:
        return f"{total // 60} min {total % 60} s"
    return f"{total // 3600} h {total % 3600 // 60} min"


templates.env.filters["duration"] = duration_label


def page_tab(request: Request, keys: list[str]) -> str:
    """The tab the address asks for; the first one when it names none of them."""
    wanted = request.query_params.get("tab", "")
    return wanted if wanted in keys else keys[0]


templates.env.globals["page_tab"] = page_tab

STATUS_LABELS = {
    "active": "Aktiv", "stored": "Vollständig", "incomplete": "Unvollständig", "missing": "Fehlt", "deleting": "Wird gelöscht", "api_error": "API-Fehler", "claimed": "Übernommen", "cleaned": "Aufgeräumt",
    "cleanup_error": "Aufräumen fehlgeschlagen", "cleanup_required": "Aufräumen nötig",
    "creating_dns": "DNS-Eintrag wird angelegt", "error": "Fehler", "expired": "Abgelaufen",
    "failed": "Fehlgeschlagen", "failure": "Fehlgeschlagen", "heartbeat": "Lebenszeichen",
    "interrupted": "Abgebrochen", "ok": "Aktuell", "problems": "Mit Befund", "propagated": "Verteilt",
    "queued": "Wartet", "running": "Läuft", "satisfied": "Erledigt", "skipped": "Übersprungen",
    "stale": "Überfällig", "started": "Gestartet", "success": "Erfolgreich", "test": "Probelauf", "timeout": "Zeit abgelaufen",
    "paused": "Pausiert", "waiting": "Wartet auf das erste Backup", "unknown": "Unbekannt", "waiting_dns": "Wartet auf DNS",
}


def status_label(value: Any) -> str:
    """German wording of a status; an unknown one is shown as it is."""
    text = str(value or "unknown")
    return STATUS_LABELS.get(text.lower(), text)


templates.env.filters["status_label"] = status_label

STATIC_DIR = BASE_DIR / "static"


def asset(path: str) -> str:
    """Static URL with a cache-busting id derived from the file's mtime and size."""
    try:
        stat = (STATIC_DIR / path).stat()
    except OSError:
        return f"/static/{path}"
    return f"/static/{path}?v={int(stat.st_mtime):x}{stat.st_size:x}"


templates.env.globals["asset"] = asset

BUILD_FILE = BASE_DIR / "build.json"


def load_build_info(path=BUILD_FILE) -> dict[str, str]:
    """Version and build written by deploy/deploy.sh; empty fields mean an unreleased checkout."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    if not isinstance(raw, dict):
        raw = {}
    info = {key: str(raw.get(key) or "") for key in ("version", "build", "commit", "deployed_at")}
    parts = []
    if info["version"]:
        parts.append(f"v{info['version']}")
    if info["build"]:
        parts.append(f"Build {info['build']}")
    if info["commit"]:
        parts.append(info["commit"])
    info["label"] = " · ".join(parts) or "Entwicklungsstand"
    return info


# The service restarts on every deploy, so reading the file once is enough.
BUILD_INFO = load_build_info()
templates.env.globals["build"] = BUILD_INFO

NAV_SECTIONS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("explorer", ("/explorer",)),
    ("policies", ("/policies", "/applications/policies")),
    ("checker", ("/checker",)),
    ("storage", ("/storage",)),
    ("snapshots", ("/snapshots",)),
    ("processes", ("/processes",)),
    ("settings", ("/settings/application",)),
    ("smtp", ("/settings/smtp",)),
    ("tokens", ("/api-tokens",)),
    ("certificates", ("/certificates",)),
    ("users", ("/users",)),
    ("account", ("/account",)),
    ("manual", ("/manual",)),
    ("servers", ("/servers", "/clients")),
    ("backups", ("/", "/backups", "/applications")),
)
# What a page below a server is about, when it is not the server itself.
CLIENT_SECTIONS = {"explorer": "explorer", "backup": "backups", "logs": "backups"}


def nav_section(path: str) -> str:
    """Map a request path to the sidebar entry that should light up."""
    parts = path.split("/")
    if parts[1] == "clients" and len(parts) > 3 and parts[3] in CLIENT_SECTIONS:
        return CLIENT_SECTIONS[parts[3]]
    for key, prefixes in NAV_SECTIONS:
        for prefix in prefixes:
            if path == prefix or (prefix != "/" and path.startswith(prefix)):
                return key
    return ""


def render(request: Request, name: str, context: dict[str, Any], status_code: int = 200) -> HTMLResponse:
    user = session_user(request)
    merged = {
        "request": request,
        "user": user,
        "csrf": user["csrf_token"] if user else "",
        "nav_active": nav_section(request.url.path),
        **context,
    }
    return templates.TemplateResponse(name, merged, status_code=status_code)


def checker_results() -> dict[str, Any]:
    try:
        state = json.loads(CHECKER_STATE.read_text(encoding="utf-8"))
        return state.get("users", {})
    except Exception:
        return {}


def policy_mail_summary(policy: sqlite3.Row) -> str:
    """Name the backup events a policy sends mail for."""
    events = [
        label
        for column, label in (
            ("mail_on_success", "Erfolg"),
            ("mail_on_failure", "Fehler"),
            ("mail_on_skipped", "Ablehnung"),
        )
        if policy[column]
    ]
    return ", ".join(events) if events else "keine"


def validated_schedule(
    hour: Any, minute: Any, interval_hours: Any, offset_minutes: Any = 0
) -> tuple[int, int, int, int]:
    try:
        hours = backup_schedule.normalized_interval_hours(interval_hours)
        return (
            backup_schedule.normalized_hour(hour),
            backup_schedule.normalized_minute(minute),
            hours,
            backup_schedule.normalized_offset_minutes(offset_minutes, hours),
        )
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, str(exc) or "Ungueltiger Zeitplan") from exc
