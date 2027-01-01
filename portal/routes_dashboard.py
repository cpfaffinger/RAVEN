"""The server overview, its activity feed and the storage refresh."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import copies

from core import (
    HOME_ROOT, age_text, agent_script_asset, db, format_size, format_stamp, hours_since, parsed_timestamp,
    system_account_exists,
)
from auth import audit, require_user, verify_csrf
from rendering import checker_results, render
from workers import STORAGE_WAKEUP, backup_target_storage, storage_worker_state


router = APIRouter()


ACTIVITY_LIMIT = 30
ACTIVITY_KINDS = ("all", "backup", "application", "checker", "copy", "snapshot", "admin")
AUDIT_LABELS = {
    "api_token.create": "API-Token erstellt",
    "api_token.delete": "API-Token widerrufen",
    "application.create": "Applikation angelegt",
    "application.delete": "Applikation entfernt",
    "application.source_add": "Quelle einer Applikation hinzugefügt",
    "application.source_delete": "Quelle einer Applikation entfernt",
    "application.trigger": "Applikations-Backup angefordert",
    "application.update": "Applikation geändert",
    "application_policy.create": "Applikations-Policy angelegt",
    "application_policy.delete": "Applikations-Policy gelöscht",
    "application_policy.update": "Applikations-Policy geändert",
    "application_policy.copy_add": "Kopie einer Applikations-Policy eingetragen",
    "application_policy.copy_delete": "Kopie einer Applikations-Policy entfernt",
    "application_policy.copy_update": "Kopie einer Applikations-Policy geändert",
    "policy.target": "Hauptziel einer Policy geändert",
    "client.target": "Hauptziel eines Servers geändert",
    "client.receiver": "Zugang eines Servers umgestellt",
    "client.foreign_keys": "Fremde Schlüssel eines Servers entfernt",
    "storage.receiver": "Zugang aller Server umgestellt",
    "application_policy.target": "Hauptziel einer Applikations-Policy geändert",
    "policy.copy_add": "Kopie einer Policy eingetragen",
    "policy.copy_delete": "Kopie einer Policy entfernt",
    "policy.copy_update": "Kopie einer Policy geändert",
    "storage_target.account_delete": "Stände eines Servers am Speicherziel gelöscht",
    "storage_target.copy": "Kopie auf ein Speicherziel angefordert",
    "storage_target.pause": "Speicherziel angehalten",
    "storage_target.resume": "Speicherziel fortgesetzt",
    "storage_target.create": "Speicherziel angelegt",
    "storage_target.delete": "Speicherziel entfernt",
    "storage_target.host_key": "Hostschlüssel eines Speicherziels gepinnt",
    "storage_target.reindex": "Re-Index eines Speicherziels angefordert",
    "storage_target.test": "Speicherziel geprüft",
    "storage_target.detect": "Home-Ordner eines Speicherziels ermittelt",
    "storage_target.update": "Speicherziel geändert",
    "backup.trigger": "Backup manuell angefordert",
    "backup.download": "Datei aus Backup geladen",
    "backup.archive_download": "Datei aus Archiv geladen",
    "certificate.request": "Zertifikat angefordert",
    "checker.settings": "Checker-Einstellungen geändert",
    "checker.trigger": "Checkerlauf gestartet",
    "cleanup.trigger": "Policy-Cleanup angefordert",
    "mirror.create": "Spiegelziel angelegt",
    "mirror.delete": "Spiegelziel entfernt",
    "mirror.host_key": "Hostschlüssel gepinnt",
    "mirror.measure": "Speichermessung des Spiegelziels angefordert",
    "mirror.trigger": "Replikation angefordert",
    "mirror.update": "Spiegelziel geändert",
    "snapshot.account_create": "Snapshot-Profil angelegt",
    "snapshot.account_delete": "Snapshot-Profil entfernt",
    "snapshot.account_test": "Snapshot-Profil geprüft",
    "snapshot.account_update": "Snapshot-Profil geändert",
    "snapshot.create": "Snapshot-Server hinzugefügt",
    "snapshot.delete": "Snapshot-Server entfernt",
    "snapshot.trigger": "Snapshot angefordert",
    "snapshot.update": "Snapshot-Zeitplan geändert",
    "client.agent_config": "Agent-Konfiguration geändert",
    "client.create": "Server angelegt",
    "client.delete": "Server entfernt",
    "client.hostname": "Quellhostname geändert",
    "client.onboard": "Server onboarded",
    "client.policy_assign": "Policy zugewiesen",
    "clients.import": "Bestandskonten importiert",
    "cloudflare.credentials": "Cloudflare-Zugang geändert",
    "cloudflare.test": "Cloudflare-Zugang getestet",
    "deployment_token.create": "Deployment-Token erzeugt",
    "deployment_token.revoke": "Deployment-Token widerrufen",
    "deployment_token.view": "Deployment-Befehl angezeigt",
    "login.failed": "Fehlgeschlagene Anmeldung",
    "login.passkey_failed": "Fehlgeschlagene Passkey-Anmeldung",
    "login.rate_limited": "Anmeldung gesperrt",
    "login.success": "Anmeldung",
    "logout": "Abmeldung",
    "passkey.delete": "Passkey entfernt",
    "passkey.register": "Passkey hinzugefügt",
    "passkey.register_failed": "Passkey-Einrichtung fehlgeschlagen",
    "policy.create": "Policy angelegt",
    "policy.delete": "Policy gelöscht",
    "policy.duplicate": "Policy dupliziert",
    "policy.exclusion_add": "Ausschluss ergänzt",
    "policy.exclusion_delete": "Ausschluss entfernt",
    "policy.path_add": "Pfadregel ergänzt",
    "policy.path_delete": "Pfadregel entfernt",
    "policy.set_default": "Standard-Policy geändert",
    "policy.update": "Policy geändert",
    "storage.refresh": "Speichermessung angefordert",
    "portal.settings": "Portal-Konfiguration geändert",
    "smtp.settings": "SMTP-Einstellungen geändert",
    "user.create": "Benutzer angelegt",
    "user.notifications": "Mailoptionen geändert",
    "user.password_reset": "Passwort zurückgesetzt",
    "user.toggle": "Benutzer aktiviert oder deaktiviert",
}
FAILING_AUDIT_ACTIONS = {"login.failed", "login.passkey_failed", "login.rate_limited"}


def backup_event_entry(row: sqlite3.Row) -> dict[str, Any]:
    """Describe one agent event for the activity feed."""
    try:
        payload = json.loads(row["payload"] or "{}")
    except (TypeError, json.JSONDecodeError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    facts: list[str] = []
    if row["event"] == "success":
        volume = payload.get("logical_run_bytes")
        if isinstance(volume, int):
            facts.append(format_size(volume))
        duration = payload.get("duration_seconds")
        if isinstance(duration, (int, float)):
            facts.append(f"{duration:.0f} s")
        databases = sum(
            count for count in (
                (payload.get(engine) or {}).get("database_count") for engine in ("mariadb", "postgresql")
            ) if isinstance(count, int)
        )
        if databases:
            facts.append(f"{databases} Datenbanken")
    elif row["event"] == "failure":
        error = str(payload.get("error") or payload.get("error_type") or "").strip()
        phase = str(payload.get("phase") or "").strip()
        facts = [item for item in (f"Phase {phase}" if phase else "", error) if item]
    title = {
        "success": "Backup eingegangen",
        "failure": "Backup fehlgeschlagen",
        "started": "Backup gestartet",
    }[str(row["event"])]
    return {
        "at": parsed_timestamp(row["created_at"]),
        "kind": "backup",
        "status": {"success": "success", "failure": "failure"}.get(str(row["event"]), "running"),
        "title": title,
        "subject": str(row["slug"]),
        "detail": " · ".join(facts),
        "link": f"/clients/{int(row['client_id'])}",
    }


def activity_feed(kind: str = "all", limit: int = ACTIVITY_LIMIT) -> list[dict[str, Any]]:
    """Merge agent events, refusals, checker runs and audit entries into one stream."""
    entries: list[dict[str, Any]] = []
    with db() as connection:
        if kind in {"all", "backup"}:
            for row in connection.execute(
                "SELECT e.created_at,e.event,e.payload,c.slug,c.id AS client_id FROM status_events e "
                "JOIN clients c ON c.id=e.client_id WHERE e.event IN ('started','success','failure') "
                "ORDER BY e.id DESC LIMIT ?",
                (limit,),
            ):
                entries.append(backup_event_entry(row))
            for row in connection.execute(
                "SELECT b.finished_at,b.message,c.slug,c.id AS client_id FROM backup_commands b "
                "JOIN clients c ON c.id=b.client_id WHERE b.status='skipped' "
                "ORDER BY b.id DESC LIMIT ?",
                (limit,),
            ):
                entries.append({
                    "at": parsed_timestamp(row["finished_at"]),
                    "kind": "backup",
                    "status": "skipped",
                    "title": "Backup abgelehnt",
                    "subject": str(row["slug"]),
                    "detail": str(row["message"] or "Intervall noch nicht abgelaufen"),
                    "link": f"/clients/{int(row['client_id'])}",
                })
        if kind in {"all", "application"}:
            for row in connection.execute(
                "SELECT r.id,r.status,r.reason,r.finished_at,r.message,r.size_bytes,r.duration_seconds,a.name,c.slug "
                "FROM application_runs r JOIN applications a ON a.id=r.application_id "
                "JOIN clients c ON c.id=r.client_id WHERE r.finished_at IS NOT NULL ORDER BY r.id DESC LIMIT ?",
                (limit,),
            ):
                facts = [str(row["slug"]), format_size(row["size_bytes"]) if row["size_bytes"] is not None else ""]
                if row["status"] == "failure":
                    facts = [str(row["slug"]), str(row["message"] or "")]
                entries.append({
                    "at": parsed_timestamp(row["finished_at"]),
                    "kind": "application",
                    "status": row["status"],
                    "title": "Applikation gesichert" if row["status"] == "success" else "Applikations-Backup fehlgeschlagen",
                    "subject": str(row["name"]),
                    "detail": " · ".join(fact for fact in facts if fact),
                    "link": f"/applications/runs/{int(row['id'])}",
                })
        if kind in {"all", "checker"}:
            # The checker reports every hour with the same line; in the merged
            # view a few recent runs are enough to keep backups visible.
            checker_limit = limit if kind == "checker" else 3
            for row in connection.execute(
                "SELECT id,mode,status,summary,finished_at FROM checker_runs "
                "WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT ?",
                (checker_limit,),
            ):
                entries.append({
                    "at": parsed_timestamp(row["finished_at"]),
                    "kind": "checker",
                    "status": "success" if row["status"] == "success" else
                              "failure" if row["status"] == "error" else "warning",
                    "title": {
                        "normal": "Checkerlauf", "force": "Force-Report", "dry_run": "Dry-Run",
                        "smtp_check": "SMTP-Prüfung", "smtp_test": "Testmail",
                    }.get(str(row["mode"]), "Checkerlauf"),
                    "subject": "Checker",
                    "detail": str(row["summary"] or ""),
                    "link": f"/checker/runs/{int(row['id'])}",
                })
        if kind in {"all", "copy"}:
            for row in connection.execute(
                "SELECT r.id,r.status,r.summary,r.finished_at,r.mode,r.kind,t.name "
                "FROM storage_jobs r JOIN storage_targets t ON t.id=r.target_id "
                "WHERE r.finished_at IS NOT NULL ORDER BY r.id DESC LIMIT ?",
                (limit if kind == "copy" else 5,),
            ):
                entries.append({
                    "at": parsed_timestamp(row["finished_at"]),
                    "kind": "copy",
                    "status": "success" if row["status"] == "success" else "failure",
                    "title": "Löschen am Ziel" if row["kind"] == "remove" else
                             "Kopie manuell" if row["mode"] == "manual" else "Kopie",
                    "subject": str(row["name"]),
                    "detail": str(row["summary"] or ""),
                    "link": f"/storage/jobs/{int(row['id'])}",
                })
        if kind in {"all", "snapshot"}:
            for row in connection.execute(
                "SELECT r.id,r.status,r.summary,r.finished_at,r.mode,t.name "
                "FROM snapshot_runs r JOIN snapshot_targets t ON t.id=r.target_id "
                "WHERE r.finished_at IS NOT NULL ORDER BY r.id DESC LIMIT ?",
                (limit if kind == "snapshot" else 5,),
            ):
                entries.append({
                    "at": parsed_timestamp(row["finished_at"]),
                    "kind": "snapshot",
                    "status": "success" if row["status"] == "success" else "failure",
                    "title": "Snapshot manuell" if row["mode"] == "manual" else "Snapshot",
                    "subject": str(row["name"]),
                    "detail": str(row["summary"] or ""),
                    "link": f"/snapshots/runs/{int(row['id'])}",
                })
        if kind in {"all", "admin"}:
            for row in connection.execute(
                "SELECT a.created_at,a.action,a.target,a.details,u.username FROM audit_log a "
                "LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT ?",
                (limit,),
            ):
                action = str(row["action"])
                entries.append({
                    "at": parsed_timestamp(row["created_at"]),
                    "kind": "admin",
                    "status": "failure" if action in FAILING_AUDIT_ACTIONS else "info",
                    "title": AUDIT_LABELS.get(action, action),
                    "subject": str(row["target"] or row["username"] or "Portal"),
                    "detail": str(row["username"] or "System"),
                    "link": None,
                })
    entries = [entry for entry in entries if entry["at"]]
    entries.sort(key=lambda entry: entry["at"], reverse=True)
    for entry in entries[:limit]:
        entry["when"] = entry["at"].astimezone().strftime("%d.%m. %H:%M")
    return entries[:limit]


# The agent polls every minute; two missed polls are no reason for alarm yet.
AGENT_SILENCE_SECONDS = 180


def agent_script_digest() -> str:
    try:
        return agent_script_asset()[0]
    except OSError:
        return ""


def agent_backing_up(client: dict[str, Any]) -> bool:
    """Tell whether the agent reported a run that has not ended yet.

    The agent polls only while it holds its run lock, so it is silent for as long
    as a backup takes. A run that died is closed by the next poll, or by the
    scheduler when no poll comes any more.
    """
    return client.get("last_event") == "started"


def agent_online(client: dict[str, Any]) -> bool:
    if agent_backing_up(client):
        return True
    last_poll = parsed_timestamp(client.get("last_poll_at"))
    return bool(last_poll) and (datetime.now().astimezone() - last_poll).total_seconds() <= AGENT_SILENCE_SECONDS


def agent_state(client: dict[str, Any], current_script_digest: str) -> dict[str, Any]:
    """Classify how far a source server has been converted to the RAVEN agent.

    The rank orders the states from "needs attention" to "done" so the overview
    can be sorted by conversion progress.
    """
    if not client.get("agent_token_hash"):
        return {
            "state": "unconverted", "label": "Nicht umgerüstet", "rank": 0,
            "hint": "Noch kein Agent onboarded; Curl-Deployment ausstehend",
        }
    if agent_backing_up(client):
        return {
            "state": "running", "label": "Sichert gerade", "rank": 4,
            "hint": f"Backup läuft seit {format_stamp(client.get('last_event_at'))}",
        }
    if not agent_online(client):
        last_poll = parsed_timestamp(client.get("last_poll_at"))
        return {
            "state": "offline", "rank": 1,
            "label": f"Offline {age_text(hours_since(client['last_poll_at'])).replace('vor', 'seit')}"
                     if last_poll else "Offline",
            "hint": f"Letzter Poll {format_stamp(client['last_poll_at'])}" if last_poll else "Hat sich noch nie gemeldet",
        }
    reported = str(client.get("agent_script_sha256") or "")
    if not reported:
        return {
            "state": "legacy", "label": "Alter Agent", "rank": 2,
            "hint": "Agent meldet keine Skriptversion; einmalig neu ausrollen",
        }
    if current_script_digest and reported != current_script_digest:
        return {
            "state": "outdated", "label": "Aktualisiert sich", "rank": 3,
            "hint": "Neues Agent-Skript wird beim nächsten Poll übernommen",
        }
    return {"state": "current", "label": "Online", "rank": 4, "hint": "Agent online und auf Portalstand"}


HISTORY_DAYS = 14
HISTORY_LABELS = {
    "success": "gesichert", "failure": "fehlgeschlagen", "missing": "kein Backup",
    "pending": "heute noch kein Backup", "idle": "kein Backup fällig", "none": "noch nicht aufgenommen",
}
SORTS = ("state", "server", "volume", "storage", "agent")
# The agent replaces an outdated script on its own, so that state needs nobody.
AGENT_PROBLEMS = {"unconverted", "offline", "legacy"}
STATE_VIEWS = {
    "OK": ("ok", "Aktuell"), "STALE": ("stale", "Überfällig"), "ERROR": ("error", "Fehler"),
    "FAILURE": ("error", "Fehler"), "RUNNING": ("running", "Läuft"), "SUCCESS": ("unknown", "Noch nicht geprüft"),
}
STATE_RANKS = {"error": 0, "stale": 1, "unknown": 2}


def backup_history(connection: sqlite3.Connection, client_id: int | None = None) -> dict[int, list[dict[str, str]]]:
    """Tell for every server how each of the last days went, oldest first.

    Days before the first reported backup stay blank, and a policy that backs up
    less than once a day cannot miss a single day.
    """
    today = datetime.now().astimezone().date()
    days = [today - timedelta(days=offset) for offset in range(HISTORY_DAYS - 1, -1, -1)]
    since = (datetime.now(timezone.utc) - timedelta(days=HISTORY_DAYS)).isoformat()
    outcomes: dict[int, dict[Any, dict[str, str]]] = {}
    for row in connection.execute(
        "SELECT client_id,event,created_at FROM status_events "
        "WHERE event IN ('success','failure') AND created_at>=? AND (? IS NULL OR client_id=?) ORDER BY id",
        (since, client_id, client_id),
    ):
        moment = parsed_timestamp(row["created_at"])
        if not moment:
            continue
        moment = moment.astimezone()
        seen = outcomes.setdefault(int(row["client_id"]), {})
        # One success makes the day a good one, whatever failed around it.
        if row["event"] == "success" or moment.date() not in seen:
            seen[moment.date()] = {"state": str(row["event"]), "time": moment.strftime("%H:%M")}
    history: dict[int, list[dict[str, str]]] = {}
    for row in connection.execute(
        "SELECT c.id,p.interval_hours,(SELECT MIN(e.created_at) FROM status_events e "
        "WHERE e.client_id=c.id AND e.event IN ('success','failure')) AS first_at "
        "FROM clients c LEFT JOIN backup_policies p ON p.id=c.policy_id WHERE ? IS NULL OR c.id=?",
        (client_id, client_id),
    ):
        first = parsed_timestamp(row["first_at"])
        first_day = first.astimezone().date() if first else None
        seen = outcomes.get(int(row["id"]), {})
        entries = []
        for day in days:
            outcome = seen.get(day)
            if outcome:
                state = outcome["state"]
            elif first_day is None or day < first_day:
                state = "none"
            elif day == today:
                state = "pending"
            else:
                state = "idle" if int(row["interval_hours"] or 24) > 24 else "missing"
            time = f" um {outcome['time']}" if outcome else ""
            entries.append({"state": state, "title": f"{day:%d.%m.}: {HISTORY_LABELS[state]}{time}"})
        history[int(row["id"])] = entries
    return history


def first_int(*values: Any) -> int | None:
    """Return the first value when it is a usable size; a bad one counts as unknown."""
    for value in values:
        if value is None:
            continue
        try:
            number = int(value)
        except (TypeError, ValueError):
            return None
        return number if number >= 0 else None
    return None


def backup_volume(result: dict[str, Any], payload: dict[str, Any]) -> int | None:
    """Size of the last backup: what the checker measured, otherwise what the agent reported."""
    return first_int(
        result.get("volume_bytes"), payload.get("protected_logical_bytes"), payload.get("logical_run_bytes")
    )


def server_view(client: dict[str, Any], result: dict[str, Any], script_digest: str) -> dict[str, Any]:
    """Add everything the overview shows about one server."""
    client["account_exists"] = system_account_exists(client["username"])
    client["agent"] = agent_state(client, script_digest)
    try:
        payload = json.loads(client.get("last_payload") or "{}")
    except (TypeError, json.JSONDecodeError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    status = result.get("status") or ("RUNNING" if client["last_event"] == "started" else client["last_event"])
    css, label = STATE_VIEWS.get(str(status or "").upper(), ("unknown", "Noch nicht geprüft"))
    # Without its account the server cannot deliver backups, whatever the last check said.
    if not client["account_exists"]:
        css, label = "error", "Systemkonto fehlt"
    client["state"] = {"css": css, "label": label}
    client["result"] = result
    client["last_backup_at"] = result.get("latest") or client["last_success_at"]
    client["volume_bytes"] = backup_volume(result, payload)
    client["volume"] = format_size(client["volume_bytes"]) if client["volume_bytes"] is not None else "Noch keine Messung"
    client["volume_source"] = (
        "Vom Checker gemessen" if result.get("volume_bytes") is not None else "Vom Agenten gemeldet"
    )
    client["retention"] = (
        f"{int(client['retention_days'])} Tage, mind. {int(client['minimum_snapshots_to_keep'])}"
        if client.get("cleanup_enabled") else "Ohne Aufräumen"
    )
    agent_problem = client["agent"]["state"] in AGENT_PROBLEMS
    client["attention"] = css in STATE_RANKS or agent_problem
    client["rank"] = STATE_RANKS.get(css, 3 if agent_problem else 4)
    return client


def sorted_servers(clients: list[dict[str, Any]], sort: str, direction: str) -> list[dict[str, Any]]:
    clients = sorted(clients, key=lambda client: client["slug"])
    reverse = direction == "desc"
    if sort in ("volume", "storage"):
        field = f"{sort}_bytes"
        known = [client for client in clients if client[field] is not None]
        unknown = [client for client in clients if client[field] is None]
        return sorted(known, key=lambda client: int(client[field]), reverse=reverse) + unknown
    keys = {
        "server": lambda client: client["slug"],
        "agent": lambda client: client["agent"]["rank"],
        "state": lambda client: client["rank"],
    }
    return sorted(clients, key=keys[sort], reverse=reverse)


def count_text(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def overview_summary(clients: list[dict[str, Any]], counts: dict[str, int]) -> str:
    """Say in one sentence whether somebody has to act."""
    if not clients:
        return "Noch kein Server aufgenommen."
    open_points = [
        text for text in (
            count_text(counts["error"], "Server mit Fehler", "Server mit Fehler") if counts["error"] else "",
            count_text(counts["stale"], "Backup überfällig", "Backups überfällig") if counts["stale"] else "",
            count_text(counts["unknown"], "Server noch nicht geprüft", "Server noch nicht geprüft") if counts["unknown"] else "",
            count_text(counts["agent"], "Agent braucht Aufmerksamkeit", "Agenten brauchen Aufmerksamkeit")
            if counts["agent"] else "",
        ) if text
    ]
    if not open_points:
        return "Alle Backups sind aktuell, alle Agenten sind online."
    return " · ".join(open_points)


@router.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request, sort: str = "state", direction: str = "asc", activity: str = "all", show: str = "all"
):
    require_user(request)
    sort = sort if sort in SORTS else "state"
    activity = activity if activity in ACTIVITY_KINDS else "all"
    direction = direction if direction in {"asc", "desc"} else "asc"
    checks = checker_results()
    script_digest = agent_script_digest()
    with db() as connection:
        rows = connection.execute(
            "SELECT c.*,p.name AS policy_name,p.cleanup_enabled,p.retention_days,p.minimum_snapshots_to_keep "
            "FROM clients c LEFT JOIN backup_policies p ON p.id=c.policy_id"
        ).fetchall()
        history = backup_history(connection)
        places = copies.main_places(connection)
        checked_at = connection.execute(
            "SELECT MAX(finished_at) FROM checker_runs WHERE mode IN ('normal','force')"
        ).fetchone()[0]
    clients = [
        server_view(dict(row), checks.get(row["username"], {}).get("result", {}), script_digest) for row in rows
    ]
    for client in clients:
        if place := places.get(client["username"]):
            client.update(storage_place=place["name"], storage_bytes=int(place["size_bytes"] or 0), storage_error="")
    # The share is one of the disk of this host.
    stored = sum(int(client["storage_bytes"] or 0) for client in clients if not client.get("storage_place"))
    for client in clients:
        client["history"] = history[int(client["id"])]
        client["storage_share"] = round(int(client["storage_bytes"] or 0) / stored * 100, 1) if stored else 0.0
    css = [client["state"]["css"] for client in clients]
    counts = {
        "all": len(clients),
        "attention": sum(client["attention"] for client in clients),
        "ok": css.count("ok"),
        "running": css.count("running"),
        "stale": css.count("stale"),
        "error": css.count("error"),
        "unknown": css.count("unknown"),
        "agent": sum(client["agent"]["state"] in AGENT_PROBLEMS for client in clients),
    }
    filters = {
        "all": ("Alle", lambda client: True),
        "attention": ("Handlungsbedarf", lambda client: client["attention"]),
        "error": ("Fehler", lambda client: client["state"]["css"] == "error"),
        "stale": ("Überfällig", lambda client: client["state"]["css"] == "stale"),
        "agent": ("Agent", lambda client: client["agent"]["state"] in AGENT_PROBLEMS),
    }
    show = show if show in filters else "all"
    return render(
        request,
        "dashboard.html",
        {
            "clients": sorted_servers([client for client in clients if filters[show][1](client)], sort, direction),
            "counts": counts,
            "summary": overview_summary(clients, counts),
            # A filter without any match is noise, unless it is the one being looked at.
            "filters": [
                (key, label, counts[key]) for key, (label, _match) in filters.items()
                if counts[key] or key in ("all", show)
            ],
            "show": show,
            "sort": sort,
            "direction": direction,
            "activity": activity,
            "activity_entries": activity_feed(activity),
            "checked_at": checked_at,
            "target_storage": backup_target_storage(),
            "storage_worker": storage_worker_state(),
            "message": request.query_params.get("message", ""),
        },
    )


@router.post("/storage/refresh")
def storage_refresh(request: Request, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    state = storage_worker_state()
    if not state.get("running"):
        STORAGE_WAKEUP.set()
    audit(request, "storage.refresh", str(HOME_ROOT), "requested", user_id=user["id"])
    message = "Speichermessung läuft bereits" if state.get("running") else "Speichermessung wurde angefordert"
    return RedirectResponse(f"/?message={quote(message)}", status_code=303)
