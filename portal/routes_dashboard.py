"""The overview of all backups, its activity feed and the storage refresh."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse

import applications
import copies
import server_backups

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
    "client.target": "Hauptziel eines Server-Backups geändert",
    "application.pause": "Applikation pausiert",
    "application.resume": "Applikation fortgesetzt",
    "server_backup.create": "Sicherung eines Servers angelegt",
    "server_backup.pause": "Sicherung eines Servers pausiert",
    "server_backup.resume": "Sicherung eines Servers fortgesetzt",
    "server_backup.remove": "Sicherung eines Servers entfernt",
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
        "link": f"/clients/{int(row['client_id'])}/backup",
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
                    "link": f"/clients/{int(row['client_id'])}/backup",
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
SORTS = ("state", "name", "volume", "storage")
# The agent replaces an outdated script on its own, so that state needs nobody.
AGENT_PROBLEMS = {"unconverted", "offline", "legacy"}
STATE_VIEWS = {
    "OK": ("ok", "Aktuell"), "STALE": ("stale", "Überfällig"), "ERROR": ("error", "Fehler"),
    "FAILURE": ("error", "Fehler"), "RUNNING": ("running", "Läuft"), "SUCCESS": ("unknown", "Noch nicht geprüft"),
}
STATE_RANKS = {"error": 0, "stale": 1, "unknown": 2}


def day_history(
    outcomes: dict[Any, dict[str, str]], first: datetime | None, since: datetime | None, scheduled: bool, interval_hours: int,
) -> list[dict[str, str]]:
    """Tell how each of the last days of one backup went, oldest first.

    Days before the first backup stay blank. A day without one is only missed
    if one was due: not without a schedule, not with an interval above a day,
    and not before ``since``, while the backup was paused.
    """
    today = datetime.now().astimezone().date()
    first_day = first.astimezone().date() if first else None
    since_day = since.astimezone().date() if since else None
    entries = []
    for offset in range(HISTORY_DAYS - 1, -1, -1):
        day = today - timedelta(days=offset)
        outcome = outcomes.get(day)
        if outcome:
            state = outcome["state"]
        elif first_day is None or day < first_day:
            state = "none"
        elif day == today:
            state = "pending" if scheduled else "idle"
        else:
            due = scheduled and interval_hours <= 24 and not (since_day and day < since_day)
            state = "missing" if due else "idle"
        time = f" um {outcome['time']}" if outcome else ""
        entries.append({"state": state, "title": f"{day:%d.%m.}: {HISTORY_LABELS[state]}{time}"})
    return entries


def daily_outcomes(rows: Any) -> dict[int, dict[Any, dict[str, str]]]:
    """Sort rows of (owner, outcome, time) by owner and day."""
    outcomes: dict[int, dict[Any, dict[str, str]]] = {}
    for owner, outcome, at in rows:
        moment = parsed_timestamp(at)
        if not moment:
            continue
        moment = moment.astimezone()
        seen = outcomes.setdefault(int(owner), {})
        # One success makes the day a good one, whatever failed around it.
        if outcome == "success" or moment.date() not in seen:
            seen[moment.date()] = {"state": str(outcome), "time": moment.strftime("%H:%M")}
    return outcomes


def history_start() -> str:
    return (datetime.now(timezone.utc) - timedelta(days=HISTORY_DAYS)).isoformat()


def backup_history(connection: sqlite3.Connection, client_id: int | None = None) -> dict[int, list[dict[str, str]]]:
    """Return the last days of every server with a backup."""
    outcomes = daily_outcomes(connection.execute(
        "SELECT client_id,event,created_at FROM status_events "
        "WHERE event IN ('success','failure') AND created_at>=? AND (? IS NULL OR client_id=?) ORDER BY id",
        (history_start(), client_id, client_id),
    ))
    return {
        int(row["id"]): day_history(
            outcomes.get(int(row["id"]), {}), parsed_timestamp(row["first_at"]), parsed_timestamp(row["since"]),
            bool(row["active"]), int(row["interval_hours"]))
        for row in connection.execute(
            "SELECT s.id,g.active,g.since,p.interval_hours,(SELECT MIN(e.created_at) FROM status_events e "
            "WHERE e.client_id=s.id AND e.event IN ('success','failure')) AS first_at "
            f"FROM {server_backups.SERVERS} WHERE ? IS NULL OR s.id=?", (client_id, client_id))
    }


def application_history(connection: sqlite3.Connection, rows: list[sqlite3.Row]) -> dict[int, list[dict[str, str]]]:
    """Return the last days of the given applications."""
    outcomes = daily_outcomes(connection.execute(
        "SELECT application_id,status,finished_at FROM application_runs "
        "WHERE status IN ('success','failure') AND finished_at>=? ORDER BY id", (history_start(),)))
    first = {row["application_id"]: row["first_at"] for row in connection.execute(
        "SELECT application_id,MIN(finished_at) AS first_at FROM application_runs "
        "WHERE status IN ('success','failure') GROUP BY application_id")}
    return {
        int(row["id"]): day_history(
            outcomes.get(int(row["id"]), {}), parsed_timestamp(first.get(row["id"])), parsed_timestamp(row["schedule_since"]),
            bool(row["active"]) and row["schedule_mode"] != "manual",
            int(row["interval_hours"]) if row["schedule_mode"] == "interval" else 24)
        for row in rows
    }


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


def host_view(client: dict[str, Any], script_digest: str) -> dict[str, Any]:
    """Add what every list shows about the server itself."""
    client["account_exists"] = system_account_exists(client["username"])
    client["agent"] = agent_state(client, script_digest)
    client["agent_problem"] = client["agent"]["state"] in AGENT_PROBLEMS
    return client


def server_state(client: dict[str, Any], result: dict[str, Any], awaited: bool) -> tuple[str, str]:
    """Say how the backup of a server is doing."""
    # Without its account the server cannot deliver backups, whatever the last check said.
    if not client["account_exists"]:
        return "error", "Systemkonto fehlt"
    if client["last_event"] == "started":
        return STATE_VIEWS["RUNNING"]
    if not client["backup_active"]:
        return "paused", "Pausiert"
    if not awaited:
        # Nothing to wait for any more once the awaited one has failed.
        since, last = parsed_timestamp(client["backup_since"]), parsed_timestamp(client["last_event_at"])
        if client["last_event"] == "failure" and since and last and last >= since:
            return STATE_VIEWS["ERROR"]
        return "waiting", f"Wartet auf das {'nächste' if client['last_success_at'] else 'erste'} Backup"
    return STATE_VIEWS.get(str(result.get("status") or client["last_event"] or "").upper(), ("unknown", "Noch nicht geprüft"))


def server_entry(client: dict[str, Any], result: dict[str, Any], awaited: bool) -> dict[str, Any]:
    """Describe the backup of a whole server for the overview."""
    try:
        payload = json.loads(client.get("last_payload") or "{}")
    except (TypeError, json.JSONDecodeError):
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    css, label = server_state(client, result, awaited)
    volume = backup_volume(result, payload)
    return {
        "kind": "server", "kind_label": "Ganzer Server", "id": int(client["id"]), "name": client["slug"],
        "link": f"/clients/{client['id']}/backup", "host": client["source_hostname"] or client["username"],
        "search": f"{client['slug']} {client['source_hostname'] or ''} {client['username']} {client['policy_name'] or ''} server",
        "client": client, "state": {"css": css, "label": label}, "result": result,
        "detail": str(result.get("detail") or "") if client["account_exists"] and css in {"error", "stale"} else "",
        "last_backup_at": result.get("latest") or client["last_success_at"],
        "volume_bytes": volume,
        "volume_source": "Vom Checker gemessen" if result.get("volume_bytes") is not None else "Vom Agenten gemeldet",
        "storage_bytes": client["storage_bytes"], "storage_place": "", "storage_error": client["storage_error"],
        "storage_checked_at": client["storage_checked_at"],
        "policy_name": client["policy_name"], "policy_link": f"/policies/{client['policy_id']}",
        "retention": (
            f"{int(client['retention_days'])} Tage, mind. {int(client['minimum_snapshots_to_keep'])}"
            if client.get("cleanup_enabled") else "Ohne Aufräumen"
        ),
    }


def application_state(row: Any, latest: Any, result: dict[str, Any]) -> tuple[str, str, str]:
    """Say how the backup of an application is doing, and why if it is not well."""
    if latest and latest["status"] in {"queued", "claimed", "running"}:
        return (*STATE_VIEWS["RUNNING"], "")
    if not row["active"]:
        return "paused", "Pausiert", ""
    # The checker looks once an hour; a run that failed since then counts at once.
    if latest and latest["status"] == "failure":
        return (*STATE_VIEWS["ERROR"], str(latest["message"] or ""))
    checked = str(result.get("status") or "").upper()
    if checked in {"STALE", "ERROR"}:
        return (*STATE_VIEWS[checked], str(result.get("detail") or ""))
    if latest:
        return (*STATE_VIEWS["OK"], "")
    return "waiting", "Wartet auf das erste Backup", ""


def application_entries(
    connection: sqlite3.Connection, checks: dict[str, Any], hosts: dict[int, dict[str, Any]], client_id: int | None = None,
) -> list[dict[str, Any]]:
    """Describe the backups of the applications for the overview."""
    rows = connection.execute(
        applications.APPLICATION_QUERY + "WHERE ? IS NULL OR a.client_id=? ORDER BY a.name", (client_id, client_id)).fetchall()
    history = application_history(connection, rows)
    targets = {row["id"]: str(row["name"]) for row in connection.execute("SELECT id,name FROM storage_targets")}
    entries = []
    for row in rows:
        latest = connection.execute(
            "SELECT status,message FROM application_runs WHERE application_id=? ORDER BY id DESC LIMIT 1", (row["id"],)).fetchone()
        success = connection.execute(
            "SELECT finished_at,size_bytes FROM application_runs WHERE application_id=? AND status='success' "
            "ORDER BY id DESC LIMIT 1", (row["id"],)).fetchone()
        stored = connection.execute(
            "SELECT SUM(size_bytes) FROM backups WHERE kind='application' AND slug=? AND state='stored' AND target_id IS ?",
            (row["slug"], row["effective_target_id"])).fetchone()[0]
        css, label, detail = application_state(row, latest, checks.get(f"APP_{row['slug']}", {}).get("result", {}))
        entries.append({
            "kind": "application", "kind_label": "Applikation", "id": int(row["id"]), "name": row["name"],
            "link": f"/applications/{row['id']}", "host": f"auf {row['client_slug']}",
            "search": f"{row['name']} {row['slug']} {row['client_slug']} {row['source_hostname'] or ''} {row['policy_name']} applikation",
            "client": hosts[int(row["client_id"])], "state": {"css": css, "label": label}, "detail": detail,
            "last_backup_at": success["finished_at"] if success else None,
            "volume_bytes": success["size_bytes"] if success else None, "volume_source": "Vom Agenten gemeldet",
            "storage_bytes": int(stored or 0), "storage_place": targets.get(row["effective_target_id"], ""),
            "storage_error": "", "storage_checked_at": None,
            "policy_name": row["policy_name"], "policy_link": f"/applications/policies/{row['policy_id']}",
            "retention": (
                f"{row['effective_retention_days']} Tage, mind. {row['effective_minimum_backups']}"
                if row["cleanup_enabled"] else "Ohne Aufräumen"
            ),
            "schedule": applications.describe_schedule(row) if row["active"] else "pausiert",
            "next_slot": applications.next_slot(row), "history": history[int(row["id"])],
        })
    return entries


OVERVIEW_QUERY = (
    "SELECT c.*,g.policy_id,g.active AS backup_active,g.since AS backup_since,g.target_override,p.name AS policy_name,"
    "p.cleanup_enabled,p.retention_days,p.minimum_snapshots_to_keep,p.interval_hours,p.start_offset_minutes FROM clients c "
    "LEFT JOIN server_backups g ON g.client_id=c.id LEFT JOIN backup_policies p ON p.id=g.policy_id "
)


def backup_entries(
    connection: sqlite3.Connection, client_id: int | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return the servers and everything that backs them up, each with its state."""
    checks, script_digest = checker_results(), agent_script_digest()
    clients = [host_view(dict(row), script_digest) for row in connection.execute(
        OVERVIEW_QUERY + "WHERE ? IS NULL OR c.id=? ORDER BY c.slug", (client_id, client_id))]
    history = backup_history(connection, client_id)
    places = copies.main_places(connection)
    entries = []
    for client in clients:
        if client["policy_id"] is None:
            continue
        awaited = server_backups.awaited(client, int(client["interval_hours"]), int(client["start_offset_minutes"]))
        entry = server_entry(client, checks.get(client["username"], {}).get("result", {}), awaited)
        entry["history"] = history[int(client["id"])]
        if place := places.get(client["username"]):
            entry.update(storage_place=place["name"], storage_bytes=int(place["size_bytes"] or 0), storage_error="")
        entries.append(entry)
    entries += application_entries(connection, checks, {int(client["id"]): client for client in clients}, client_id)
    for entry in entries:
        css = entry["state"]["css"]
        # Nobody waits for a paused backup, so a silent agent is no problem of it.
        agent_problem = entry["client"]["agent_problem"] and css != "paused"
        entry["agent_problem"] = entry["client"]["agent"]["label"] if agent_problem else ""
        entry["volume"] = format_size(entry["volume_bytes"]) if entry["volume_bytes"] is not None else "Noch keine Messung"
        entry["attention"] = css in STATE_RANKS or agent_problem
        entry["rank"] = STATE_RANKS.get(css, 3 if agent_problem else 5 if css == "paused" else 4)
        entry["policy_name"] = entry["policy_name"] or ""
        entry["search"] = entry["search"].lower()
    for client in clients:
        client["backups"] = [entry for entry in entries if entry["client"] is client]
    return clients, entries


def sorted_entries(entries: list[dict[str, Any]], sort: str, direction: str) -> list[dict[str, Any]]:
    entries = sorted(entries, key=lambda entry: str(entry["name"]).lower())
    reverse = direction == "desc"
    if sort in ("volume", "storage"):
        field = f"{sort}_bytes"
        known = [entry for entry in entries if entry[field] is not None]
        unknown = [entry for entry in entries if entry[field] is None]
        return sorted(known, key=lambda entry: int(entry[field]), reverse=reverse) + unknown
    keys = {"name": lambda entry: str(entry["name"]).lower(), "state": lambda entry: entry["rank"]}
    return sorted(entries, key=keys[sort], reverse=reverse)


def count_text(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


def overview_summary(clients: list[dict[str, Any]], counts: dict[str, int]) -> list[tuple[str, str]]:
    """Say in one line whether somebody has to act; every part comes with the page to look at, if it is another one."""
    if not clients:
        return [("Noch kein Server aufgenommen.", "")]
    agents = sum(client["agent_problem"] for client in clients)
    without = sum(not client["backups"] for client in clients)
    points = [
        (count_text(counts["error"], "Sicherung mit Fehler", "Sicherungen mit Fehler"), "", counts["error"]),
        (count_text(counts["stale"], "Backup überfällig", "Backups überfällig"), "", counts["stale"]),
        (count_text(counts["unknown"], "Sicherung noch nicht geprüft", "Sicherungen noch nicht geprüft"), "", counts["unknown"]),
        (count_text(counts["waiting"], "Sicherung wartet auf ihr Backup", "Sicherungen warten auf ihr Backup"), "", counts["waiting"]),
        (count_text(agents, "Agent braucht Aufmerksamkeit", "Agenten brauchen Aufmerksamkeit"), "/servers?show=agent", agents),
    ]
    found = [(text, link) for text, link, count in points if count]
    if not found and counts["all"]:
        found = [("Alle Backups sind aktuell, alle Agenten sind online.", "")]
    if without:
        # No fault, but nothing else would tell that nobody backs it up.
        found.append((count_text(without, "Server ohne Sicherung", "Server ohne Sicherung"), "/servers?show=without"))
    return found


@router.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request, sort: str = "state", direction: str = "asc", activity: str = "all", show: str = "all"
):
    require_user(request)
    sort = sort if sort in SORTS else "state"
    activity = activity if activity in ACTIVITY_KINDS else "all"
    direction = direction if direction in {"asc", "desc"} else "asc"
    with db() as connection:
        clients, entries = backup_entries(connection)
        checked_at = connection.execute(
            "SELECT MAX(finished_at) FROM checker_runs WHERE mode IN ('normal','force')"
        ).fetchone()[0]
    # The share is one of the disk of this host.
    stored = sum(int(entry["storage_bytes"] or 0) for entry in entries if not entry["storage_place"])
    for entry in entries:
        entry["storage_share"] = round(int(entry["storage_bytes"] or 0) / stored * 100, 1) if stored else 0.0
    filters = {
        "all": ("Alle", lambda entry: True),
        "attention": ("Handlungsbedarf", lambda entry: entry["attention"]),
        "error": ("Fehler", lambda entry: entry["state"]["css"] == "error"),
        "stale": ("Überfällig", lambda entry: entry["state"]["css"] == "stale"),
        "paused": ("Pausiert", lambda entry: entry["state"]["css"] == "paused"),
        "server": ("Ganze Server", lambda entry: entry["kind"] == "server"),
        "application": ("Applikationen", lambda entry: entry["kind"] == "application"),
    }
    counts = {key: sum(bool(match(entry)) for entry in entries) for key, (_label, match) in filters.items()}
    css = [entry["state"]["css"] for entry in entries]
    counts.update({key: css.count(key) for key in ("ok", "running", "unknown", "waiting")})
    show = show if show in filters else "all"
    return render(
        request,
        "dashboard.html",
        {
            "entries": sorted_entries([entry for entry in entries if filters[show][1](entry)], sort, direction),
            "has_clients": bool(clients),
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
