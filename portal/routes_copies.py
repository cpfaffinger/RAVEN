"""Where the backups of a policy go: its further copies, for servers and applications alike, and what the copies did."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import timedelta, timezone
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import applications
import copies
import mirror

from core import db, format_size, now_iso, parsed_timestamp
from auth import audit, require_user, verify_csrf
from rendering import render, status_label


router = APIRouter()


@dataclass(frozen=True)
class PolicyKind:
    """What differs between the two kinds of policies."""

    policies: str
    copies: str
    address: str
    subject: str

    def page(self, policy_id: int) -> str:
        return f"{self.address}/{policy_id}?tab=storage"


SERVERS = PolicyKind("backup_policies", "backup_policy_copies", "/policies", "policy")
APPLICATIONS = PolicyKind(
    "application_policies", "application_policy_copies", "/applications/policies", "application_policy")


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


def choose_target(connection: sqlite3.Connection, value: str) -> int | None:
    """Read the field for a storage target; empty or 0 means this host."""
    target_id = optional_number(value, 0, 2**62, "Speicherziel") or None
    if target_id and not connection.execute("SELECT 1 FROM storage_targets WHERE id=?", (target_id,)).fetchone():
        raise HTTPException(404, "Speicherziel nicht gefunden")
    return target_id


def target_choices(connection: sqlite3.Connection) -> list[dict[str, Any]]:
    return [dict(row) for row in connection.execute("SELECT id,name FROM storage_targets ORDER BY name").fetchall()]


def target_name(connection: sqlite3.Connection, target_id: int | None) -> str | None:
    row = connection.execute("SELECT name FROM storage_targets WHERE id=?", (target_id,)).fetchone()
    return str(row["name"]) if row else None


def rhythm_text(every_hours: int) -> str:
    text = mirror.describe_interval(every_hours) if every_hours else "nach jedem Backup"
    return text[0].upper() + text[1:]


def keep_text(copy: Any) -> str:
    if copy["keep"] == "latest":
        return "nur der neueste Stand"
    if copy["keep"] == "same":
        return "wie am Hauptziel"
    return f"{copy['keep_days']} Tage, mindestens {copy['keep_minimum']} Stände"


def copy_view(row: Any) -> dict[str, Any]:
    """Return a copy with the values its form and its line show."""
    every = int(row["every_hours"])
    value, unit = mirror.interval_fields(every) if every else (1, "backup")
    return {**dict(row), "rhythm": rhythm_text(every), "keeping": keep_text(row), "every_value": value, "every_unit": unit}


def server_copies(connection: sqlite3.Connection, policy_id: int) -> list[dict[str, Any]]:
    return [copy_view(row) for row in copies.load_copies(connection, "c.policy_id=?", policy_id)]


def application_copies(connection: sqlite3.Connection, policy_id: int) -> list[dict[str, Any]]:
    return [copy_view(row) for row in connection.execute(
        "SELECT c.*,t.name AS target_name,t.paused FROM application_policy_copies c "
        "JOIN storage_targets t ON t.id=c.target_id WHERE c.policy_id=? ORDER BY t.name", (policy_id,)
    ).fetchall()]


def free_targets(
    connection: sqlite3.Connection, kind: PolicyKind, policy_id: int, main_id: int | None = None,
) -> list[sqlite3.Row]:
    """Return the targets a policy can still add a copy at."""
    rows = connection.execute(
        f"SELECT * FROM storage_targets WHERE id<>? AND id NOT IN (SELECT target_id FROM {kind.copies} WHERE policy_id=?) "
        "ORDER BY name", (main_id or 0, policy_id)
    ).fetchall()
    return [row for row in rows if kind is APPLICATIONS or not copies.obstacle(row)]


def submitted(
    every_value: int = Form(1), every_unit: str = Form("backup"), keep: str = Form("same"),
    keep_days: int = Form(30), keep_minimum: int = Form(2),
) -> dict[str, Any]:
    """Take the form of a copy as it came; it is checked once it is clear who sent it."""
    return {"every_value": every_value, "every_unit": every_unit, "keep": keep,
            "keep_days": keep_days, "keep_minimum": keep_minimum}


def checked_settings(form: dict[str, Any]) -> dict[str, Any]:
    """Check the form of a copy and return its columns."""
    if form["keep"] not in mirror.KEEP:
        raise HTTPException(400, "Diese Aufbewahrung gibt es nicht")
    if not 1 <= form["keep_days"] <= 3650 or not 1 <= form["keep_minimum"] <= 100:
        raise HTTPException(400, "Die Frist muss 1 bis 3650 Tage und das Minimum 1 bis 100 Stände betragen")
    try:
        every = 0 if form["every_unit"] == "backup" else mirror.interval_from_unit(form["every_value"], form["every_unit"])
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"every_hours": every, **{key: form[key] for key in ("keep", "keep_days", "keep_minimum")}}


def require_names(connection: sqlite3.Connection, kind: PolicyKind, policy_id: int, target_id: int) -> tuple[str, sqlite3.Row]:
    policy = connection.execute(f"SELECT name FROM {kind.policies} WHERE id=?", (policy_id,)).fetchone()
    target = connection.execute("SELECT * FROM storage_targets WHERE id=?", (target_id,)).fetchone()
    if not policy or not target:
        raise HTTPException(404, "Policy oder Speicherziel nicht gefunden")
    return str(policy["name"]), target


def wake(kind: PolicyKind) -> None:
    (copies.COPY_WAKEUP if kind is SERVERS else applications.APPLICATION_WAKEUP).set()


def add_copy(request: Request, kind: PolicyKind, policy_id: int, target_id: int, csrf_token: str, form: dict[str, Any]):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    columns = checked_settings(form)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        policy, target = require_names(connection, kind, policy_id, target_id)
        if kind is SERVERS and (reason := copies.obstacle(target)):
            raise HTTPException(409, reason)
        if connection.execute(
            f"SELECT 1 FROM {kind.policies} WHERE id=? AND target_id=?", (policy_id, target_id)
        ).fetchone():
            raise HTTPException(409, "Dieses Ziel ist schon das Hauptziel der Policy")
        values = {"policy_id": policy_id, "target_id": target_id, **columns}
        try:
            connection.execute(
                f"INSERT INTO {kind.copies}({','.join(values)}) VALUES({','.join('?' for _ in values)})",
                tuple(values.values()),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(409, "Diese Policy kopiert schon auf dieses Ziel") from exc
    audit(request, f"{kind.subject}.copy_add", policy, str(target["name"]), user_id=user["id"])
    wake(kind)
    return back(kind.page(policy_id), f"Kopie auf {target['name']} eingetragen")


def update_copy(request: Request, kind: PolicyKind, policy_id: int, target_id: int, csrf_token: str, form: dict[str, Any]):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    columns = checked_settings(form)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        policy, target = require_names(connection, kind, policy_id, target_id)
        before = connection.execute(
            f"SELECT * FROM {kind.copies} WHERE policy_id=? AND target_id=?", (policy_id, target_id)).fetchone()
        if not before:
            raise HTTPException(404, "Diese Kopie gibt es nicht")
        if kind is SERVERS and before["every_hours"] != columns["every_hours"]:
            # The new rhythm counts from the last copy, not from when it was changed.
            last = parsed_timestamp(before["last_success_at"])
            columns = {**columns, "next_run_at": (last + timedelta(hours=columns["every_hours"])).astimezone(
                timezone.utc).isoformat() if last else None}
        connection.execute(
            f"UPDATE {kind.copies} SET {','.join(f'{key}=?' for key in columns)} WHERE policy_id=? AND target_id=?",
            (*columns.values(), policy_id, target_id),
        )
    audit(request, f"{kind.subject}.copy_update", policy, str(target["name"]), user_id=user["id"])
    wake(kind)
    return back(kind.page(policy_id), f"Kopie auf {target['name']} gespeichert")


def delete_copy(request: Request, kind: PolicyKind, policy_id: int, target_id: int, csrf_token: str):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        policy, target = require_names(connection, kind, policy_id, target_id)
        connection.execute(f"DELETE FROM {kind.copies} WHERE policy_id=? AND target_id=?", (policy_id, target_id))
    audit(request, f"{kind.subject}.copy_delete", policy, str(target["name"]), user_id=user["id"])
    return back(kind.page(policy_id), f"Keine Kopien mehr auf {target['name']}; was dort liegt, bleibt")


def back(path: str, message: str) -> RedirectResponse:
    return RedirectResponse(f"{path}{'&' if '?' in path else '?'}message={quote(message)}", status_code=303)


def register(kind: PolicyKind) -> None:
    """Offer the same addresses below both kinds of policies."""
    base = kind.address + "/{policy_id}/copies"

    @router.post(base, name=f"{kind.subject}_copy_add")
    def add(
        request: Request, policy_id: int, target_id: int = Form(...), csrf_token: str = Form(...),
        form: dict[str, Any] = Depends(submitted),
    ):
        return add_copy(request, kind, policy_id, target_id, csrf_token, form)

    @router.post(base + "/{target_id}", name=f"{kind.subject}_copy_update")
    def update(
        request: Request, policy_id: int, target_id: int, csrf_token: str = Form(...),
        form: dict[str, Any] = Depends(submitted),
    ):
        return update_copy(request, kind, policy_id, target_id, csrf_token, form)

    @router.post(base + "/{target_id}/delete", name=f"{kind.subject}_copy_delete")
    def delete(request: Request, policy_id: int, target_id: int, csrf_token: str = Form(...)):
        return delete_copy(request, kind, policy_id, target_id, csrf_token)


register(SERVERS)
register(APPLICATIONS)


# The main place of servers


def main_place_message(name: str | None, former: str | None) -> str:
    if name:
        return f"Hauptziel ist jetzt {name}; was auf dem RAVEN-Server liegt, zieht dorthin um"
    return "Hauptziel ist jetzt der RAVEN-Server" + (
        f"; die Stände auf {former} bleiben dort. Hier liegt erst nach dem nächsten Backup wieder einer" if former else "")


@router.post("/policies/{policy_id}/target")
def policy_target(
    request: Request, policy_id: int, target_id: str = Form(""), direct: str | None = Form(None), csrf_token: str = Form(...),
):
    """Set where the servers of a policy back up to; a copy that goes there already becomes the main place."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        policy = connection.execute("SELECT * FROM backup_policies WHERE id=?", (policy_id,)).fetchone()
        if not policy:
            raise HTTPException(404, "Policy nicht gefunden")
        chosen = choose_target(connection, target_id)
        connection.execute("UPDATE backup_policies SET target_id=?,direct=?,updated_at=? WHERE id=?",
                           (chosen, direct is not None, now_iso(), policy_id))
        connection.execute("DELETE FROM backup_policy_copies WHERE policy_id=? AND target_id=?", (policy_id, chosen))
        name, former = target_name(connection, chosen), target_name(connection, policy["target_id"])
    audit(request, "policy.target", policy["name"], (name or "RAVEN-Server") + (", direkt" if direct is not None else ""),
          user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    copies.COPY_WAKEUP.set()
    return back(SERVERS.page(policy_id), "Hauptziel gespeichert" if name == former else main_place_message(name, former))


@router.post("/clients/{client_id}/target")
def client_target(request: Request, client_id: int, target_id: str = Form(""), csrf_token: str = Form(...)):
    """Let a server back up to another place than its policy says."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
        if not client:
            raise HTTPException(404, "Server nicht gefunden")
        former = copies.main_places(connection).get(client["username"], {}).get("name")
        override = None if not target_id.strip() else choose_target(connection, target_id) or 0
        connection.execute("UPDATE clients SET target_override=? WHERE id=?", (override, client_id))
        name = copies.main_places(connection).get(client["username"], {}).get("name")
    audit(request, "client.target", client["slug"], f"{name or 'RAVEN-Server'}{' (Policy)' if override is None else ''}",
          user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    copies.COPY_WAKEUP.set()
    return back(f"/clients/{client_id}?tab=settings",
                "Hauptziel gespeichert" if name == former else main_place_message(name, former))


# At the target


@router.post("/storage/pause")
def storage_pause_all(request: Request, paused: int = Form(...), csrf_token: str = Form(...)):
    """Hold every copy at once, before backups are brought back from a target."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("UPDATE storage_targets SET paused=?", (int(bool(paused)),))
    audit(request, "storage_target.pause" if paused else "storage_target.resume", "alle", user_id=user["id"])
    copies.COPY_WAKEUP.set()
    applications.APPLICATION_WAKEUP.set()
    return back("/storage", "Alle Ziele angehalten; was gerade läuft, läuft noch zu Ende" if paused
                else "Alle Ziele laufen wieder")


@router.post("/storage/{target_id}/pause")
def storage_pause(request: Request, target_id: int, paused: int = Form(...), csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = connection.execute("SELECT name FROM storage_targets WHERE id=?", (target_id,)).fetchone()
        if not target:
            raise HTTPException(404, "Speicherziel nicht gefunden")
        connection.execute("UPDATE storage_targets SET paused=? WHERE id=?", (int(bool(paused)), target_id))
    audit(request, "storage_target.pause" if paused else "storage_target.resume", target["name"], user_id=user["id"])
    copies.COPY_WAKEUP.set()
    applications.APPLICATION_WAKEUP.set()
    return back(f"/storage/{target_id}", "Ziel angehalten; was gerade läuft, läuft noch zu Ende" if paused
                else "Ziel läuft wieder")


@router.post("/storage/{target_id}/copy")
def storage_copy_now(request: Request, target_id: int, csrf_token: str = Form(...)):
    """Bring every copy of the servers at a target up to date now, whatever their rhythm."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        target = connection.execute("SELECT * FROM storage_targets WHERE id=?", (target_id,)).fetchone()
        if not target:
            raise HTTPException(404, "Speicherziel nicht gefunden")
        wanted = [row["id"] for row in copies.load_copies(connection, "c.target_id=?", target_id) if row["servers"]]
        if target["paused"] or not wanted:
            raise HTTPException(409, "Das Ziel ist angehalten" if target["paused"] else "Kein Server hat hier eine Kopie")
        job_id = copies.queue_job(connection, target_id, wanted, "manual", user["id"])
    audit(request, "storage_target.copy", target["name"], f"job_id={job_id}", user_id=user["id"])
    copies.COPY_WAKEUP.set()
    if not job_id:
        return back(f"/storage/{target_id}", "Für dieses Ziel läuft oder wartet schon ein Auftrag")
    return back(f"/storage/jobs/{job_id}", "Auftrag angelegt; er startet, sobald kein anderer läuft")


@router.post("/storage/{target_id}/accounts/{account}/delete")
def storage_account_delete(request: Request, target_id: int, account: str, csrf_token: str = Form(...)):
    """Delete what a target still holds of a server that has no copy there any more."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        if not connection.execute(
            "SELECT 1 FROM backups WHERE kind='server' AND slug=? AND target_id=?", (account, target_id)
        ).fetchone():
            raise HTTPException(404, "Davon liegt am Ziel nichts")
        if copies.has_copy(connection, account, target_id):
            raise HTTPException(409, "Dieser Server wird weiterhin hierher gesichert")
        job_id = copies.queue_job(connection, target_id, (), "manual", user["id"], account=account)
    audit(request, "storage_target.account_delete", account, f"target={target_id} job_id={job_id}", user_id=user["id"])
    copies.COPY_WAKEUP.set()
    if not job_id:
        return back(f"/storage/{target_id}", "Für dieses Ziel läuft oder wartet schon ein Auftrag; bitte danach noch einmal")
    return back(f"/storage/jobs/{job_id}", "Löschen angefordert")


@router.get("/storage/jobs/{job_id}/output")
def storage_job_output(request: Request, job_id: int):
    """Serve the current output so a running job can be followed live."""
    require_user(request, admin=True)
    with db() as connection:
        job = connection.execute("SELECT * FROM storage_jobs WHERE id=?", (job_id,)).fetchone()
    if not job:
        raise HTTPException(404)
    return JSONResponse({
        "status": str(job["status"]), "label": status_label(job["status"]),
        "running": str(job["status"]) in {"queued", "running"},
        "output": str(job["output"] or ""), "summary": str(job["summary"] or ""),
        "finished_at": job["finished_at"], "volume": format_size(job["transferred_bytes"]),
    })


@router.get("/storage/jobs/{job_id}", response_class=HTMLResponse)
def storage_job_detail(request: Request, job_id: int):
    require_user(request, admin=True)
    with db() as connection:
        job = connection.execute(
            "SELECT j.*,t.name AS target_name,u.username AS requested_by_name FROM storage_jobs j "
            "JOIN storage_targets t ON t.id=j.target_id LEFT JOIN users u ON u.id=j.requested_by WHERE j.id=?", (job_id,),
        ).fetchone()
    if not job:
        raise HTTPException(404)
    return render(request, "storage_job.html", {
        "run": job, "volume": format_size(job["transferred_bytes"]), "message": request.query_params.get("message", "")})


@router.get("/mirrors")
@router.get("/mirrors/{rest:path}")
def former_mirrors(request: Request, rest: str = ""):
    """Lead old bookmarks and links in mails to where the mirrors went."""
    require_user(request, admin=True)
    kind, _, number = rest.partition("/")
    return RedirectResponse(
        f"/storage/jobs/{int(number)}" if kind == "runs" and number.isdigit() else "/storage", status_code=303)


def servers_at(connection: sqlite3.Connection, target_id: int) -> list[dict[str, Any]]:
    """Return what a target holds of every server, and of those that have no copy there any more."""
    found = {}
    for row in connection.execute(
        "SELECT b.slug,SUM(b.state='stored') AS stored,SUM(b.state='missing') AS missing,"
        "SUM(b.state='incomplete') AS incomplete,MAX(CASE WHEN b.state='stored' THEN b.run_id END) AS newest,"
        "MAX(CASE WHEN b.state='stored' THEN b.completed_at END) AS completed_at,SUM(CASE WHEN b.state='stored' "
        "THEN b.size_bytes END) AS size_bytes,c.id AS client_id,c.slug AS client_slug,p.id AS policy_id,"
        "p.name AS policy_name FROM backups b LEFT JOIN clients c ON c.username=b.slug "
        "LEFT JOIN backup_policies p ON p.id=c.policy_id WHERE b.kind='server' AND b.target_id=? GROUP BY b.slug", (target_id,)
    ).fetchall():
        found[row["slug"]] = dict(row)
    for row in connection.execute(
        "SELECT s.username AS slug,s.id AS client_id,s.slug AS client_slug,p.id AS policy_id,p.name AS policy_name "
        "FROM clients s JOIN backup_policies p ON p.id=s.policy_id JOIN backup_policy_copies c ON c.policy_id=p.id "
        f"WHERE c.target_id=? UNION SELECT s.username,s.id,s.slug,p.id,p.name FROM clients s "
        f"JOIN backup_policies p ON p.id=s.policy_id WHERE {copies.MAIN_TARGET}=?", (target_id, target_id)
    ).fetchall():
        empty = {"stored": 0, "missing": 0, "incomplete": 0, "newest": None, "completed_at": None, "size_bytes": None}
        found.setdefault(row["slug"], {**empty, **dict(row)})["covered"] = True
    return [found[slug] for slug in sorted(found)]
