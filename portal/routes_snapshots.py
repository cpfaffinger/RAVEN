"""Contabo credentials, snapshot targets and their runs."""

from __future__ import annotations

import json
import sqlite3
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import contabo

from core import db, encrypt_deployment_token, now_iso
from auth import audit, require_user, verify_csrf
from rendering import render, validated_schedule
from workers import SNAPSHOT_INTERVAL_HOURS, SNAPSHOT_WAKEUP, contabo_client, next_snapshot_slot


router = APIRouter()


def redirect(message: str) -> RedirectResponse:
    return RedirectResponse(f"/snapshots?message={quote(message)}", status_code=303)


def contabo_view(connection: sqlite3.Connection) -> dict[str, Any]:
    """Describe the stored access without ever handing out a secret."""
    row = connection.execute("SELECT * FROM contabo_settings WHERE id=1").fetchone()
    if not row:
        return {"client_id": "", "api_user": "", "secret_set": False, "password_set": False,
                "ready": False, "instances": [], "checked_at": None}
    view = {
        "client_id": row["client_id"], "api_user": row["api_user"],
        "secret_set": bool(row["client_secret_ciphertext"]),
        "password_set": bool(row["api_password_ciphertext"]),
        "instances": json.loads(row["instances_json"]), "checked_at": row["instances_checked_at"],
    }
    view["ready"] = bool(view["client_id"] and view["api_user"] and view["secret_set"] and view["password_set"])
    return view


def schedule_fields(hour: int, minute: int) -> tuple[int, int]:
    return validated_schedule(hour, minute, SNAPSHOT_INTERVAL_HOURS)[:2]


def target_row(connection: sqlite3.Connection, target_id: int) -> sqlite3.Row:
    target = connection.execute("SELECT * FROM snapshot_targets WHERE id=?", (target_id,)).fetchone()
    if not target:
        raise HTTPException(404)
    return target


@router.get("/snapshots", response_class=HTMLResponse)
def snapshots_page(request: Request):
    require_user(request, admin=True)
    with db() as connection:
        access = contabo_view(connection)
        targets = connection.execute("SELECT * FROM snapshot_targets ORDER BY name").fetchall()
        runs = connection.execute(
            "SELECT r.*,t.name AS target_name,u.username AS requested_by_name FROM snapshot_runs r "
            "JOIN snapshot_targets t ON t.id=r.target_id LEFT JOIN users u ON u.id=r.requested_by "
            "ORDER BY r.id DESC LIMIT 30"
        ).fetchall()
        busy = {
            row["target_id"] for row in connection.execute(
                "SELECT target_id FROM snapshot_runs WHERE status IN ('queued','running')"
            )
        }
    used = {int(target["instance_id"]) for target in targets}
    return render(request, "snapshots.html", {
        "access": access,
        "available": [item for item in access["instances"] if item["id"] not in used],
        "targets": targets,
        "runs": runs,
        "busy": busy,
        "message": request.query_params.get("message", ""),
    })


@router.post("/snapshots/access")
def snapshot_access(
    request: Request,
    client_id: str = Form(...),
    client_secret: str = Form(""),
    api_user: str = Form(...),
    api_password: str = Form(""),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    client_id, client_secret, api_user = client_id.strip(), client_secret.strip(), api_user.strip()
    if not client_id or not api_user or max(map(len, (client_id, client_secret, api_user, api_password))) > 300:
        raise HTTPException(400, "Client-ID und API-Benutzer sind erforderlich, höchstens 300 Zeichen je Feld")
    with db() as connection:
        # An instance list belongs to the access it was read with.
        connection.execute(
            "INSERT INTO contabo_settings(id,client_id,client_secret_ciphertext,api_user,api_password_ciphertext,"
            "updated_by,updated_at) VALUES(1,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET "
            "client_id=excluded.client_id,api_user=excluded.api_user,"
            "client_secret_ciphertext=CASE WHEN excluded.client_secret_ciphertext<>'' "
            "THEN excluded.client_secret_ciphertext ELSE client_secret_ciphertext END,"
            "api_password_ciphertext=CASE WHEN excluded.api_password_ciphertext<>'' "
            "THEN excluded.api_password_ciphertext ELSE api_password_ciphertext END,"
            "instances_json='[]',instances_checked_at=NULL,"
            "updated_by=excluded.updated_by,updated_at=excluded.updated_at",
            (
                client_id, encrypt_deployment_token(client_secret) if client_secret else "",
                api_user, encrypt_deployment_token(api_password) if api_password else "",
                user["id"], now_iso(),
            ),
        )
    audit(request, "contabo.credentials", "Contabo", user_id=user["id"])
    return redirect("Zugangsdaten gespeichert; jetzt die Verbindung prüfen")


@router.post("/snapshots/access/test")
def snapshot_access_test(request: Request, csrf_token: str = Form(...)):
    """Sign in and remember the instances, so a target is picked instead of typed."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    try:
        instances = [contabo.instance_summary(item) for item in contabo_client().instances()]
    except RuntimeError as exc:
        audit(request, "contabo.test", "Contabo", "Fehler", user_id=user["id"])
        return redirect(f"Verbindung fehlgeschlagen: {exc}")
    with db() as connection:
        connection.execute(
            "UPDATE contabo_settings SET instances_json=?,instances_checked_at=? WHERE id=1",
            (json.dumps(instances, ensure_ascii=False), now_iso()),
        )
    audit(request, "contabo.test", "Contabo", f"{len(instances)} Instanzen", user_id=user["id"])
    return redirect(f"Verbindung steht, {len(instances)} Instanzen gefunden")


@router.post("/snapshots/targets")
def snapshot_target_create(
    request: Request,
    name: str = Form(...),
    instance_id: int = Form(...),
    schedule_hour: int = Form(5),
    schedule_minute: int = Form(0),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    name = name.strip()
    if not 3 <= len(name) <= 60:
        raise HTTPException(400, "Name muss 3 bis 60 Zeichen lang sein")
    hour, minute = schedule_fields(schedule_hour, schedule_minute)
    try:
        with db() as connection:
            known = {item["id"]: item for item in contabo_view(connection)["instances"]}
            if instance_id not in known:
                raise HTTPException(400, "Diese Instanz gehört nicht zur zuletzt gelesenen Liste")
            instance = known[instance_id]
            label = " · ".join(part for part in (instance["name"], instance["ip"], instance["region"]) if part)
            connection.execute(
                "INSERT INTO snapshot_targets(name,instance_id,instance_label,schedule_hour,schedule_minute,"
                "next_run_at,updated_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (name, instance_id, label, hour, minute, next_snapshot_slot(hour, minute),
                 user["id"], now_iso(), now_iso()),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Name oder Instanz ist bereits als Snapshot-Ziel eingerichtet")
    audit(request, "snapshot.create", name, f"instance={instance_id}", user_id=user["id"])
    return redirect("Snapshot-Ziel angelegt")


@router.post("/snapshots/targets/{target_id}")
def snapshot_target_update(
    request: Request,
    target_id: int,
    schedule_hour: int = Form(...),
    schedule_minute: int = Form(...),
    enabled: str | None = Form(None),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    hour, minute = schedule_fields(schedule_hour, schedule_minute)
    with db() as connection:
        target = target_row(connection, target_id)
        connection.execute(
            "UPDATE snapshot_targets SET schedule_hour=?,schedule_minute=?,enabled=?,next_run_at=?,"
            "updated_by=?,updated_at=? WHERE id=?",
            (hour, minute, bool(enabled), next_snapshot_slot(hour, minute), user["id"], now_iso(), target_id),
        )
    audit(request, "snapshot.update", str(target["name"]), f"{hour:02d}:{minute:02d}", user_id=user["id"])
    return redirect("Snapshot-Ziel gespeichert")


@router.post("/snapshots/targets/{target_id}/run")
def snapshot_target_run(request: Request, target_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        target = target_row(connection, target_id)
        if connection.execute(
            "SELECT 1 FROM snapshot_runs WHERE target_id=? AND status IN ('queued','running')", (target_id,)
        ).fetchone():
            run_id = None
        else:
            run_id = connection.execute(
                "INSERT INTO snapshot_runs(target_id,mode,status,requested_by,requested_at) "
                "VALUES(?,'manual','queued',?,?)",
                (target_id, user["id"], now_iso()),
            ).lastrowid
    SNAPSHOT_WAKEUP.set()
    audit(request, "snapshot.trigger", str(target["name"]), f"run_id={run_id}", user_id=user["id"])
    if not run_id:
        return redirect("Für dieses Ziel läuft bereits ein Snapshot")
    return RedirectResponse(f"/snapshots/runs/{run_id}", status_code=303)


@router.post("/snapshots/targets/{target_id}/delete")
def snapshot_target_delete(request: Request, target_id: int, csrf_token: str = Form(...)):
    """Forget a target; its snapshots stay at Contabo."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = target_row(connection, target_id)
        if connection.execute(
            "SELECT 1 FROM snapshot_runs WHERE target_id=? AND status='running'", (target_id,)
        ).fetchone():
            raise HTTPException(409, "Es laeuft gerade ein Snapshot fuer dieses Ziel")
        connection.execute("DELETE FROM snapshot_targets WHERE id=?", (target_id,))
    audit(request, "snapshot.delete", str(target["name"]), user_id=user["id"])
    return redirect("Snapshot-Ziel entfernt; vorhandene Snapshots bleiben bei Contabo bestehen")


def run_row(run_id: int) -> sqlite3.Row:
    with db() as connection:
        run = connection.execute(
            "SELECT r.*,t.name AS target_name,t.instance_label,u.username AS requested_by_name "
            "FROM snapshot_runs r JOIN snapshot_targets t ON t.id=r.target_id "
            "LEFT JOIN users u ON u.id=r.requested_by WHERE r.id=?",
            (run_id,),
        ).fetchone()
    if not run:
        raise HTTPException(404)
    return run


@router.get("/snapshots/runs/{run_id}/output")
def snapshot_run_output(request: Request, run_id: int):
    require_user(request, admin=True)
    run = run_row(run_id)
    return JSONResponse({
        "status": str(run["status"]),
        "running": str(run["status"]) in {"queued", "running"},
        "output": str(run["output"] or ""),
        "summary": str(run["summary"] or ""),
        "finished_at": run["finished_at"],
    })


@router.get("/snapshots/runs/{run_id}", response_class=HTMLResponse)
def snapshot_run_detail(request: Request, run_id: int):
    require_user(request, admin=True)
    return render(request, "snapshot_run.html", {"run": run_row(run_id)})
