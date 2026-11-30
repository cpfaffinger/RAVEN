"""Provider accounts, snapshot targets and their runs."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from core import db, encrypt_deployment_token, now_iso
from auth import audit, require_user, verify_csrf
from rendering import render, validated_schedule
from snapshot_providers import PROVIDERS
from snapshots import Instance, Provider
from workers import (
    SNAPSHOT_INTERVAL_HOURS, SNAPSHOT_WAKEUP, next_snapshot_slot, snapshot_account_values, snapshot_provider,
)


router = APIRouter()


def redirect(message: str) -> RedirectResponse:
    return RedirectResponse(f"/snapshots?message={quote(message)}", status_code=303)


async def submitted_fields(request: Request) -> dict[str, str]:
    """Return the provider's own fields; which ones exist depends on the provider."""
    form = await request.form()
    return {
        key.removeprefix("field_"): value for key, value in form.items()
        if key.startswith("field_") and isinstance(value, str)
    }


def account_values(
    provider: type[Provider], submitted: dict[str, str], stored: dict[str, str] | None = None
) -> dict[str, str]:
    """Take the declared fields only; an empty secret keeps the stored one."""
    values: dict[str, str] = {}
    for field in provider.fields:
        # A password may legitimately begin or end with a blank.
        value = submitted.get(field.key, "")
        if not field.secret:
            value = value.strip()
        if not value and field.secret and stored:
            value = stored.get(field.key, "")
        if not value or len(value) > 2000:
            raise HTTPException(400, f"{field.label} fehlt oder ist zu lang")
        values[field.key] = value
    return values


def validated_name(name: str) -> str:
    name = name.strip()
    if not 3 <= len(name) <= 60:
        raise HTTPException(400, "Name muss 3 bis 60 Zeichen lang sein")
    return name


def account_instances(account: sqlite3.Row) -> list[Instance]:
    return [Instance(**item) for item in json.loads(account["instances_json"])]


def account_view(account: sqlite3.Row) -> dict[str, Any]:
    """Describe an account without ever handing out a secret."""
    provider = PROVIDERS.get(account["provider"])
    values = snapshot_account_values(account) if provider else {}
    return {
        "id": account["id"], "name": account["name"], "provider": provider,
        "provider_title": provider.title if provider else account["provider"],
        "checked_at": account["instances_checked_at"], "instances": account_instances(account),
        "fields": [
            {"key": field.key, "label": field.label, "hint": field.hint, "secret": field.secret,
             "value": "" if field.secret else values.get(field.key, "")}
            for field in (provider.fields if provider else ())
        ],
    }


def schedule_fields(hour: int, minute: int) -> tuple[int, int]:
    return validated_schedule(hour, minute, SNAPSHOT_INTERVAL_HOURS)[:2]


def fetch(connection: sqlite3.Connection, table: str, row_id: int) -> sqlite3.Row:
    row = connection.execute(f"SELECT * FROM {table} WHERE id=?", (row_id,)).fetchone()
    if not row:
        raise HTTPException(404)
    return row


@router.get("/snapshots", response_class=HTMLResponse)
def snapshots_page(request: Request):
    require_user(request, admin=True)
    with db() as connection:
        accounts = connection.execute("SELECT * FROM snapshot_accounts ORDER BY name").fetchall()
        targets = connection.execute(
            "SELECT t.*,a.name AS account_name,a.provider FROM snapshot_targets t "
            "JOIN snapshot_accounts a ON a.id=t.account_id ORDER BY t.name"
        ).fetchall()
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
    used = {(target["account_id"], target["instance_ref"]) for target in targets}
    return render(request, "snapshots.html", {
        "accounts": [account_view(account) for account in accounts],
        "available": [
            {"value": f"{account['id']}:{instance.id}",
             "label": f"{account['name']}: {instance.label} · ID {instance.id}"}
            for account in accounts for instance in account_instances(account)
            if (account["id"], instance.id) not in used
        ],
        "providers": list(PROVIDERS.values()),
        "titles": {key: provider.title for key, provider in PROVIDERS.items()},
        "targets": targets,
        "runs": runs,
        "busy": busy,
        "message": request.query_params.get("message", ""),
    })


@router.post("/snapshots/accounts")
def snapshot_account_create(
    request: Request,
    name: str = Form(...),
    provider: str = Form(...),
    csrf_token: str = Form(...),
    submitted: dict[str, str] = Depends(submitted_fields),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    name = validated_name(name)
    if provider not in PROVIDERS:
        raise HTTPException(400, "Unbekannter Anbieter")
    values = account_values(PROVIDERS[provider], submitted)
    try:
        with db() as connection:
            connection.execute(
                "INSERT INTO snapshot_accounts(name,provider,values_ciphertext,updated_by,created_at,updated_at) "
                "VALUES(?,?,?,?,?,?)",
                (name, provider, encrypt_deployment_token(json.dumps(values)), user["id"], now_iso(), now_iso()),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Ein Zugang mit diesem Namen existiert bereits")
    audit(request, "snapshot.account_create", name, f"provider={provider}", user_id=user["id"])
    return redirect("Zugang gespeichert; jetzt die Verbindung prüfen")


@router.post("/snapshots/accounts/{account_id}")
def snapshot_account_update(
    request: Request,
    account_id: int,
    name: str = Form(...),
    csrf_token: str = Form(...),
    submitted: dict[str, str] = Depends(submitted_fields),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    name = validated_name(name)
    try:
        with db() as connection:
            account = fetch(connection, "snapshot_accounts", account_id)
            if account["provider"] not in PROVIDERS:
                raise HTTPException(409, "Der Anbieter dieses Zugangs wird nicht mehr unterstützt")
            values = account_values(PROVIDERS[account["provider"]], submitted, snapshot_account_values(account))
            # The instance list belongs to the access it was read with.
            connection.execute(
                "UPDATE snapshot_accounts SET name=?,values_ciphertext=?,instances_json='[]',"
                "instances_checked_at=NULL,updated_by=?,updated_at=? WHERE id=?",
                (name, encrypt_deployment_token(json.dumps(values)), user["id"], now_iso(), account_id),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Ein Zugang mit diesem Namen existiert bereits")
    audit(request, "snapshot.account_update", name, user_id=user["id"])
    return redirect("Zugang gespeichert; jetzt die Verbindung prüfen")


@router.post("/snapshots/accounts/{account_id}/test")
def snapshot_account_test(request: Request, account_id: int, csrf_token: str = Form(...)):
    """Sign in and remember the instances, so a target is picked instead of typed."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        account = fetch(connection, "snapshot_accounts", account_id)
    try:
        instances = snapshot_provider(account).instances()
    except RuntimeError as exc:
        audit(request, "snapshot.account_test", str(account["name"]), "Fehler", user_id=user["id"])
        return redirect(f"Verbindung fehlgeschlagen: {exc}")
    with db() as connection:
        connection.execute(
            "UPDATE snapshot_accounts SET instances_json=?,instances_checked_at=? WHERE id=?",
            (json.dumps([asdict(item) for item in instances], ensure_ascii=False), now_iso(), account_id),
        )
    audit(
        request, "snapshot.account_test", str(account["name"]), f"{len(instances)} Instanzen", user_id=user["id"]
    )
    return redirect(f"Verbindung steht, {len(instances)} Instanzen gefunden")


@router.post("/snapshots/accounts/{account_id}/delete")
def snapshot_account_delete(request: Request, account_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        account = fetch(connection, "snapshot_accounts", account_id)
        if connection.execute("SELECT 1 FROM snapshot_targets WHERE account_id=?", (account_id,)).fetchone():
            raise HTTPException(409, "Zuerst die Snapshot-Ziele dieses Zugangs entfernen")
        connection.execute("DELETE FROM snapshot_accounts WHERE id=?", (account_id,))
    audit(request, "snapshot.account_delete", str(account["name"]), user_id=user["id"])
    return redirect("Zugang entfernt")


@router.post("/snapshots/targets")
def snapshot_target_create(
    request: Request,
    name: str = Form(...),
    instance: str = Form(...),
    schedule_hour: int = Form(5),
    schedule_minute: int = Form(0),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    name = validated_name(name)
    hour, minute = schedule_fields(schedule_hour, schedule_minute)
    account_id, _, instance_ref = instance.partition(":")
    if not account_id.isascii() or not account_id.isdigit():
        raise HTTPException(400, "Ungültige Instanz")
    try:
        with db() as connection:
            account = fetch(connection, "snapshot_accounts", int(account_id))
            known = {item.id: item for item in account_instances(account)}
            if instance_ref not in known:
                raise HTTPException(400, "Diese Instanz gehört nicht zur zuletzt gelesenen Liste")
            connection.execute(
                "INSERT INTO snapshot_targets(name,account_id,instance_ref,instance_label,schedule_hour,"
                "schedule_minute,next_run_at,updated_by,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (name, account["id"], instance_ref, known[instance_ref].label, hour, minute,
                 next_snapshot_slot(hour, minute), user["id"], now_iso(), now_iso()),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(409, "Name oder Instanz ist bereits als Snapshot-Ziel eingerichtet")
    audit(request, "snapshot.create", name, f"instance={instance_ref}", user_id=user["id"])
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
        target = fetch(connection, "snapshot_targets", target_id)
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
        target = fetch(connection, "snapshot_targets", target_id)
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
    """Forget a target; its snapshots stay at the provider."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = fetch(connection, "snapshot_targets", target_id)
        if connection.execute(
            "SELECT 1 FROM snapshot_runs WHERE target_id=? AND status='running'", (target_id,)
        ).fetchone():
            raise HTTPException(409, "Es laeuft gerade ein Snapshot fuer dieses Ziel")
        connection.execute("DELETE FROM snapshot_targets WHERE id=?", (target_id,))
    audit(request, "snapshot.delete", str(target["name"]), user_id=user["id"])
    return redirect("Snapshot-Ziel entfernt; vorhandene Snapshots bleiben beim Anbieter bestehen")


def run_row(run_id: int) -> sqlite3.Row:
    with db() as connection:
        run = connection.execute(
            "SELECT r.*,t.name AS target_name,t.instance_label,a.provider,a.name AS account_name,"
            "u.username AS requested_by_name FROM snapshot_runs r JOIN snapshot_targets t ON t.id=r.target_id "
            "JOIN snapshot_accounts a ON a.id=t.account_id LEFT JOIN users u ON u.id=r.requested_by WHERE r.id=?",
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
    run = run_row(run_id)
    provider = PROVIDERS.get(run["provider"])
    return render(request, "snapshot_run.html", {
        "run": run, "provider_title": provider.title if provider else run["provider"],
    })
