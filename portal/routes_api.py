"""The public API: order and follow application backups with an API token.

Every call carries ``Authorization: Bearer <token>``. A token may be limited
to one application; every other one does not exist for it.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

import applications
from application_inventory import inventory

from core import db, now_iso, token_hash
from auth import audit


router = APIRouter(prefix="/api/v1")
BACKUPS_LISTED = 50


def authenticated_token(connection: sqlite3.Connection, request: Request) -> sqlite3.Row:
    scheme, _, raw = request.headers.get("authorization", "").partition(" ")
    token = None
    if scheme.lower() == "bearer" and raw.strip():
        token = connection.execute("SELECT * FROM api_tokens WHERE token_hash=?", (token_hash(raw.strip()),)).fetchone()
    if not token:
        raise HTTPException(401, "API-Token fehlt oder ist ungültig", headers={"WWW-Authenticate": "Bearer"})
    connection.execute("UPDATE api_tokens SET last_used_at=? WHERE id=?", (now_iso(), token["id"]))
    return token


def visible_application(connection: sqlite3.Connection, token: sqlite3.Row, slug: str) -> sqlite3.Row:
    application = applications.load_application(connection, slug.strip().lower())
    if not application or token["application_id"] not in {None, application["id"]}:
        raise HTTPException(404, "Applikation nicht gefunden")
    return application


def public_place(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "place": item["target_name"] or "local", "state": item["state"], "completed_at": item["completed_at"],
        "size_bytes": item["size_bytes"], "transfer_error": item["transfer_error"] or None,
    }


def public_application(connection: sqlite3.Connection, application: sqlite3.Row) -> dict[str, Any]:
    last = connection.execute(
        "SELECT * FROM application_runs WHERE application_id=? AND status='success' ORDER BY id DESC LIMIT 1",
        (application["id"],),
    ).fetchone()
    current = applications.open_run(connection, application["id"])
    following = applications.next_slot(application)
    return {
        "slug": application["slug"], "name": application["name"], "server": application["client_slug"],
        "active": bool(application["active"]), "policy": application["policy_name"],
        "schedule": applications.describe_schedule(application),
        "next_backup_at": following.isoformat() if following else None,
        "sources": [
            {"kind": row["kind"], "container": row["container"] or None, "value": row["value"]}
            for row in applications.load_sources(connection, application["id"])
        ],
        "last_success": applications.public_run(last) if last else None,
        "current": applications.public_run(current) if current else None,
    }


@router.get("/applications")
def api_applications(request: Request):
    with db() as connection:
        token = authenticated_token(connection, request)
        rows = connection.execute(
            applications.APPLICATION_QUERY + "WHERE ? IS NULL OR a.id=? ORDER BY a.slug",
            (token["application_id"], token["application_id"]),
        ).fetchall()
        return JSONResponse({"applications": [public_application(connection, row) for row in rows]})


@router.get("/applications/{slug}")
def api_application(request: Request, slug: str):
    with db() as connection:
        token = authenticated_token(connection, request)
        return JSONResponse(public_application(connection, visible_application(connection, token, slug)))


@router.get("/applications/{slug}/backups")
def api_backups(request: Request, slug: str):
    with db() as connection:
        token = authenticated_token(connection, request)
        application = visible_application(connection, token, slug)
        rows = connection.execute(
            "SELECT * FROM application_runs WHERE application_id=? ORDER BY id DESC LIMIT ?",
            (application["id"], BACKUPS_LISTED),
        ).fetchall()
        places: dict[str, list[dict[str, Any]]] = {}
        for item in inventory(connection, "b.slug=?", application["slug"]):
            places.setdefault(item["run_id"], []).append(public_place(item))
        return JSONResponse({
            "backups": [{**applications.public_run(row), "stored_at": places.get(row["run_id"], [])} for row in rows],
            # What exists, from the inventory: also backups older than the list of runs.
            "inventory": [{"backup_id": run_id, "stored_at": found} for run_id, found in places.items()],
        })


@router.post("/applications/{slug}/backups")
def api_backup_create(request: Request, slug: str):
    """Order a backup now; an order that is still open is returned instead of a second one."""
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        token = authenticated_token(connection, request)
        application = visible_application(connection, token, slug)
        try:
            run_id, created = applications.request_run(connection, application, "api", via=token["name"])
        except applications.ApplicationError as exc:
            raise HTTPException(409, str(exc)) from exc
        run = applications.public_run(
            connection.execute("SELECT * FROM application_runs WHERE id=?", (run_id,)).fetchone()
        )
    audit(request, "application.trigger", application["slug"], f"run={run_id} via=api:{token['name']}")
    return JSONResponse(
        {"created": created, "backup": run}, status_code=202, headers={"Location": f"/api/v1/backups/{run_id}"}
    )


@router.get("/backups/{run_id}")
def api_backup(request: Request, run_id: int):
    with db() as connection:
        token = authenticated_token(connection, request)
        run = connection.execute("SELECT * FROM application_runs WHERE id=?", (run_id,)).fetchone()
        if not run or token["application_id"] not in {None, run["application_id"]}:
            raise HTTPException(404, "Backup nicht gefunden")
        slug = connection.execute("SELECT slug FROM applications WHERE id=?", (run["application_id"],)).fetchone()[0]
        places = inventory(connection, "b.slug=? AND b.run_id=?", slug, run["run_id"] or "")
        return JSONResponse({**applications.public_run(run), "stored_at": [public_place(item) for item in places]})
