"""The pages of the storage targets: every place RAVEN keeps backups at, of servers and applications alike.

They know no protocol: which fields a target has, what is valid and how it is
reached is up to its adapter.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import applications
import copies
import mirror as mirror_module
import storage
import tickets

from application_inventory import inventory, usable
from workers import backup_target_storage
from core import db, encrypt_deployment_token, format_size, now_iso
from auth import audit, require_user, verify_csrf
from rendering import render
from routes_applications import validated_name
from routes_copies import back, copy_view, optional_number, servers_at
from routes_snapshots import submitted_fields
from storage_adapters import ADAPTERS, adapter_of, checked_values, connect, target_values


router = APIRouter()
BACKUPS_SHOWN = 200


def require_target(connection: sqlite3.Connection, target_id: int) -> sqlite3.Row:
    target = connection.execute("SELECT * FROM storage_targets WHERE id=?", (target_id,)).fetchone()
    if not target:
        raise HTTPException(404, "Speicherziel nicht gefunden")
    return target


def checked_columns(
    adapter: type[storage.StorageAdapter], name: str, submitted: dict[str, str], bandwidth_mbytes: str,
    reindex_hours: int, quota_gb: str, stored: dict[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Check a form and return the columns of the target and its plain values."""
    try:
        values = checked_values(adapter, submitted, stored)
        quota = mirror_module.quota_from_gb(quota_gb)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if not 1 <= reindex_hours <= 720:
        raise HTTPException(400, "Der Re-Index muss alle 1 bis 720 Stunden laufen")
    return {
        "name": validated_name(name), "adapter": adapter.key,
        "values_ciphertext": encrypt_deployment_token(json.dumps(values)),
        "bandwidth_mbytes": optional_number(bandwidth_mbytes, 1, 10000, "Bandbreite"),
        "reindex_hours": reindex_hours, "quota_bytes": quota, "updated_at": now_iso(),
    }, values


def form_fields(adapter: type[storage.StorageAdapter], values: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Describe the fields of an adapter for the form, never with a stored secret."""
    return [
        {
            "key": field.key, "label": field.label, "hint": field.hint, "secret": field.secret,
            "placeholder": field.placeholder, "multiline": field.multiline, "choices": field.choices,
            "detect": field.detect,
            "stored": bool(field.secret and values and values.get(field.key)),
            "required": field.required and not (field.secret and values),
            "value": "" if field.secret else (values or {}).get(field.key, field.default),
        }
        for field in adapter.fields
    ]


def space_view(target: sqlite3.Row) -> dict[str, Any]:
    """Say how full a target is, by its quota if it has one."""
    quota = int(target["quota_bytes"]) if target["quota_bytes"] else None
    used = int(target["used_bytes"]) if target["used_bytes"] is not None else None
    total, free = mirror_module.effective_space(
        target["total_bytes"], target["free_bytes"], used, quota,
    )
    item: dict[str, Any] = {
        "quota_gb": mirror_module.quota_in_gb(quota),
        "quota": format_size(quota) if quota else "",
        "used": format_size(used) if used is not None else "",
        "free": format_size(free) if free is not None else "–",
        "total": format_size(total) if total is not None else "–",
    }
    total = int(total or 0)
    # Without a quota only the disk can tell; with one the own use is enough.
    measured = used is not None if quota else target["free_bytes"] is not None
    free = int(free or 0)
    item["free_percent"] = round(free / total * 100, 1) if total and measured else None
    item["used_percent"] = round((total - free) / total * 100, 1) if total and measured else 0
    # With a quota the bar shows how much of it RAVEN fills; the filesystem
    # may still be the tighter limit, which the free value already reflects.
    item["over_quota"] = bool(quota and used is not None and used > quota)
    return item


def target_state(target: sqlite3.Row, server_copies: list[dict[str, Any]]) -> tuple[str, str]:
    """Say in a class and a word whether a target works, by the last time anyone talked to it."""
    if not usable(target):
        return "stale", "Hostschlüssel fehlt"
    if target["paused"]:
        return "stale", "Angehalten"
    known = {"ok": ("ok", "Erreichbar"), "error": ("error", "Nicht erreichbar")}
    if target["last_index_status"] in known:
        return known[target["last_index_status"]]
    # Not read yet, but a copy that went through says the same.
    if any(copy["last_status"] == "success" for copy in server_copies):
        return known["ok"]
    return "unknown", "Ungeprüft"


def target_users(connection: sqlite3.Connection, target_id: int) -> dict[str, list[Any]]:
    """Return everything that stores something at a target."""
    return {
        "copies": [copy_view(row) for row in copies.load_copies(connection, "c.target_id=?", target_id)],
        "policies": connection.execute(
            "SELECT id,name FROM application_policies p WHERE target_id=? OR EXISTS (SELECT 1 FROM "
            "application_policy_copies c WHERE c.policy_id=p.id AND c.target_id=?) ORDER BY name", (target_id, target_id),
        ).fetchall(),
        "applications": connection.execute(
            applications.APPLICATION_QUERY + "WHERE COALESCE(a.target_override,p.target_id)=? OR EXISTS (SELECT 1 "
            "FROM application_policy_copies x WHERE x.policy_id=p.id AND x.target_id=?) ORDER BY a.name",
            (target_id, target_id),
        ).fetchall(),
        "server_policies": connection.execute(
            "SELECT id,name FROM backup_policies WHERE target_id=? ORDER BY name", (target_id,)).fetchall(),
        "servers": connection.execute(
            "SELECT s.id,s.slug FROM clients s JOIN server_backups g ON g.client_id=s.id WHERE g.target_override=? ORDER BY s.slug", (target_id,)).fetchall(),
    }


def target_view(target: sqlite3.Row, users: dict[str, list[Any]]) -> dict[str, Any]:
    """Return what the pages show of a target, without its secrets."""
    adapter = adapter_of(target)
    state, label = target_state(target, users["copies"])
    return {
        **{key: target[key] for key in target.keys() if key != "values_ciphertext"}, **space_view(target), **users,
        "title": adapter.title, "address": adapter.address(target_values(target)), "ready": usable(target),
        "state": state, "state_label": label, "in_use": any(users.values()), "direct_capable": tickets.capable(target),
    }


@router.get("/applications/targets")
@router.get("/applications/targets/{rest:path}")
def former_address(request: Request, rest: str = ""):
    require_user(request, admin=True)
    query = f"?{request.url.query}" if request.url.query else ""
    return RedirectResponse(("/storage/" + rest.lstrip("/")).rstrip("/") + query, status_code=303)


@router.get("/storage", response_class=HTMLResponse)
def storage_page(request: Request):
    require_user(request, admin=True)
    with db() as connection:
        targets = [
            {**target_view(row, target_users(connection, row["id"])), "backups": row["backups"]}
            for row in connection.execute(
                "SELECT t.*,(SELECT COUNT(*) FROM backups b WHERE b.target_id=t.id AND b.state='stored') "
                "AS backups FROM storage_targets t ORDER BY t.name"
            ).fetchall()
        ]
        servers = connection.execute(
            f"SELECT COUNT(*) FROM {copies.SERVERS} "
            f"WHERE s.active=1 AND {copies.MAIN_TARGET} IS NULL").fetchone()[0]
        ways = dict(connection.execute(
            "SELECT receiver,COUNT(*) FROM clients WHERE active=1 AND agent_token_hash IS NOT NULL GROUP BY receiver").fetchall())
        local = connection.execute(
            applications.APPLICATION_QUERY + "WHERE COALESCE(a.target_override,p.target_id,0)=0 ORDER BY a.name"
        ).fetchall()
    return render(request, "storage.html", {
        "targets": targets, "servers": servers, "ways": ways,
        "all_paused": bool(targets) and all(row["paused"] for row in targets), "local_applications": local, "portal_storage": backup_target_storage(),
        "message": request.query_params.get("message", ""),
    })


@router.get("/storage/new", response_class=HTMLResponse)
def storage_target_new(request: Request):
    require_user(request, admin=True)
    wanted = request.query_params.get("adapter", "")
    adapter = ADAPTERS.get(wanted) or next(iter(ADAPTERS.values()))
    return render(request, "storage_target_new.html", {
        "adapters": list(ADAPTERS.values()), "adapter": adapter, "fields": form_fields(adapter),
    })


@router.post("/storage")
def storage_target_create(
    request: Request,
    name: str = Form(...),
    adapter: str = Form(...),
    bandwidth_mbytes: str = Form(""),
    reindex_hours: int = Form(24),
    quota_gb: str = Form(""),
    csrf_token: str = Form(...),
    submitted: dict[str, str] = Depends(submitted_fields),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    kind = ADAPTERS.get(adapter)
    if not kind:
        raise HTTPException(400, "Unbekannte Art von Speicherziel")
    columns, values = checked_columns(kind, name, submitted, bandwidth_mbytes, reindex_hours, quota_gb)
    # There may be backups already, and nothing but a re-index would find them.
    columns.update(created_at=now_iso(), reindex_requested=1)
    try:
        with db() as connection:
            target_id = connection.execute(
                f"INSERT INTO storage_targets({','.join(columns)}) VALUES({','.join('?' for _ in columns)})",
                tuple(columns.values()),
            ).lastrowid
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Ein Speicherziel mit diesem Namen gibt es bereits") from exc
    audit(request, "storage_target.create", columns["name"], kind.address(values), user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    following = "den Hostschlüssel abrufen" if kind.pinned else "die Verbindung prüfen"
    return back(f"/storage/{target_id}", f"Speicherziel angelegt. Jetzt {following}")


@router.post("/storage/detect")
def storage_target_detect(
    request: Request,
    field: str = Form(...),
    adapter: str = Form(""),
    target_id: str = Form(""),
    csrf_token: str = Form(...),
    submitted: dict[str, str] = Depends(submitted_fields),
):
    """Ask a target for the value of a field, with what the form holds now; nothing is stored."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    stored, pin = None, ""
    number = optional_number(target_id, 1, 2**62, "Speicherziel")
    if number:
        with db() as connection:
            target = require_target(connection, number)
        kind, stored, pin = adapter_of(target), target_values(target), str(target["pin"])
    else:
        kind = ADAPTERS.get(adapter)
    wanted = next((item for item in kind.fields if item.key == field and item.detect), None) if kind else None
    if not wanted:
        raise HTTPException(404, "Diesen Wert kann das Speicherziel nicht ermitteln")
    current = submitted.get(field, "")
    try:
        # The field itself is what is missing, so its example stands in for the check.
        values = checked_values(kind, {**submitted, field: wanted.placeholder}, stored)
        if kind.pinned and not (pin and stored and kind.pin_subject(values) == kind.pin_subject(stored)):
            # Used for this one login only; pinning it stays a step of its own.
            pin = kind.fetch_pin(values)
        with kind(values, pin=pin) as storage_target:
            value, message = storage_target.detect(field, current)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except (storage.StorageError, OSError, subprocess.SubprocessError) as exc:
        raise HTTPException(502, f"Nicht ermittelt: {exc}") from exc
    audit(request, "storage_target.detect", kind.address(values), field, user_id=user["id"])
    return JSONResponse({"value": value, "message": message})


@router.get("/storage/{target_id}", response_class=HTMLResponse)
def storage_target_detail(request: Request, target_id: int):
    require_user(request, admin=True)
    with db() as connection:
        target = require_target(connection, target_id)
        backups = inventory(connection, "b.kind='application' AND b.target_id=?", target_id)
        servers = servers_at(connection, target_id)
        jobs = connection.execute(
            "SELECT j.*,u.username AS requested_by_name FROM storage_jobs j LEFT JOIN users u ON u.id=j.requested_by "
            "WHERE j.target_id=? ORDER BY j.id DESC LIMIT 20", (target_id,)).fetchall()
        users = target_users(connection, target_id)
    adapter, values = adapter_of(target), target_values(target)
    complete = [row for row in backups if row["state"] == "stored"]
    return render(request, "storage_target.html", {
        "target": target_view(target, users), "help": adapter.help, "pinned": adapter.pinned,
        "fields": form_fields(adapter, values),
        "backups": backups[:BACKUPS_SHOWN], "backup_count": len(backups), "servers": servers, "jobs": jobs,
        "busy": any(job["status"] in ("queued", "running") for job in jobs),
        "complete": len(complete) + sum(row["stored"] for row in servers),
        "message": request.query_params.get("message", ""),
    })


@router.post("/storage/{target_id}")
def storage_target_update(
    request: Request,
    target_id: int,
    name: str = Form(...),
    bandwidth_mbytes: str = Form(""),
    reindex_hours: int = Form(24),
    quota_gb: str = Form(""),
    csrf_token: str = Form(...),
    submitted: dict[str, str] = Depends(submitted_fields),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = require_target(connection, target_id)
    adapter, stored = adapter_of(target), target_values(target)
    columns, values = checked_columns(adapter, name, submitted, bandwidth_mbytes, reindex_hours, quota_gb, stored)
    if adapter.pin_subject(values) != adapter.pin_subject(stored):
        # The pinned identity belongs to the former address.
        columns["pin"] = ""
    if adapter.address(values) != adapter.address(stored):
        # Measured at the former place.
        columns.update(dict.fromkeys(
            ("used_bytes", "used_checked_at", "total_bytes", "free_bytes", "space_checked_at")))
        columns["transfer_method"] = ""
    if values != stored or "pin" in columns:
        # What was proven holds for the former login only.
        columns.update(direct_status="", direct_note="", direct_checked_at=None)
    # The place may be a different one now, so the inventory is read anew.
    columns["reindex_requested"] = 1
    try:
        with db() as connection:
            connection.execute(
                f"UPDATE storage_targets SET {','.join(f'{key}=?' for key in columns)} WHERE id=?",
                (*columns.values(), target_id),
            )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Ein Speicherziel mit diesem Namen gibt es bereits") from exc
    audit(request, "storage_target.update", columns["name"], adapter.address(values), user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    return back(f"/storage/{target_id}?tab=settings", "Speicherziel gespeichert")


@router.post("/storage/{target_id}/host-key")
def storage_target_host_key(request: Request, target_id: int, csrf_token: str = Form(...)):
    """Pin the identity of a target; without it nothing is sent there."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = require_target(connection, target_id)
    adapter = adapter_of(target)
    if not adapter.pinned:
        raise HTTPException(409, "Dieses Speicherziel hat keinen Hostschlüssel")
    try:
        pin = adapter.fetch_pin(target_values(target))
    except storage.StorageError as exc:
        raise HTTPException(502, str(exc)) from exc
    with db() as connection:
        connection.execute(
            "UPDATE storage_targets SET pin=?,reindex_requested=1,updated_at=? WHERE id=?", (pin, now_iso(), target_id)
        )
    audit(request, "storage_target.host_key", target["name"], user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    return back(f"/storage/{target_id}", "Hostschlüssel übernommen. Jetzt die Verbindung prüfen")


def prove_direct(target: sqlite3.Row) -> str:
    """Try a real access ticket at a target and keep what came of it."""
    try:
        tickets.check(target)
        status, note = "ok", ""
    except (storage.StorageError, OSError, subprocess.SubprocessError) as exc:
        status, note = "no", str(exc)[:500]
    with db() as connection:
        connection.execute(
            "UPDATE storage_targets SET direct_status=?,direct_note=?,direct_checked_at=? WHERE id=?",
            (status, note, now_iso(), target["id"]))
    return "Agenten können direkt hierher schreiben" if status == "ok" else f"Direktes Schreiben geht nicht: {note}"


@router.post("/storage/{target_id}/test")
def storage_target_test(request: Request, target_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = require_target(connection, target_id)
    try:
        with connect(target) as adapter:
            storage.probe(adapter)
            method = adapter.transfer_method()
        message = "Verbindung in Ordnung: Schreiben, Lesen und Löschen funktionieren"
        if method:
            message += f". Übertragen wird per {method}"
            with db() as connection:
                connection.execute("UPDATE storage_targets SET transfer_method=? WHERE id=?", (method, target_id))
        if tickets.capable(target):
            message += f". {prove_direct(target)}"
    except (storage.StorageError, OSError) as exc:
        message = f"Verbindung fehlgeschlagen: {exc}"
    audit(request, "storage_target.test", target["name"], message, user_id=user["id"])
    return back(f"/storage/{target_id}", message)


@router.post("/storage/{target_id}/reindex")
def storage_target_reindex(request: Request, target_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = require_target(connection, target_id)
        connection.execute("UPDATE storage_targets SET reindex_requested=1 WHERE id=?", (target_id,))
    audit(request, "storage_target.reindex", target["name"], user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    return back(f"/storage/{target_id}", "Re-Index angefordert; er läuft, sobald der Worker frei ist")


@router.post("/storage/{target_id}/delete")
def storage_target_delete(request: Request, target_id: int, csrf_token: str = Form(...)):
    """Forget a target and its inventory. The backups on it stay where they are."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        target = require_target(connection, target_id)
        if connection.execute(
            "SELECT 1 FROM application_policies WHERE target_id=? UNION ALL "
            "SELECT 1 FROM application_policy_copies WHERE target_id=? UNION ALL "
            "SELECT 1 FROM applications WHERE target_override=? UNION ALL "
            "SELECT 1 FROM backup_policies WHERE target_id=? UNION ALL "
            "SELECT 1 FROM server_backups WHERE target_override=? UNION ALL "
            "SELECT 1 FROM backup_policy_copies WHERE target_id=?", (target_id,) * 6,
        ).fetchone():
            raise HTTPException(409, "Das Speicherziel wird noch von einer Policy, einem Server oder einer Applikation verwendet")
        connection.execute("DELETE FROM storage_targets WHERE id=?", (target_id,))
    audit(request, "storage_target.delete", target["name"], user_id=user["id"])
    return back("/storage", "Speicherziel entfernt; die Backups dort bleiben liegen")
