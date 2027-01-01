"""The pages of the storage targets application backups are moved to.

They know no protocol: which fields a target has, what is valid and how it is
reached is up to its adapter.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

import applications
import mirror as mirror_module
import storage

from application_inventory import inventory, usable
from core import db, encrypt_deployment_token, now_iso
from auth import audit, require_user, verify_csrf
from rendering import render
from routes_applications import back, optional_number, validated_name
from routes_mirrors import space_view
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


@router.get("/applications/targets/new", response_class=HTMLResponse)
def storage_target_new(request: Request):
    require_user(request, admin=True)
    wanted = request.query_params.get("adapter", "")
    adapter = ADAPTERS.get(wanted) or next(iter(ADAPTERS.values()))
    return render(request, "storage_target_new.html", {
        "adapters": list(ADAPTERS.values()), "adapter": adapter, "fields": form_fields(adapter),
    })


@router.post("/applications/targets")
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
    columns["created_at"] = now_iso()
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
    return back(f"/applications/targets/{target_id}", f"Speicherziel angelegt. Jetzt {following}")


@router.post("/applications/targets/detect")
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


@router.get("/applications/targets/{target_id}", response_class=HTMLResponse)
def storage_target_detail(request: Request, target_id: int):
    require_user(request, admin=True)
    with db() as connection:
        target = require_target(connection, target_id)
        backups = inventory(connection, "b.target_id=?", target_id)
        policies = connection.execute(
            "SELECT id,name FROM application_policies p WHERE target_id=? OR EXISTS (SELECT 1 FROM "
            "application_policy_copies c WHERE c.policy_id=p.id AND c.target_id=?) ORDER BY name", (target_id, target_id),
        ).fetchall()
        assigned = connection.execute(
            applications.APPLICATION_QUERY + "WHERE COALESCE(a.target_override,p.target_id)=? OR EXISTS (SELECT 1 "
            "FROM application_policy_copies x WHERE x.policy_id=p.id AND x.target_id=?) ORDER BY a.name",
            (target_id, target_id),
        ).fetchall()
    adapter, values = adapter_of(target), target_values(target)
    complete = [row for row in backups if row["state"] == "stored"]
    return render(request, "storage_target.html", {
        "target": {**{key: target[key] for key in target.keys() if key != "values_ciphertext"}, **space_view(target)},
        "title": adapter.title, "help": adapter.help, "pinned": adapter.pinned, "address": adapter.address(values),
        "ready": usable(target), "fields": form_fields(adapter, values),
        "backups": backups[:BACKUPS_SHOWN], "backup_count": len(backups), "complete": len(complete),
        "stored_size": sum(row["size_bytes"] or 0 for row in complete),
        "policies": policies, "applications": assigned, "message": request.query_params.get("message", ""),
    })


@router.post("/applications/targets/{target_id}")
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
    return back(f"/applications/targets/{target_id}?tab=settings", "Speicherziel gespeichert")


@router.post("/applications/targets/{target_id}/host-key")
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
    return back(f"/applications/targets/{target_id}", "Hostschlüssel übernommen. Jetzt die Verbindung prüfen")


@router.post("/applications/targets/{target_id}/test")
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
    except (storage.StorageError, OSError) as exc:
        message = f"Verbindung fehlgeschlagen: {exc}"
    audit(request, "storage_target.test", target["name"], message, user_id=user["id"])
    return back(f"/applications/targets/{target_id}", message)


@router.post("/applications/targets/{target_id}/reindex")
def storage_target_reindex(request: Request, target_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = require_target(connection, target_id)
        connection.execute("UPDATE storage_targets SET reindex_requested=1 WHERE id=?", (target_id,))
    audit(request, "storage_target.reindex", target["name"], user_id=user["id"])
    applications.APPLICATION_WAKEUP.set()
    return back(f"/applications/targets/{target_id}", "Re-Index angefordert; er läuft, sobald der Worker frei ist")


@router.post("/applications/targets/{target_id}/delete")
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
            "SELECT 1 FROM applications WHERE target_override=?", (target_id, target_id, target_id),
        ).fetchone():
            raise HTTPException(409, "Das Speicherziel wird noch von einer Policy oder Applikation verwendet")
        connection.execute("DELETE FROM storage_targets WHERE id=?", (target_id,))
    audit(request, "storage_target.delete", target["name"], user_id=user["id"])
    return back("/applications?tab=targets", "Speicherziel entfernt; die Backups dort bleiben liegen")
