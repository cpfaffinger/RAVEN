"""Mirror targets and their runs."""

from __future__ import annotations

import sqlite3
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import mirror as mirror_module

from core import HOME_ROOT, db, format_size, now_iso, parsed_timestamp
from auth import audit, require_user, verify_csrf
from rendering import render, status_label
import workers
from workers import MIRROR_WAKEUP


router = APIRouter()


def space_view(target: sqlite3.Row) -> dict[str, Any]:
    """Say how full a target is, by its quota if it has one; mirrors and storage targets share the columns."""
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


def mirror_target_view(target: dict[str, Any]) -> dict[str, Any]:
    """Enrich a mirror target with the values the templates display."""
    item = dict(target)
    # The page has no use for it.
    item.pop("private_key")
    item["ready"] = not target["obstacle"]
    item.update(space_view(target))
    item["strategy_text"] = mirror_module.STRATEGIES.get(str(target["strategy"]), str(target["strategy"]))
    item["interval_text"] = mirror_module.describe_interval(int(target["interval_hours"]))
    item["interval_value"], item["interval_unit"] = mirror_module.interval_fields(
        int(target["interval_hours"])
    )
    item["next_run_display"] = (
        parsed_timestamp(target["next_run_at"]).astimezone().strftime("%d.%m.%Y %H:%M")
        if target["next_run_at"] and target["enabled"] else "–"
    )
    return item


def require_mirror(connection: sqlite3.Connection, mirror_id: int) -> dict[str, Any]:
    target = workers.load_mirror(connection, mirror_id)
    if not target:
        raise HTTPException(404, "Spiegel nicht gefunden")
    return target


def storage_choices(connection: sqlite3.Connection, current: int | None = None) -> list[sqlite3.Row]:
    """Return the storage targets a mirror can go to; the one it has stays selectable whatever it lacks."""
    return [
        row for row in connection.execute("SELECT * FROM storage_targets ORDER BY name").fetchall()
        if row["id"] == current or not workers.mirror_obstacle(row)
    ]


def checked_job(
    connection: sqlite3.Connection, *, name: str, storage_target_id: int, rsync_options: str, interval_value: int,
    interval_unit: str, retention_days: int, strategy: str, enabled: str | None, mirror_id: int | None = None,
) -> dict[str, Any]:
    """Check the form of a mirror and return its columns."""
    name = name.strip()
    if not 3 <= len(name) <= 60:
        raise HTTPException(400, "Name muss 3 bis 60 Zeichen lang sein")
    try:
        job = mirror_module.validated_job(
            interval_hours=mirror_module.interval_from_unit(interval_value, interval_unit),
            retention_days=retention_days, rsync_options=rsync_options, strategy=strategy,
        )
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    target = connection.execute("SELECT * FROM storage_targets WHERE id=?", (storage_target_id,)).fetchone()
    if not target:
        raise HTTPException(404, "Speicherziel nicht gefunden")
    current = connection.execute("SELECT storage_target_id FROM mirror_targets WHERE id=?", (mirror_id,)).fetchone()
    if not current or current["storage_target_id"] != storage_target_id:
        if obstacle := workers.mirror_obstacle(target):
            raise HTTPException(409, obstacle)
        if connection.execute("SELECT 1 FROM mirror_targets WHERE storage_target_id=?", (storage_target_id,)).fetchone():
            # Two of them would delete each other's runs there.
            raise HTTPException(409, "Auf dieses Speicherziel repliziert bereits ein anderer Spiegel")
    return {"name": name, "storage_target_id": storage_target_id, **job, "enabled": int(bool(enabled))}


def enqueue_mirror_run(target_id: int, mode: str, requested_by: int | None = None) -> int | None:
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        target = require_mirror(connection, target_id)
        if target["obstacle"]:
            raise HTTPException(409, target["obstacle"])
        if connection.execute(
            "SELECT 1 FROM mirror_runs WHERE target_id=? AND status IN ('queued','running')",
            (target_id,),
        ).fetchone():
            return None
        cursor = connection.execute(
            "INSERT INTO mirror_runs(target_id,mode,status,requested_by,requested_at) VALUES(?,?,'queued',?,?)",
            (target_id, mode, requested_by, now_iso()),
        )
        run_id = int(cursor.lastrowid)
    MIRROR_WAKEUP.set()
    return run_id


@router.get("/mirrors", response_class=HTMLResponse)
def mirrors_page(request: Request):
    require_user(request, admin=True)
    with db() as connection:
        targets = workers.load_mirrors(connection)
        choices = storage_choices(connection)
        runs = connection.execute(
            "SELECT r.*,t.name AS target_name FROM mirror_runs r "
            "JOIN mirror_targets t ON t.id=r.target_id ORDER BY r.id DESC LIMIT 20"
        ).fetchall()
    return render(request, "mirrors.html", {
        "targets": [mirror_target_view(target) for target in targets],
        "choices": choices,
        "runs": runs,
        "default_options": mirror_module.DEFAULT_RSYNC_OPTIONS,
        "max_interval_days": mirror_module.MAX_INTERVAL_HOURS // 24,
        "history_options": mirror_module.HISTORY_RSYNC_OPTIONS,
        "strategies": mirror_module.STRATEGIES,
        "default_strategy": mirror_module.DEFAULT_STRATEGY,
        "source_path": str(HOME_ROOT),
        "message": request.query_params.get("message", ""),
    })


@router.post("/mirrors")
def mirror_create(
    request: Request,
    name: str = Form(...),
    storage_target_id: int = Form(...),
    rsync_options: str = Form(mirror_module.DEFAULT_RSYNC_OPTIONS),
    interval_value: int = Form(24),
    interval_unit: str = Form("hours"),
    retention_days: int = Form(0),
    strategy: str = Form(mirror_module.DEFAULT_STRATEGY),
    enabled: str | None = Form(None),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    try:
        with db() as connection:
            columns = checked_job(
                connection, name=name, storage_target_id=storage_target_id, rsync_options=rsync_options,
                interval_value=interval_value, interval_unit=interval_unit, retention_days=retention_days,
                strategy=strategy, enabled=enabled,
            )
            columns.update(
                updated_by=user["id"], created_at=now_iso(), updated_at=now_iso(),
                # Former releases held the connection here, and the columns must not be NULL.
                host="", username="", remote_path="",
            )
            target_id = connection.execute(
                f"INSERT INTO mirror_targets({','.join(columns)}) VALUES({','.join('?' for _ in columns)})",
                tuple(columns.values()),
            ).lastrowid
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Ein Spiegel mit diesem Namen existiert bereits") from exc
    audit(request, "mirror.create", columns["name"], f"storage_target={storage_target_id}", user_id=user["id"])
    return RedirectResponse(f"/mirrors/{target_id}?message={quote('Spiegel angelegt')}", status_code=303)


@router.get("/mirrors/{target_id}", response_class=HTMLResponse)
def mirror_detail(request: Request, target_id: int):
    require_user(request, admin=True)
    with db() as connection:
        target = require_mirror(connection, target_id)
        choices = storage_choices(connection, target["storage_target_id"])
        runs = connection.execute(
            "SELECT r.*,u.username AS requested_by_name FROM mirror_runs r "
            "LEFT JOIN users u ON u.id=r.requested_by WHERE r.target_id=? ORDER BY r.id DESC LIMIT 30",
            (target_id,),
        ).fetchall()
        active = connection.execute(
            "SELECT 1 FROM mirror_runs WHERE target_id=? AND status IN ('queued','running')",
            (target_id,),
        ).fetchone()
    with workers.MIRROR_MEASURE_LOCK:
        measuring = target_id in workers.MIRROR_MEASURING
        measured_at, _sep, measure_note = workers.MIRROR_MEASURE_RESULTS.get(target_id, "").partition("|")
    return render(request, "mirror_detail.html", {
        "target": mirror_target_view(target),
        "choices": choices,
        "measuring": measuring,
        "measure_note": measure_note,
        "measured_at": measured_at or None,
        "max_interval_days": mirror_module.MAX_INTERVAL_HOURS // 24,
        "strategies": mirror_module.STRATEGIES,
        "runs": runs,
        "busy": bool(active),
        "source_path": str(HOME_ROOT),
        "message": request.query_params.get("message", ""),
    })


@router.post("/mirrors/{target_id}")
def mirror_update(
    request: Request,
    target_id: int,
    name: str = Form(...),
    storage_target_id: int = Form(...),
    rsync_options: str = Form(mirror_module.DEFAULT_RSYNC_OPTIONS),
    interval_value: int = Form(24),
    interval_unit: str = Form("hours"),
    retention_days: int = Form(0),
    strategy: str = Form(mirror_module.DEFAULT_STRATEGY),
    enabled: str | None = Form(None),
    csrf_token: str = Form(...),
):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    try:
        with db() as connection:
            require_mirror(connection, target_id)
            columns = checked_job(
                connection, name=name, storage_target_id=storage_target_id, rsync_options=rsync_options,
                interval_value=interval_value, interval_unit=interval_unit, retention_days=retention_days,
                strategy=strategy, enabled=enabled, mirror_id=target_id,
            )
            columns.update(updated_by=user["id"], updated_at=now_iso())
            connection.execute(
                f"UPDATE mirror_targets SET {','.join(f'{key}=?' for key in columns)} WHERE id=?",
                (*columns.values(), target_id),
            )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(409, "Ein Spiegel mit diesem Namen existiert bereits") from exc
    audit(
        request, "mirror.update", columns["name"],
        f"storage_target={storage_target_id} strategy={columns['strategy']}", user_id=user["id"],
    )
    return RedirectResponse(
        f"/mirrors/{target_id}?tab=settings&message={quote('Spiegel gespeichert')}", status_code=303
    )


@router.post("/mirrors/{target_id}/run")
def mirror_run_trigger(request: Request, target_id: int, csrf_token: str = Form(...)):
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    run_id = enqueue_mirror_run(target_id, "manual", user["id"])
    message = (
        f"Replikation gestartet (Lauf #{run_id})" if run_id
        else "Für dieses Ziel läuft bereits eine Replikation"
    )
    audit(request, "mirror.trigger", str(target_id), f"run_id={run_id}", user_id=user["id"])
    return RedirectResponse(f"/mirrors/{target_id}?message={quote(message)}", status_code=303)


@router.post("/mirrors/{target_id}/measure")
def mirror_measure(request: Request, target_id: int, csrf_token: str = Form(...)):
    """Measure free space and our own usage on the target right now."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = require_mirror(connection, target_id)
        running = connection.execute(
            "SELECT 1 FROM mirror_runs WHERE target_id=? AND status='running'", (target_id,)
        ).fetchone()
    if target["obstacle"]:
        raise HTTPException(409, target["obstacle"])
    if running:
        # The replication measures at its end anyway; a second du only loads the box.
        message = "Es läuft gerade eine Replikation; sie misst die Belegung an ihrem Ende selbst"
    elif workers.start_mirror_measurement(target_id):
        message = "Messung gestartet; bei großen Beständen dauert sie einige Minuten, danach die Seite neu laden"
        audit(request, "mirror.measure", str(target["name"]), user_id=user["id"])
    else:
        message = "Die Belegung wird bereits gemessen"
    return RedirectResponse(f"/mirrors/{target_id}?message={quote(message)}", status_code=303)


@router.post("/mirrors/{target_id}/delete")
def mirror_delete(request: Request, target_id: int, csrf_token: str = Form(...)):
    """Forget a mirror target; the data already replicated stays on the remote."""
    user = require_user(request, admin=True)
    verify_csrf(user, csrf_token)
    with db() as connection:
        target = connection.execute(
            "SELECT name FROM mirror_targets WHERE id=?", (target_id,)
        ).fetchone()
        if not target:
            raise HTTPException(404)
        if connection.execute(
            "SELECT 1 FROM mirror_runs WHERE target_id=? AND status='running'", (target_id,)
        ).fetchone():
            raise HTTPException(409, "Es laeuft gerade eine Replikation auf dieses Ziel")
        connection.execute("DELETE FROM mirror_targets WHERE id=?", (target_id,))
    audit(request, "mirror.delete", str(target["name"]), user_id=user["id"])
    return RedirectResponse(
        f"/mirrors?message={quote('Spiegel entfernt; das Speicherziel und die replizierten Daten bleiben')}",
        status_code=303,
    )


@router.get("/mirrors/runs/{run_id}/output")
def mirror_run_output(request: Request, run_id: int):
    """Serve the current output so a running replication can be followed live."""
    require_user(request, admin=True)
    with db() as connection:
        run = connection.execute(
            "SELECT status,output,summary,finished_at,transferred_bytes FROM mirror_runs WHERE id=?",
            (run_id,),
        ).fetchone()
    if not run:
        raise HTTPException(404)
    return JSONResponse({
        "status": str(run["status"]),
        "label": status_label(run["status"]),
        "running": str(run["status"]) in {"queued", "running"},
        "output": str(run["output"] or ""),
        "summary": str(run["summary"] or ""),
        "finished_at": run["finished_at"],
        "volume": format_size(run["transferred_bytes"]),
    })


@router.get("/mirrors/runs/{run_id}", response_class=HTMLResponse)
def mirror_run_detail(request: Request, run_id: int):
    require_user(request, admin=True)
    with db() as connection:
        run = connection.execute(
            "SELECT r.*,t.name AS target_name,u.username AS requested_by_name FROM mirror_runs r "
            "JOIN mirror_targets t ON t.id=r.target_id LEFT JOIN users u ON u.id=r.requested_by "
            "WHERE r.id=?",
            (run_id,),
        ).fetchone()
    if not run:
        raise HTTPException(404)
    return render(request, "mirror_run.html", {"run": run, "volume": format_size(run["transferred_bytes"])})
