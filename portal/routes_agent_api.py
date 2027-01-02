"""The API the agents and the bootstrap script talk to."""

from __future__ import annotations

import base64
import json
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from fastapi import APIRouter, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, PlainTextResponse

import application_inventory
import applications
import copies
import home_side
import server_backups
import tickets

from core import (
    CONFIG, HOST_RE, LOG, PUBLIC_KEY_RE, agent_script_asset, application_settings,
    client_already_deployed, db, json_object, now_iso, now_ts, parsed_timestamp,
    smtp_configuration, token_hash,
)
from auth import audit
from storage import StorageError
from workers import NO_POLICY, client_schedule_state, close_dead_run, order_backup, policy_payload, policy_schedule


router = APIRouter()

OPEN_COMMANDS = ("queued", "claimed", "running")


def agent_script_update(reported_sha256: str) -> dict[str, Any] | None:
    """Return the current agent script when the source server runs a different one."""
    try:
        digest, content = agent_script_asset()
    except OSError:
        LOG.exception("Agent-Skript konnte fuer die Auslieferung nicht gelesen werden")
        return None
    if not reported_sha256 or reported_sha256 == digest:
        return None
    return {"sha256": digest, "content_b64": base64.b64encode(content).decode("ascii")}


async def agent_json(request: Request) -> dict[str, Any]:
    """Return the JSON object an agent sent; anything else is refused."""
    try:
        return json_object(await request.body())
    except ValueError as exc:
        raise HTTPException(400, "Invalid JSON") from exc


def bearer(request: Request) -> str:
    value = request.headers.get("authorization", "")
    if not value.startswith("Bearer "):
        raise HTTPException(401, "Bearer token required")
    return value[7:].strip()


def deployment_for_token(raw: str) -> tuple[sqlite3.Row, sqlite3.Row]:
    with db() as connection:
        token = connection.execute(
            "SELECT * FROM deployment_tokens WHERE token_hash=? AND used_at IS NULL AND expires_at>=?",
            (token_hash(raw), now_ts()),
        ).fetchone()
        if not token:
            raise HTTPException(401, "Deployment token invalid or expired")
        client = connection.execute("SELECT * FROM clients WHERE id=? AND active=1", (token["client_id"],)).fetchone()
    if not client:
        raise HTTPException(404)
    return token, client


@router.get("/bootstrap", response_class=PlainTextResponse)
def bootstrap(request: Request):
    raw = bearer(request)
    token, client = deployment_for_token(raw)
    source = Path(CONFIG["paths"]["bootstrap_script"]).read_text(encoding="utf-8")
    prefix = (
        f"PORTAL_URL = {str(application_settings()['public_base_url']).rstrip('/')!r}\n"
        f"DEPLOYMENT_TOKEN = {raw!r}\nCLIENT_SLUG = {client['slug']!r}\n"
        f"ROTATE_SSH_KEY = {bool(token['rotate_ssh_key'])!r}\n"
    )
    return PlainTextResponse(prefix + source, headers={"Content-Disposition": "inline", "X-Content-Type-Options": "nosniff"})


def validate_public_key(value: str) -> str:
    value = value.strip()
    match = PUBLIC_KEY_RE.fullmatch(value)
    if not match:
        raise HTTPException(400, "Only ssh-ed25519 public keys are accepted")
    try:
        decoded = base64.b64decode(match.group(1), validate=True)
    except Exception:
        raise HTTPException(400, "Invalid SSH key encoding")
    if len(decoded) < 40 or len(decoded) > 128:
        raise HTTPException(400, "Invalid SSH key length")
    return "ssh-ed25519 " + match.group(1)


def agent_cron_line(slug: str) -> str:
    """Return the root crontab line that polls the portal every minute.

    flock keeps cron from starting the agent at all while the previous call
    still runs: loading the agent costs about 18 MB, flock about 1 MB, which
    matters on hosts with 128 MB. The agent's own run lock stays the guard
    of a run; -o keeps the cron lock out of the agent and its children.
    """
    return (
        f"* * * * * /usr/bin/flock -n -o -E 0 /run/raven-backup-cron-{slug}.lock "
        "/usr/bin/python3 -u /root/backup --config /root/backup-job.toml --poll >> /var/log/raven-backup.log 2>&1"
    )


def build_agent_config(client: sqlite3.Row, source_hostname: str, has_mariadb: bool, agent_token: str) -> str:
    onboarding = application_settings()
    smtp = smtp_configuration()
    alias = f"raven-backup-{client['slug']}"
    with db() as connection:
        # Asked anew: a caller may hold a row from before the backup was given, or taken away.
        backup = connection.execute("SELECT policy_id FROM server_backups WHERE client_id=?", (client["id"],)).fetchone()
        if backup:
            policy = policy_payload(connection, backup["policy_id"])
        else:
            hour, minute, interval_hours, _offset = policy_schedule(connection, None)
            policy = {**NO_POLICY, "schedule_hour": hour, "schedule_minute": minute, "interval_hours": interval_hours}
    path_config = "\n".join(
        "[[backup_paths]]\n"
        f"source_path = {json.dumps(item['source_path'])}\n"
        f"target_name = {json.dumps(item['target_name'])}\n"
        f"mode = {json.dumps(item['mode'])}\n"
        for item in policy["paths"]
    )
    empty_sources_config = "sources = []\n" if not policy["paths"] else ""
    to_addresses = json.dumps(list(smtp["to"]))
    portal_url = str(onboarding["public_base_url"]).rstrip('/')
    mariadb_databases = has_mariadb and policy["mariadb_databases_enabled"]
    mariadb_users = has_mariadb and policy["mariadb_users_enabled"]
    mail_on_success = bool(policy["mail_on_success"]) and bool(smtp["enabled"])
    mail_on_failure = bool(policy["mail_on_failure"]) and bool(smtp["enabled"])
    mail_on_skipped = bool(policy["mail_on_skipped"]) and bool(smtp["enabled"])
    return f'''[backup]\nssh_target = "{alias}"\nexpected_source_hostname = "{source_hostname}"\nexpected_ssh_hostname = "{onboarding['fqdn']}"\nexpected_ssh_user = "{client['username']}"\nexpected_ssh_port = {int(onboarding['backup_ssh_port'])}\nexpected_remote_hostname = "{onboarding['remote_hostname']}"\nexpected_remote_home = "{client['home_path']}"\npolicy_id = {int(policy['id'])}\npolicy_name = {json.dumps(policy['name'])}\nconfig_version = {int(client['agent_config_version'])}\nmariadb_available = {str(has_mariadb).lower()}\nmariadb_enabled = {str(mariadb_databases or mariadb_users).lower()}\nmariadb_databases_enabled = {str(mariadb_databases).lower()}\nmariadb_users_enabled = {str(mariadb_users).lower()}\nmariadb_policy_databases_enabled = {str(bool(policy['mariadb_databases_enabled'])).lower()}\nmariadb_policy_users_enabled = {str(bool(policy['mariadb_users_enabled'])).lower()}\npostgresql_databases_enabled = {str(bool(policy['postgresql_databases_enabled'])).lower()}\npostgresql_roles_enabled = {str(bool(policy['postgresql_roles_enabled'])).lower()}\ncrontab_enabled = {str(bool(policy['crontab_enabled'])).lower()}\nsqlite_enabled = {str(bool(policy['sqlite_enabled'])).lower()}\ndocker_volumes_enabled = {str(bool(policy['docker_volumes_enabled'])).lower()}\nexclude_patterns = {json.dumps(policy['exclude_patterns'])}\nmin_remote_free_bytes = {int(onboarding['min_remote_free_bytes'])}\ndatabase_split_threshold_bytes = {int(onboarding['database_split_threshold_bytes'])}\nstream_attempts = 2\nrsync_attempts = 3\nzstd_level = 3\nssh_control_path = "/run/raven-backup-ssh-%C"\nlocal_lock_path = "/run/raven-backup-agent-{client['slug']}.lock"\nstate_path = "/var/lib/raven-backup/agent-{client['slug']}.json"\n{empty_sources_config}\n{path_config}\n[schedule]\nhour = {int(policy['schedule_hour'])}\nminute = {int(policy['schedule_minute'])}\ninterval_hours = {int(policy['interval_hours'])}\n\n[notifications]\nmail_on_success = {str(mail_on_success).lower()}\nmail_on_failure = {str(mail_on_failure).lower()}\nmail_on_skipped = {str(mail_on_skipped).lower()}\n\n[logging]\nlevel = {json.dumps(client['agent_log_level'])}\nlocal_enabled = {str(bool(client['agent_log_local'])).lower()}\nportal_enabled = {str(bool(client['agent_log_portal'])).lower()}\ninclude_traceback = {str(bool(client['agent_log_traceback'])).lower()}\nportal_max_bytes = {int(client['agent_log_max_bytes'])}\n\n[status]\nenabled = true\nendpoint = "{portal_url}/api/agent/status"\npoll_endpoint = "{portal_url}/api/agent/poll"\ncommand_endpoint = "{portal_url}/api/agent/commands"\nlog_endpoint = "{portal_url}/api/agent/logs"\ntoken = "{agent_token}"\ntimeout_seconds = 15\n\n[smtp]\nhost = "{smtp['host']}"\nport = {int(smtp['port'])}\nusername = {json.dumps(smtp['username'])}\npassword = {json.dumps(smtp['password'])}\nfrom_address = {json.dumps(smtp['from_address'])}\nto = {to_addresses}\nstarttls = false\ntimeout_seconds = {int(smtp.get('timeout_seconds', 20))}\n'''


@router.post("/api/onboard/register")
async def onboard_register(request: Request):
    raw = bearer(request)
    token, client = deployment_for_token(raw)
    payload = await agent_json(request)
    public_key = validate_public_key(str(payload.get("public_key", "")))
    source_hostname = str(payload.get("source_hostname", "")).strip()
    if not HOST_RE.fullmatch(source_hostname):
        raise HTTPException(400, "Invalid source hostname")
    has_mariadb = bool(payload.get("has_mariadb", False))
    settings = application_settings()
    marker = f"raven-client:{client['id']}"
    key_line = f"restrict {public_key} {marker}"
    try:
        await run_in_threadpool(home_side.enter_shell_key, client, key_line)
    except StorageError as exc:
        # Before the token is used up: the same command works a moment later.
        raise HTTPException(503, str(exc)) from exc
    except RuntimeError as exc:
        LOG.error("SSH-Schluessel fuer %s nicht hinterlegt: %s", client["slug"], exc)
        raise HTTPException(409, "SSH key file of the target account is unsafe") from exc
    agent_token = secrets.token_urlsafe(32)
    script_sha256, backup_script = agent_script_asset()
    with db() as connection:
        connection.execute(
            "UPDATE clients SET source_hostname=?,agent_token_hash=?,mariadb_available=?,"
            "agent_script_sha256=?,shell_key=?,last_event='onboarded',last_event_at=? WHERE id=?",
            (source_hostname, token_hash(agent_token), has_mariadb, script_sha256, key_line, now_iso(), client["id"]),
        )
        connection.execute("UPDATE deployment_tokens SET used_at=? WHERE token_hash=?", (now_iso(), token["token_hash"]))
        backup = connection.execute(
            "SELECT 1 FROM server_backups WHERE client_id=? AND active=1", (client["id"],)).fetchone()
    host_key = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text(encoding="utf-8").split()
    known_hosts_line = f"[{settings['fqdn']}]:{int(settings['backup_ssh_port'])} {host_key[0]} {host_key[1]}"
    alias = f"raven-backup-{client['slug']}"
    ssh_config = f"Host {alias}\n    HostName {settings['fqdn']}\n    Port {int(settings['backup_ssh_port'])}\n    User {client['username']}\n    IdentityFile /root/.ssh/raven_backup_{client['slug']}\n    IdentitiesOnly yes\n    Compression yes\n    BatchMode yes\n    StrictHostKeyChecking yes\n"
    backup_config = build_agent_config(client, source_hostname, has_mariadb, agent_token).encode("utf-8")
    cron_line = agent_cron_line(client["slug"])
    audit(
        request,
        "client.onboard",
        client["slug"],
        f"source={source_hostname} redeploy={client_already_deployed(client)} "
        f"rotate_ssh_key={bool(token['rotate_ssh_key'])}",
    )
    return JSONResponse(
        {
            "backup_script_b64": base64.b64encode(backup_script).decode(),
            "backup_config_b64": base64.b64encode(backup_config).decode(),
            "ssh_config": ssh_config,
            "known_hosts_line": known_hosts_line,
            "cron_line": cron_line,
            "run_initial_backup": bool(client["run_initial_backup"] and backup),
        }
    )


def authenticated_agent(request: Request) -> sqlite3.Row:
    raw = bearer(request)
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE agent_token_hash=? AND active=1", (token_hash(raw),)).fetchone()
    if not client:
        raise HTTPException(401, "Invalid agent token")
    return client


def settle_runs(connection: sqlite3.Connection, client_id: int, claimed_before: str) -> None:
    """Close what an agent left open. It holds its run lock, so nothing of this host can still be running."""
    message = "Agent hat den Lauf ohne Abschlussmeldung beendet"
    close_dead_run(connection, client_id, message)
    applications.close_dead_runs(connection, client_id, message)
    server_backups.release_claims(connection, client_id, claimed_before)


def claim_command(connection: sqlite3.Connection, client_id: int, features: Any) -> dict[str, Any] | None:
    """Hand the waiting order for the backup of a server to its agent, unless its policy is being cleaned up."""
    client = server_backups.load_client(connection, client_id)
    command = connection.execute(
        "SELECT * FROM backup_commands WHERE client_id=? AND status='queued' AND NOT EXISTS "
        "(SELECT 1 FROM policy_cleanup_runs WHERE policy_id=? AND status IN ('queued','running')) ORDER BY id LIMIT 1",
        (client_id, client["policy_id"]),
    ).fetchone()
    if not command:
        return None
    connection.execute("UPDATE backup_commands SET status='claimed',claimed_at=? WHERE id=?", (now_iso(), command["id"]))
    holder = application_inventory.load_holder(connection, application_inventory.SERVER, client_id)
    return {
        "action": "backup",
        "command_id": command["id"],
        "reason": command["reason"],
        "force": bool(command["force"]),
        "due_at": command["due_at"],
        "requested_at": command["requested_at"],
        "policy": json.loads(command["policy_snapshot"]) if command["policy_snapshot"] else None,
        "direct": bool(holder and applications.direct_target(connection, holder)),
        "receiver": home_side.expected(client, features),
    }


@router.post("/api/agent/poll")
async def agent_poll(request: Request):
    raw_agent_token = bearer(request)
    client = authenticated_agent(request)
    try:
        data = await agent_json(request)
    except HTTPException:
        data = {}
    reported_hostname = str(data.get("hostname", "")).strip()
    if reported_hostname and client["source_hostname"] and reported_hostname != client["source_hostname"]:
        # Remember what the agent reports so an admin can accept a renamed
        # server in the portal instead of onboarding it again.
        if HOST_RE.fullmatch(reported_hostname):
            with db() as connection:
                connection.execute(
                    "UPDATE clients SET reported_hostname=?,reported_hostname_at=? WHERE id=?",
                    (reported_hostname, now_iso(), client["id"]),
                )
        raise HTTPException(409, "Source hostname mismatch")
    try:
        reported_config_version = int(data.get("config_version", 0))
    except (TypeError, ValueError):
        reported_config_version = 0
    reported_mariadb = bool(data.get("mariadb_available", client["mariadb_available"]))
    reported_script_sha256 = str(data.get("script_sha256", "")).strip().lower()
    if reported_script_sha256 and not re.fullmatch(r"[0-9a-f]{64}", reported_script_sha256):
        raise HTTPException(400, "Invalid agent script digest")
    claimed_cutoff = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "UPDATE clients SET last_poll_at=?,mariadb_available=?,agent_script_sha256=?,"
            "reported_hostname=NULL,reported_hostname_at=NULL WHERE id=?",
            (now_iso(), reported_mariadb, reported_script_sha256, client["id"]),
        )
        # The agent polls only while it holds its run lock.
        settle_runs(connection, client["id"], claimed_cutoff)
        features = data.get("features")
        command = claim_command(connection, client["id"], features)
        # The server backup goes first; an application only gets a poll that has none.
        # An agent that does not know applications would lose the order.
        application_run = None
        if not command and isinstance(features, list) and applications.AGENT_FEATURE in features:
            application_run = applications.claim_run(connection, client["id"])
        client = server_backups.load_client(connection, client["id"])
        schedule_state = client_schedule_state(connection, client)
    # The schedule travels with every poll so a policy change reaches the agent
    # on its next request, without waiting for a configuration rewrite.
    response: dict[str, Any] = {
        "action": "none",
        "server_time": now_iso(),
        "schedule": schedule_state,
        **(command or {}),
    }
    if application_run:
        response["application_run"] = {**application_run, "receiver": home_side.expected(client, features)}
    script_update = agent_script_update(reported_script_sha256)
    if script_update:
        response["script_update"] = script_update
    if reported_config_version != int(client["agent_config_version"]):
        refreshed_config = build_agent_config(
            client,
            str(client["source_hostname"] or reported_hostname),
            bool(client["mariadb_available"]),
            raw_agent_token,
        ).encode("utf-8")
        response["config_update"] = {
            "version": int(client["agent_config_version"]),
            "content_b64": base64.b64encode(refreshed_config).decode("ascii"),
        }
    return JSONResponse(response)


SKIP_PREFIX = "Intervall nicht abgelaufen: "


def slot_already_covered(connection: sqlite3.Connection, command: sqlite3.Row) -> bool:
    """Tell whether a scheduled command's slot already has a successful backup."""
    if command["reason"] != "schedule":
        return False
    due_at = parsed_timestamp(command["due_at"])
    row = connection.execute("SELECT last_success_at FROM clients WHERE id=?", (command["client_id"],)).fetchone()
    last_success = parsed_timestamp(row["last_success_at"]) if row else None
    return due_at is not None and last_success is not None and last_success >= due_at


def public_command(command: sqlite3.Row) -> dict[str, Any]:
    return {"id": int(command["id"]), "status": command["status"], "finished": command["status"] not in OPEN_COMMANDS,
            "message": command["message"]}


@router.post("/api/agent/commands/trigger")
async def agent_command_trigger(request: Request):
    """Order the backup of a whole server from the server itself, see ``agent_application_trigger``.

    The answer with an order is the one a poll gives. An order that has not
    begun is taken over. One that runs has read part of the server already, so
    a new one goes behind it: whoever asks wants things as they are now.
    """
    client = authenticated_agent(request)
    data = await agent_json(request)
    force = data.get("force") is True
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        client = server_backups.load_client(connection, client["id"])
        if client["policy_id"] is None:
            raise HTTPException(409, "Dieser Server hat im Portal keine Sicherung")
        claim = data.get("claim") is True
        if claim:
            # Nobody else holds the lock, so an order that was taken is not going to begin any more.
            settle_runs(connection, client["id"], (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat())
        waiting = connection.execute(
            "SELECT id FROM backup_commands WHERE client_id=? AND status='queued' ORDER BY id LIMIT 1", (client["id"],)
        ).fetchone()
        if waiting:
            command_id = int(waiting["id"])
            connection.execute("UPDATE backup_commands SET force=MAX(force,?) WHERE id=?", (force, command_id))
        else:
            try:
                command_id = order_backup(connection, client, "local", force)
            except RuntimeError as exc:
                raise HTTPException(409, str(exc)) from exc
        order = claim_command(connection, client["id"], data.get("features")) if claim else None
        run = connection.execute("SELECT * FROM backup_commands WHERE id=?", (command_id,)).fetchone()
        schedule = client_schedule_state(connection, client)
    audit(request, "backup.trigger", client["slug"], f"command_id={command_id} force={force} via=server:{client['slug']}")
    return JSONResponse({"action": "none", "run": public_command(run), "schedule": schedule, **(order or {})})


@router.post("/api/agent/commands/{command_id}/query")
async def agent_command_query(request: Request, command_id: int):
    """Tell a waiting call on the server how its order is doing."""
    client = authenticated_agent(request)
    with db() as connection:
        command = connection.execute(
            "SELECT * FROM backup_commands WHERE id=? AND client_id=?", (command_id, client["id"])).fetchone()
    if not command:
        raise HTTPException(404, "Command not found")
    return JSONResponse({"run": public_command(command)})


@router.post("/api/agent/commands/{command_id}")
async def agent_command_state(request: Request, command_id: int):
    client = authenticated_agent(request)
    data = await agent_json(request)
    status = str(data.get("status", ""))
    if status not in {"running", "success", "failure", "skipped"}:
        raise HTTPException(400, "Invalid command status")
    run_id = str(data.get("run_id") or "")[:64] or None
    message = str(data.get("message", ""))[:2000] or None
    with db() as connection:
        command = connection.execute(
            "SELECT * FROM backup_commands WHERE id=? AND client_id=?",
            (command_id, client["id"]),
        ).fetchone()
        if not command:
            raise HTTPException(404, "Command not found")
        if status == "skipped" and slot_already_covered(connection, command):
            # The scheduler can queue a slot moments before another run (the
            # initial backup after onboarding) fulfils it; the agent then
            # rightly declines, but nothing was refused, so it is done.
            status = "satisfied"
            if message and message.startswith(SKIP_PREFIX):
                message = message[len(SKIP_PREFIX):]
        if status == "running":
            if command["status"] not in OPEN_COMMANDS:
                raise HTTPException(409, "Command has already ended")
            if run_id and command["run_id"] not in (None, run_id):
                raise HTTPException(409, "Command runs under another id")
            connection.execute(
                "UPDATE backup_commands SET status='running',started_at=COALESCE(started_at,?),"
                "run_id=COALESCE(?,run_id),message=? WHERE id=?",
                (now_iso(), run_id, message, command_id),
            )
        else:
            connection.execute(
                "UPDATE backup_commands SET status=?,finished_at=?,run_id=COALESCE(run_id,?),message=? WHERE id=?",
                (status, now_iso(), run_id, message, command_id),
            )
    return JSONResponse({"status": "accepted"})


@router.post("/api/agent/status")
async def agent_status(request: Request):
    client = authenticated_agent(request)
    data = await agent_json(request)
    event = str(data.get("event", ""))
    if event not in {"heartbeat", "started", "success", "failure"}:
        raise HTTPException(400, "Invalid event")
    payload = data.get("payload", {})
    if not isinstance(payload, dict):
        raise HTTPException(400, "Invalid payload")
    serialized = json.dumps(payload, ensure_ascii=False)[:500_000]
    run_id = str(payload.get("run_id") or "")[:64] or None
    command_id = payload.get("command_id")
    try:
        command_id = int(command_id) if command_id is not None else None
    except (TypeError, ValueError):
        command_id = None
    with db() as connection:
        connection.execute(
            "INSERT INTO status_events(client_id,event,run_id,payload,created_at) VALUES(?,?,?,?,?)",
            (client["id"], event, run_id, serialized, now_iso()),
        )
        connection.execute(
            "UPDATE clients SET last_event=?,last_event_at=?,last_payload=?,"
            "last_success_at=CASE WHEN ?='success' THEN ? ELSE last_success_at END WHERE id=?",
            (event, now_iso(), serialized, event, now_iso(), client["id"]),
        )
        # A backup that came here has to be moved, and a ticket may have to be taken back.
        elsewhere = client["receiver"] != home_side.SHELL or client["username"] in copies.outside_accounts(connection)
        if command_id and event in {"started", "success", "failure"}:
            command_status = "running" if event == "started" else event
            connection.execute(
                # A report may come late, but an order that has ended does not start again, and its run keeps its name.
                "UPDATE backup_commands SET status=?,run_id=COALESCE(run_id,?),"
                "started_at=CASE WHEN ?='running' THEN COALESCE(started_at,?) ELSE started_at END,"
                "finished_at=CASE WHEN ? IN ('success','failure') THEN ? ELSE finished_at END "
                f"WHERE id=? AND client_id=? AND (?<>'running' OR status IN {OPEN_COMMANDS})",
                (
                    command_status,
                    run_id,
                    command_status,
                    now_iso(),
                    command_status,
                    now_iso(),
                    command_id,
                    client["id"],
                    command_status,
                ),
            )
    # Only now: who wakes up before this is stored sees a backup that still runs, and looks again in an hour.
    if event in {"success", "failure"}:
        copies.COPY_WAKEUP.set()
        if elsewhere:
            applications.APPLICATION_WAKEUP.set()
    return JSONResponse({"status": "accepted"})


def redact_agent_log(value: str) -> str:
    value = re.sub(r"(?i)(authorization\s*:\s*bearer|bearer)\s+[^\s]+", r"\1 [REDACTED]", value)
    value = re.sub(r"(?i)\b(password|passwd|token|secret)\s*([=:])\s*[^\s]+", r"\1\2[REDACTED]", value)
    return value


@router.post("/api/agent/logs")
async def agent_log_upload(request: Request):
    client = authenticated_agent(request)
    data = await agent_json(request)
    upload_id = str(data.get("upload_id", "")).strip()
    status = str(data.get("status", "")).strip()
    source_hostname = str(data.get("source_hostname", "")).strip()
    if not re.fullmatch(r"[A-Fa-f0-9-]{16,64}", upload_id):
        raise HTTPException(400, "Invalid upload id")
    if status not in {"success", "failure", "test"}:
        raise HTTPException(400, "Invalid log status")
    if not HOST_RE.fullmatch(source_hostname):
        raise HTTPException(400, "Invalid source hostname")
    if client["source_hostname"] and source_hostname != client["source_hostname"]:
        raise HTTPException(409, "Source hostname mismatch")
    log_text = redact_agent_log(str(data.get("log_text", "")))
    encoded_log = log_text.encode("utf-8", "replace")
    if len(encoded_log) > 524_288:
        raise HTTPException(413, "Agent log too large")
    log_level = str(data.get("log_level", "INFO")).upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        raise HTTPException(400, "Invalid log level")
    command_id = data.get("command_id")
    try:
        command_id = int(command_id) if command_id is not None else None
    except (TypeError, ValueError):
        raise HTTPException(400, "Invalid command id")
    report = data.get("report", {})
    if not isinstance(report, dict):
        raise HTTPException(400, "Invalid report")
    report_json = json.dumps(report, ensure_ascii=False)
    if len(report_json.encode("utf-8")) > 300_000:
        raise HTTPException(413, "Agent report too large")
    with db() as connection:
        if command_id and not connection.execute(
            "SELECT 1 FROM backup_commands WHERE id=? AND client_id=?", (command_id, client["id"])
        ).fetchone():
            raise HTTPException(400, "Command does not belong to client")
        connection.execute(
            "INSERT INTO backup_run_logs(client_id,command_id,upload_id,run_id,status,source_hostname,phase,"
            "started_at,finished_at,log_level,log_text,log_bytes,truncated,report_json,received_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(client_id,upload_id) DO UPDATE SET command_id=excluded.command_id,run_id=excluded.run_id,"
            "status=excluded.status,phase=excluded.phase,finished_at=excluded.finished_at,log_level=excluded.log_level,"
            "log_text=excluded.log_text,log_bytes=excluded.log_bytes,truncated=excluded.truncated,"
            "report_json=excluded.report_json,received_at=excluded.received_at",
            (
                client["id"], command_id, upload_id, str(data.get("run_id", ""))[:64] or None,
                status, source_hostname, str(data.get("phase", ""))[:64] or None,
                str(data.get("started_at", ""))[:64] or None, str(data.get("finished_at", ""))[:64] or now_iso(),
                log_level, log_text, len(encoded_log), bool(data.get("truncated", False)), report_json, now_iso(),
            ),
        )
    return JSONResponse({"status": "stored"})


def own_application(connection: sqlite3.Connection, client: sqlite3.Row, data: dict[str, Any]) -> sqlite3.Row:
    """Return the application an agent names; one of another server does not exist for it."""
    application = applications.load_application(connection, str(data.get("application", "")).strip().lower())
    if not application or application["client_id"] != client["id"]:
        raise HTTPException(404, "Application not found on this server")
    return application


@router.post("/api/agent/applications")
async def agent_application_list(request: Request):
    """Name the applications of the asking server, for a call on the server itself."""
    client = authenticated_agent(request)
    with db() as connection:
        rows = connection.execute(
            applications.APPLICATION_QUERY + "WHERE a.client_id=? ORDER BY a.slug", (client["id"],)
        ).fetchall()
        listed = [{
            "slug": row["slug"], "name": row["name"], "active": bool(row["active"]),
            "schedule": applications.describe_schedule(row),
            "sources": [
                {"kind": item["kind"], "container": item["container"], "value": item["value"]}
                for item in applications.load_sources(connection, row["id"])
            ],
            "last_success_at": connection.execute(
                "SELECT MAX(finished_at) FROM application_runs WHERE application_id=? AND status='success'", (row["id"],)
            ).fetchone()[0],
        } for row in rows]
    return JSONResponse({"applications": listed})


@router.post("/api/agent/applications/trigger")
async def agent_application_trigger(request: Request):
    """Order a backup from the server itself and hand it out at once if nothing stands in its way.

    ``claim`` says that the agent holds its run lock, so nothing of this host
    runs. Otherwise, or with a server backup due, the order stays in the queue
    and the agent's next free poll takes it.
    """
    client = authenticated_agent(request)
    data = await agent_json(request)
    claim = data.get("claim") is True
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        application = own_application(connection, client, data)
        if claim:
            message = "Agent hat den Lauf ohne Abschlussmeldung beendet"
            close_dead_run(connection, client["id"], message)
            applications.close_dead_runs(connection, client["id"], message)
            # A poll that was handed this order has ended without starting it.
            connection.execute(
                "UPDATE application_runs SET status='queued',claimed_at=NULL WHERE client_id=? AND status='claimed'",
                (client["id"],),
            )
        try:
            run_id, _created = applications.request_run(connection, application, "local", via=str(client["slug"]))
        except applications.ApplicationError as exc:
            raise HTTPException(409, str(exc)) from exc
        order = applications.claim_run(connection, client["id"], application["id"]) if claim else None
        if order:
            order["receiver"] = home_side.expected(client, data.get("features"))
        run = connection.execute("SELECT * FROM application_runs WHERE id=?", (run_id,)).fetchone()
        waiting = applications.server_backup_waiting(connection, client["id"])
    audit(request, "application.trigger", str(application["slug"]), f"run={run_id} via=server:{client['slug']}")
    return JSONResponse({
        "run": applications.public_run(run), "application_run": order, "server_backup_waiting": waiting,
    })


@router.post("/api/agent/applications/runs/{run_id}/query")
async def agent_application_query(request: Request, run_id: int):
    """Tell a waiting call on the server how its order is doing."""
    client = authenticated_agent(request)
    with db() as connection:
        run = connection.execute(
            "SELECT * FROM application_runs WHERE id=? AND client_id=?", (run_id, client["id"])
        ).fetchone()
    if not run:
        raise HTTPException(404, "Run not found")
    return JSONResponse({"run": applications.public_run(run)})


# Servers whose agent has RAVEN look at a target right now. That takes a while and holds a thread all the time.
AT_TARGETS: set[int] = set()


@contextmanager
def one_at_a_time(client: sqlite3.Row) -> Iterator[None]:
    if client["id"] in AT_TARGETS:
        raise HTTPException(503, "Eine Anfrage dieses Servers zu einem Ziel läuft noch")
    AT_TARGETS.add(client["id"])
    try:
        yield
    finally:
        AT_TARGETS.discard(client["id"])


def direct_order(client: sqlite3.Row, kind: str, order_id: int, backup_id: str) -> sqlite3.Row:
    """Return whose backup an open order is, for the two requests around a ticket."""
    # A name from the future would count as the newest backup for good; this leaves room for every time zone.
    latest = (datetime.now(timezone.utc) + timedelta(hours=15)).strftime("%Y%m%d%H%M%S")
    if not applications.RUN_RE.fullmatch(backup_id) or backup_id[:14] > latest:
        raise HTTPException(400, "Invalid run id")
    table = "application_runs" if kind == application_inventory.APPLICATION else "backup_commands"
    with db() as connection:
        run = connection.execute(f"SELECT * FROM {table} WHERE id=? AND client_id=?", (order_id, client["id"])).fetchone()
        if not run:
            raise HTTPException(404, "Run not found")
        if run["status"] != "running" or run["run_id"] != backup_id:
            raise HTTPException(409, "Run is not under way with this id")
        owner = run["application_id"] if kind == application_inventory.APPLICATION else client["id"]
        return application_inventory.load_holder(connection, kind, int(owner))


async def grant_ticket(request: Request, kind: str, order_id: int) -> JSONResponse:
    """Let the agent write this run to the main target itself; it goes on with this host if that is refused."""
    client = authenticated_agent(request)
    data = await agent_json(request)
    backup_id = str(data.get("run_id") or "")
    holder = direct_order(client, kind, order_id, backup_id)
    home = data.get("place") == "raven"
    try:
        key = tickets.public_key(str(data.get("public_key", "")))
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    with db() as connection:
        if not holder or not (client["receiver"] != home_side.SHELL if home else applications.direct_target(connection, holder)):
            raise HTTPException(409, "Direktes Schreiben ist für diesen Lauf nicht möglich")
    try:
        with one_at_a_time(client):
            issue = application_inventory.issue_home_ticket if home else application_inventory.issue_ticket
            ticket = await run_in_threadpool(issue, holder, order_id, backup_id, key)
    except (StorageError, OSError) as exc:
        LOG.warning("Kein Zugangsticket für %s: %s", holder["slug"], exc)
        raise HTTPException(503 if home else 409, f"Kein Zugangsticket: {exc}") from exc
    return JSONResponse(ticket)


async def seal_run(request: Request, kind: str, order_id: int) -> JSONResponse:
    """Compare what the agent wrote to a target with its manifest and make the backup count."""
    client = authenticated_agent(request)
    data = await agent_json(request)
    backup_id = str(data.get("run_id") or "")
    holder = direct_order(client, kind, order_id, backup_id)
    try:
        with one_at_a_time(client):
            await run_in_threadpool(
                application_inventory.settle, kind, str(holder["slug"]), backup_id, in_a_hurry=True)
    except application_inventory.Unfinished as exc:
        raise HTTPException(409, f"Das Backup ist am Ziel nicht vollständig: {exc}") from exc
    except (StorageError, OSError) as exc:
        raise HTTPException(503, f"Das Ziel antwortet nicht: {exc}") from exc
    return JSONResponse({"status": "sealed"})


@router.post("/api/agent/applications/runs/{run_id}/ticket")
async def agent_application_ticket(request: Request, run_id: int):
    return await grant_ticket(request, application_inventory.APPLICATION, run_id)


@router.post("/api/agent/applications/runs/{run_id}/seal")
async def agent_application_seal(request: Request, run_id: int):
    return await seal_run(request, application_inventory.APPLICATION, run_id)


@router.post("/api/agent/commands/{command_id}/ticket")
async def agent_command_ticket(request: Request, command_id: int):
    return await grant_ticket(request, application_inventory.SERVER, command_id)


@router.post("/api/agent/commands/{command_id}/seal")
async def agent_command_seal(request: Request, command_id: int):
    return await seal_run(request, application_inventory.SERVER, command_id)


@router.post("/api/agent/applications/runs/{run_id}")
async def agent_application_state(request: Request, run_id: int):
    """Take the progress and the outcome of an application backup.

    Kept apart from /api/agent/status on purpose: that one marks the server
    itself as backed up.
    """
    client = authenticated_agent(request)
    data = await agent_json(request)
    status = str(data.get("status", ""))
    if status not in {"running", "success", "failure"}:
        raise HTTPException(400, "Invalid run status")
    backup_id = str(data.get("run_id") or "") or None
    if backup_id and not applications.RUN_RE.fullmatch(backup_id):
        raise HTTPException(400, "Invalid run id")
    if status == "success" and not backup_id:
        raise HTTPException(400, "A successful run needs its id")
    log_text = redact_agent_log(str(data.get("log_text", "")))
    if len(log_text.encode("utf-8", "replace")) > 524_288:
        raise HTTPException(413, "Agent log too large")
    report = data.get("report", {})
    report_json = json.dumps(report if isinstance(report, dict) else {}, ensure_ascii=False)
    if len(report_json.encode("utf-8", "replace")) > 300_000:
        raise HTTPException(413, "Agent report too large")
    phase = str(data.get("phase") or "")[:64] or None
    message = str(data.get("message") or "")[:2000] or None
    with db() as connection:
        connection.execute("BEGIN IMMEDIATE")
        run = connection.execute(
            "SELECT * FROM application_runs WHERE id=? AND client_id=?", (run_id, client["id"])
        ).fetchone()
        if not run:
            raise HTTPException(404, "Run not found")
        if status == "running":
            if run["status"] not in applications.OPEN_STATES:
                raise HTTPException(409, "Run has already ended")
            if run["run_id"] and backup_id and backup_id != run["run_id"]:
                raise HTTPException(409, "Run has another id")
            connection.execute(
                "UPDATE application_runs SET status='running',started_at=COALESCE(started_at,?),"
                "run_id=COALESCE(?,run_id),phase=?,message=? WHERE id=?",
                (now_iso(), backup_id, phase, message, run_id),
            )
        else:
            connection.execute(
                "UPDATE application_runs SET status=?,started_at=COALESCE(started_at,?),finished_at=?,"
                "run_id=COALESCE(?,run_id),phase=?,message=?,duration_seconds=?,size_bytes=?,log_text=?,"
                "log_truncated=?,report_json=? WHERE id=?",
                (
                    status, now_iso(), now_iso(), backup_id, phase, message,
                    applications.seconds(data.get("duration_seconds")),
                    applications.whole_number(data.get("size_bytes")), log_text,
                    bool(data.get("truncated", False)), report_json, run_id,
                ),
            )
    # Also after a failure: a ticket may still have to be taken back.
    if status != "running":
        applications.APPLICATION_WAKEUP.set()
    return JSONResponse({"status": "accepted"})
