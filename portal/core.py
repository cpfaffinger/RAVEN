"""Configuration, constants, database, time and crypto helpers, and settings access."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import logging
import os
import pwd
import re
import secrets
import sqlite3
import stat as statlib
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from cryptography.fernet import Fernet, InvalidToken

import backup_schedule
from domain_config import resolve_domain_config
from runtime_config import bootstrap_settings, effective_settings, runtime_config


BASE_DIR = Path(__file__).resolve().parent
CONFIG_PATH = Path(os.environ.get("BACKUP_PORTAL_CONFIG", "/etc/backup-portal/config.toml"))
with CONFIG_PATH.open("rb") as handle:
    CONFIG = tomllib.load(handle)
DB_PATH = Path(CONFIG["database"]["path"])
RUNTIME_CONFIG = runtime_config(CONFIG)
HOME_ROOT = Path(CONFIG["paths"].get("home_root", "/home"))
CHECKER_STATE = Path(CONFIG["paths"].get("checker_state", "/var/lib/backup-check/state.json"))
CHECKER_CONFIG_SECTION = CONFIG.get("checker", {})
CHECKER_SCRIPT = Path(CHECKER_CONFIG_SECTION.get("script", "/opt/raven/checker/backup_check.py"))
CHECKER_CONFIG_PATH = Path(CHECKER_CONFIG_SECTION.get("config", "/etc/backup-portal/backup-check.toml"))
DOMAIN_CONFIG = resolve_domain_config(RUNTIME_CONFIG)
PORTAL_FQDN = str(DOMAIN_CONFIG["fqdn"])
PUBLIC_BASE_URL = str(DOMAIN_CONFIG["public_base_url"])
ACME_CONFIG = dict(RUNTIME_CONFIG.get("acme", {}))
ACME_CONFIG["domain"] = PORTAL_FQDN
ACME_CONFIG["cloudflare"] = dict(ACME_CONFIG.get("cloudflare", {}))
ACME_CONFIG["cloudflare"]["zone_name"] = str(DOMAIN_CONFIG["tld"])
ACME_STATE_DIR = Path(ACME_CONFIG.get("state_dir", "/var/lib/backup-portal/acme"))
LEGACY_CLOUDFLARE_CREDENTIALS_PATH = Path(
    str(ACME_CONFIG["cloudflare"].get("credentials_file", "/etc/backup-portal/cloudflare-acme.toml"))
)
USERNAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,23}$")
PORTAL_USER_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{2,31}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}[A-Za-z0-9]$")
PUBLIC_KEY_RE = re.compile(r"^ssh-ed25519 ([A-Za-z0-9+/]+={0,3})(?:\s+.*)?$")
POLICY_TARGET_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")

AGENT_SCRIPT_LOCK = threading.Lock()
AGENT_SCRIPT_CACHE: tuple[tuple[int, int], str, bytes] | None = None

# A manifest holds the agent's whole report; with ten thousand databases about 4 MiB.
MANIFEST_LIMIT = 16 * 1024 * 1024
# The portal answers only after the import, so it does not search a whole history for a name.
MANIFESTS_READ = 10

LOG = logging.getLogger("backup-portal")


def now_ts() -> int:
    return int(time.time())


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def token_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def token_cipher() -> Fernet:
    secret = str(CONFIG["security"].get("session_secret", ""))
    if len(secret) < 32:
        raise RuntimeError("[security].session_secret muss mindestens 32 Zeichen lang sein")
    key = base64.urlsafe_b64encode(hashlib.sha256(secret.encode("utf-8")).digest())
    return Fernet(key)


def encrypt_deployment_token(value: str) -> str:
    return token_cipher().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_deployment_token(value: str) -> str:
    try:
        return token_cipher().decrypt(value.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise RuntimeError("Deployment-Token kann nicht entschluesselt werden") from exc


def open_ssh_directory(account: Any) -> int:
    """Open ~/.ssh of a backup account, creating it if needed, and return its descriptor.

    The home belongs to the account, and whoever holds a source server can log
    in as it. A link placed there must not lead the root portal to another
    file, so nothing below the home is reached through a path.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        home = os.open(account.pw_dir, flags)
        try:
            try:
                os.mkdir(".ssh", 0o700, dir_fd=home)
            except FileExistsError:
                pass
            directory = os.open(".ssh", flags, dir_fd=home)
        finally:
            os.close(home)
    except OSError as exc:
        raise RuntimeError(f"unsicheres SSH-Verzeichnis in {account.pw_dir}: {exc.strerror}") from exc
    try:
        os.fchown(directory, account.pw_uid, account.pw_gid)
        os.fchmod(directory, 0o700)
    except OSError:
        os.close(directory)
        raise
    return directory


def change_authorized_keys(
    account: Any, change: Callable[[list[str]], list[str] | None], name: str = "authorized_keys",
) -> None:
    """Hand the lines of a key file to ``change`` and store what it returns; None or the same lines leave it alone."""
    directory = open_ssh_directory(account)
    try:
        lines: list[str] = []
        try:
            current = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise RuntimeError(f"unsichere {name} in {account.pw_dir}: {exc.strerror}") from exc
        else:
            with os.fdopen(current, encoding="utf-8", errors="surrogateescape") as handle:
                details = os.fstat(handle.fileno())
                if not statlib.S_ISREG(details.st_mode) or details.st_uid != account.pw_uid:
                    raise RuntimeError(f"unsichere {name} in {account.pw_dir}: fremde oder keine Datei")
                lines = handle.read().splitlines()
        changed = change(list(lines))
        if changed is None or changed == lines:
            return
        temporary = f".{name}.{secrets.token_hex(8)}"
        descriptor = os.open(
            temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=directory
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8", errors="surrogateescape") as handle:
                handle.write("".join(f"{line}\n" for line in changed))
                handle.flush()
                os.fchown(handle.fileno(), account.pw_uid, account.pw_gid)
                os.fchmod(handle.fileno(), 0o600)
                os.fsync(handle.fileno())
            os.rename(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
        except BaseException:
            os.unlink(temporary, dir_fd=directory)
            raise
    finally:
        os.close(directory)


def install_authorized_key(account: Any, line: str, marker: str) -> None:
    """Put one key into the account's authorized_keys, replacing the line with the same marker."""
    change_authorized_keys(account, lambda lines: [*(item for item in lines if marker not in item.split()), line])


def json_object(body: bytes) -> dict[str, Any]:
    """Parse a request body that has to be a JSON object; ValueError otherwise.

    Python writes the bytes of a file name that is no UTF-8 as lone surrogates.
    SQLite and every response refuse those, so they become question marks.
    """
    try:
        data = json.loads(body)
        if b"\\ud" in body.lower():
            data = json.loads(json.dumps(data, ensure_ascii=False).encode("utf-8", "replace"))
    except RecursionError as exc:
        raise ValueError("JSON ist zu tief verschachtelt") from exc
    if not isinstance(data, dict):
        raise ValueError("JSON-Objekt erwartet")
    return data


def hash_password(password: str) -> str:
    if len(password) < 12:
        raise ValueError("Passwort muss mindestens 12 Zeichen lang sein")
    salt = secrets.token_bytes(16)
    # 16 MiB keeps hashing deliberately expensive while remaining compatible
    # with OpenSSL builds that enforce the common 32 MiB per-call ceiling.
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def verify_password(password: str, encoded: str) -> bool:
    try:
        kind, n, r, p, salt_b64, digest_b64 = encoded.split("$")
        if kind != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def db() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH, timeout=30)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    return connection


def legacy_cloudflare_credentials() -> dict[str, Any]:
    """Read the former root-only credential file once for SQLite migration."""
    path = LEGACY_CLOUDFLARE_CREDENTIALS_PATH
    try:
        file_stat = path.lstat()
        if (
            not statlib.S_ISREG(file_stat.st_mode)
            or path.is_symlink()
            or file_stat.st_uid != 0
            or statlib.S_IMODE(file_stat.st_mode) & 0o077
            or file_stat.st_size > 64 * 1024
        ):
            return {}
        if path.suffix.lower() == ".toml":
            with path.open("rb") as handle:
                values = tomllib.load(handle).get("cloudflare", {})
            return dict(values) if isinstance(values, dict) else {}
        values: dict[str, str] = {}
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if line and not line.startswith(("#", ";")) and "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        return {"api_token": values.get("dns_cloudflare_api_token", "")}
    except (FileNotFoundError, OSError, UnicodeError, ValueError, tomllib.TOMLDecodeError):
        return {}


def checker_cleanup_configuration() -> dict[str, Any]:
    """Read non-secret cleanup/storage defaults retained in the checker TOML."""
    defaults: dict[str, Any] = {
        "enabled": True,
        "run_hour": 23,
        "snapshot_retention_days": 7,
        "minimum_snapshots_to_keep": 2,
        "incomplete_snapshot_retention_hours": 48,
        "legacy_file_retention_days": 5,
        "minimum_free_percent": 15.0,
    }
    try:
        with CHECKER_CONFIG_PATH.open("rb") as handle:
            checker_config = tomllib.load(handle)
        cleanup = checker_config.get("cleanup", {})
        storage = checker_config.get("storage", {})
        if isinstance(cleanup, dict):
            for key in (
                "enabled", "run_hour", "snapshot_retention_days", "minimum_snapshots_to_keep",
                "incomplete_snapshot_retention_hours", "legacy_file_retention_days",
            ):
                if key in cleanup:
                    defaults[key] = cleanup[key]
        if isinstance(storage, dict) and "minimum_free_percent" in storage:
            defaults["minimum_free_percent"] = storage["minimum_free_percent"]
    except (FileNotFoundError, OSError, ValueError, tomllib.TOMLDecodeError):
        pass
    defaults["snapshot_retention_days"] = max(1, min(3650, int(defaults["snapshot_retention_days"])))
    defaults["minimum_snapshots_to_keep"] = max(1, min(100, int(defaults["minimum_snapshots_to_keep"])))
    defaults["run_hour"] = max(0, min(23, int(defaults["run_hour"])))
    defaults["minimum_free_percent"] = max(0.0, min(100.0, float(defaults["minimum_free_percent"])))
    return defaults


def migrate_policy_schedule(
    connection: sqlite3.Connection,
    policy_columns: set[str],
    client_columns: set[str],
    portal_defaults: dict[str, Any],
) -> None:
    """Move the backup schedule from the individual client onto its policy.

    Historically every client carried its own hour and minute and the interval
    was hard-wired to one calendar day. The schedule now lives on the policy so
    it can be changed centrally and picked up by every agent on its next poll.
    """
    if "schedule_hour" in policy_columns:
        return
    settings = connection.execute("SELECT * FROM portal_settings WHERE id=1").fetchone()
    default_hour = int(settings["default_schedule_hour"] if settings else portal_defaults["default_schedule_hour"])
    default_minute = int(settings["default_schedule_minute"] if settings else portal_defaults["default_schedule_minute"])
    connection.execute(
        f"ALTER TABLE backup_policies ADD COLUMN schedule_hour INTEGER NOT NULL DEFAULT {default_hour}"
    )
    connection.execute(
        f"ALTER TABLE backup_policies ADD COLUMN schedule_minute INTEGER NOT NULL DEFAULT {default_minute}"
    )
    connection.execute(
        "ALTER TABLE backup_policies ADD COLUMN interval_hours INTEGER NOT NULL DEFAULT "
        f"{backup_schedule.DEFAULT_INTERVAL_HOURS}"
    )
    if not {"schedule_hour", "schedule_minute"} <= client_columns:
        return
    # Clients of one policy shared a time in practice; adopt the most common one.
    for policy in connection.execute("SELECT id FROM backup_policies").fetchall():
        legacy = connection.execute(
            "SELECT schedule_hour,schedule_minute FROM clients WHERE policy_id=? "
            "GROUP BY schedule_hour,schedule_minute ORDER BY COUNT(*) DESC,schedule_hour,schedule_minute LIMIT 1",
            (policy["id"],),
        ).fetchone()
        if not legacy:
            continue
        connection.execute(
            "UPDATE backup_policies SET schedule_hour=?,schedule_minute=? WHERE id=?",
            (int(legacy["schedule_hour"]), int(legacy["schedule_minute"]), policy["id"]),
        )
    drop_legacy_client_columns(connection, "schedule_hour", "schedule_minute")


def drop_legacy_client_columns(connection: sqlite3.Connection, *columns: str) -> None:
    for column in columns:
        try:
            connection.execute(f"ALTER TABLE clients DROP COLUMN {column}")
        except sqlite3.OperationalError:
            LOG.warning("Historische Spalte clients.%s konnte nicht entfernt werden", column)


def migrate_policy_notifications(
    connection: sqlite3.Connection, policy_columns: set[str], client_columns: set[str]
) -> None:
    """Move the mail events from the individual client onto its policy.

    Which events deserve a mail is a property of how a group of servers is
    supervised, so it belongs next to the schedule on the policy.
    """
    if "mail_on_success" in policy_columns:
        return
    connection.execute("ALTER TABLE backup_policies ADD COLUMN mail_on_success INTEGER NOT NULL DEFAULT 1")
    connection.execute("ALTER TABLE backup_policies ADD COLUMN mail_on_failure INTEGER NOT NULL DEFAULT 1")
    connection.execute("ALTER TABLE backup_policies ADD COLUMN mail_on_skipped INTEGER NOT NULL DEFAULT 0")
    if not {"mail_on_success", "mail_on_failure"} <= client_columns:
        return
    for policy in connection.execute("SELECT id FROM backup_policies").fetchall():
        legacy = connection.execute(
            "SELECT mail_on_success,mail_on_failure FROM clients WHERE policy_id=? "
            "GROUP BY mail_on_success,mail_on_failure ORDER BY COUNT(*) DESC,mail_on_success DESC,mail_on_failure DESC "
            "LIMIT 1",
            (policy["id"],),
        ).fetchone()
        if not legacy:
            continue
        connection.execute(
            "UPDATE backup_policies SET mail_on_success=?,mail_on_failure=? WHERE id=?",
            (int(legacy["mail_on_success"]), int(legacy["mail_on_failure"]), policy["id"]),
        )
    drop_legacy_client_columns(connection, "mail_on_success", "mail_on_failure")


def backups_from_clients(connection: sqlite3.Connection, client_columns: set[str], default_policy_id: int) -> None:
    """Give every server the backup that used to be part of it, and take it from the server.

    Each keeps its policy and its main target. Both happen or neither: the
    columns go in the transaction the entries are written in.
    """
    if "policy_id" not in client_columns:
        return
    override, error = (
        name if name in client_columns else default
        for name, default in (("target_override", "NULL"), ("retention_error", "''"))
    )
    connection.execute(
        "INSERT OR IGNORE INTO server_backups(client_id,policy_id,target_override,retention_error,created_at,updated_at) "
        f"SELECT id,COALESCE(policy_id,?),{override},{error},created_at,? FROM clients",
        (default_policy_id, now_iso()),
    )
    for column in ("policy_id", "target_override", "retention_error"):
        if column in client_columns:
            connection.execute(f"ALTER TABLE clients DROP COLUMN {column}")


def drop_unused_contabo_tables(connection: sqlite3.Connection) -> None:
    """Replace the Contabo-only tables of build 47, which were never filled.

    Refusing to start keeps the data of an installation where they were.
    """
    columns = {row[1] for row in connection.execute("PRAGMA table_info(snapshot_targets)")}
    if not columns or "account_id" in columns:
        return
    tables = ("snapshot_runs", "snapshot_targets", "contabo_settings")
    if any(connection.execute(f"SELECT 1 FROM {table}").fetchone() for table in tables):
        raise RuntimeError("Die Snapshot-Tabellen von Build 47 enthalten Daten und werden nicht ersetzt")
    for table in tables:
        connection.execute(f"DROP TABLE {table}")


def rename_backups(connection: sqlite3.Connection) -> None:
    """Turn the inventory of the applications into the one for all backups, before the schema is applied."""
    if not connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='application_backups'").fetchone():
        return
    connection.execute("DROP INDEX IF EXISTS idx_application_backups_place")
    # The new name comes last: a start that is cut short before finds the former table and goes on.
    if "kind" not in {row[1] for row in connection.execute("PRAGMA table_info(application_backups)")}:
        connection.execute("ALTER TABLE application_backups ADD COLUMN kind TEXT NOT NULL DEFAULT 'application'")
    connection.execute("ALTER TABLE application_backups RENAME TO backups")


def tickets_for_this_host(connection: sqlite3.Connection) -> None:
    """Let a ticket do without a storage target, which the first release with tickets did not allow.

    SQLite cannot change a column, so the table is made anew with what it holds, all of it or nothing.
    """
    if not any(row[1] == "target_id" and row[3] for row in connection.execute("PRAGMA table_info(storage_tickets)")):
        return
    made = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='storage_tickets'").fetchone()[0]
    connection.execute("SAVEPOINT tickets_for_this_host")
    connection.execute(made.replace("storage_tickets", "storage_tickets_new", 1).replace(
        "target_id INTEGER NOT NULL", "target_id INTEGER", 1))
    connection.execute("INSERT INTO storage_tickets_new SELECT * FROM storage_tickets")
    connection.execute("DROP TABLE storage_tickets")
    connection.execute("ALTER TABLE storage_tickets_new RENAME TO storage_tickets")
    connection.execute("CREATE INDEX idx_storage_tickets_run ON storage_tickets(kind,slug,run_id)")
    connection.execute("RELEASE tickets_for_this_host")


def mirrors_to_copies(connection: sqlite3.Connection) -> None:
    """Turn the mirrors of former releases into copies of every server policy, with their schedule and history."""
    columns = {row[1] for row in connection.execute("PRAGMA table_info(mirror_targets)")}
    for column in (
        "strategy TEXT NOT NULL DEFAULT 'full'", "quota_bytes INTEGER", "used_bytes INTEGER", "used_checked_at TEXT",
        "storage_target_id INTEGER",
    ):
        if column.split()[0] not in columns:
            connection.execute(f"ALTER TABLE mirror_targets ADD COLUMN {column}")
    adopt_mirror_targets(connection)
    policies = [row["id"] for row in connection.execute("SELECT id FROM backup_policies ORDER BY id").fetchall()]
    for mirror in connection.execute("SELECT * FROM mirror_targets ORDER BY id").fetchall():
        target_id, days = mirror["storage_target_id"], int(mirror["retention_days"])
        if not mirror["enabled"]:
            if connection.execute(
                "SELECT 1 FROM mirror_targets WHERE storage_target_id=? AND enabled=1", (target_id,)
            ).fetchone():
                LOG.warning("Pausierter Spiegel %s entfaellt, ein anderer nutzt dasselbe Ziel", mirror["name"])
                continue
            if connection.execute(
                "SELECT 1 FROM application_policies WHERE target_id=? UNION ALL SELECT 1 FROM application_policy_copies "
                "WHERE target_id=? UNION ALL SELECT 1 FROM applications WHERE target_override=?", (target_id,) * 3,
            ).fetchone():
                # Pausing the target would stop the applications too.
                LOG.warning("Pausierter Spiegel %s entfaellt, weil Applikationen sein Ziel nutzen", mirror["name"])
                continue
            connection.execute("UPDATE storage_targets SET paused=1 WHERE id=?", (target_id,))
        # A rule that protects the runs at the target, or not deleting at all, was how a mirror kept more than this host.
        protected = re.search(r"--filter=['\"]?(P|protect)\s", mirror["rsync_options"]) \
            or not re.search(r"(?:^|\s)--del(?:ete(?:-[a-z]+)?)?(?:\s|$)", mirror["rsync_options"])
        keep = "latest" if mirror["strategy"] == "latest" else "days" if days or protected else "same"
        last_success = connection.execute(
            "SELECT MAX(finished_at) FROM mirror_runs WHERE target_id=? AND status='success'", (mirror["id"],)).fetchone()[0]
        connection.executemany(
            "INSERT OR IGNORE INTO backup_policy_copies(policy_id,target_id,every_hours,keep,keep_days,keep_minimum,"
            "next_run_at,last_status,last_run_at,last_success_at,last_message) VALUES(?,?,?,?,?,1,?,?,?,?,?)",
            [(policy_id, target_id, mirror["interval_hours"], keep, days or (3650 if protected else 30),
              mirror["next_run_at"], mirror["last_status"], mirror["last_run_at"], last_success, mirror["last_message"])
             for policy_id in policies],
        )
        LOG.info("Spiegel %s ist jetzt eine Kopie in %d Policies", mirror["name"], len(policies))
    connection.execute(
        "INSERT INTO storage_jobs(id,target_id,mode,status,requested_by,requested_at,started_at,finished_at,exit_code,"
        "transferred_bytes,summary,output) SELECT r.id,t.storage_target_id,r.mode,"
        "CASE WHEN r.status IN ('queued','running') THEN 'interrupted' ELSE r.status END,r.requested_by,r.requested_at,"
        "r.started_at,r.finished_at,r.exit_code,r.transferred_bytes,r.summary,r.output "
        "FROM mirror_runs r JOIN mirror_targets t ON t.id=r.target_id ORDER BY r.id"
    )
    connection.execute("DROP TABLE mirror_runs")
    connection.execute("DROP TABLE mirror_targets")


def adopt_mirror_targets(connection: sqlite3.Connection) -> None:
    """Give every mirror of a former release a storage target with the connection it had."""
    mirrors = connection.execute("SELECT * FROM mirror_targets WHERE storage_target_id IS NULL ORDER BY id").fetchall()
    if not mirrors:
        return
    places: dict[tuple[str, ...], int] = {}
    names = set()
    for row in connection.execute("SELECT id,name,adapter,values_ciphertext FROM storage_targets").fetchall():
        names.add(row["name"])
        try:
            values = json.loads(decrypt_deployment_token(row["values_ciphertext"]))
        except (RuntimeError, ValueError):
            continue
        # A mirror needs its key, so a target with a password is no substitute for its connection.
        if row["adapter"] == "sftp" and values.get("login") == "key":
            places[tuple(values[key] for key in ("host", "port", "username", "path"))] = row["id"]
    for mirror in mirrors:
        place = (mirror["host"], str(mirror["ssh_port"]), mirror["username"], mirror["remote_path"])
        found = re.search(r"(?:^|\s)--bwlimit=(\d+)M(?:\s|$)", mirror["rsync_options"])
        limit = int(found.group(1)) if found else None
        if place not in places:
            try:
                key = decrypt_deployment_token(mirror["private_key_ciphertext"]) if mirror["private_key_ciphertext"] else ""
            except RuntimeError:
                LOG.error("Schluessel des Spiegels %s ist nicht lesbar und muss neu hinterlegt werden", mirror["name"])
                key = ""
            name, number = mirror["name"], 1
            while name in names:
                name = f"{mirror['name']} (Spiegel{f' {number}' if number > 1 else ''})"
                number += 1
            names.add(name)
            places[place] = connection.execute(
                "INSERT INTO storage_targets(name,adapter,values_ciphertext,pin,bandwidth_mbytes,quota_bytes,used_bytes,"
                "used_checked_at,total_bytes,free_bytes,space_checked_at,created_at,updated_at) "
                "VALUES(?,'sftp',?,?,?,?,?,?,?,?,?,?,?)",
                (
                    name, encrypt_deployment_token(json.dumps({
                        "host": place[0], "port": place[1], "username": place[2], "path": place[3],
                        "login": "key", "private_key": key,
                    })),
                    mirror["host_key"], limit,
                    *(mirror[column] for column in (
                        "quota_bytes", "used_bytes", "used_checked_at", "total_bytes", "free_bytes", "space_checked_at")),
                    now_iso(), now_iso(),
                ),
            ).lastrowid
        else:
            # The box still bears no more than it did as a mirror.
            connection.execute(
                "UPDATE storage_targets SET bandwidth_mbytes=COALESCE(bandwidth_mbytes,?),"
                "quota_bytes=COALESCE(quota_bytes,?) WHERE id=?", (limit, mirror["quota_bytes"], places[place]),
            )
        connection.execute("UPDATE mirror_targets SET storage_target_id=? WHERE id=?", (places[place], mirror["id"]))
        LOG.info("Spiegel %s nutzt jetzt ein zentrales Speicherziel", mirror["name"])


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with db() as connection:
        connection.execute("PRAGMA journal_mode=WAL")
        drop_unused_contabo_tables(connection)
        rename_backups(connection)
        tables_before = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
              id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL,
              password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','viewer')),
              email TEXT NOT NULL DEFAULT '', receive_notifications INTEGER NOT NULL DEFAULT 0,
              active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
              token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
              csrf_token TEXT NOT NULL, expires_at INTEGER NOT NULL, ip TEXT, user_agent TEXT, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS clients (
              id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, username TEXT UNIQUE NOT NULL,
              source_hostname TEXT, home_path TEXT NOT NULL,
              run_initial_backup INTEGER NOT NULL DEFAULT 0,
              -- How its agent gets in here: 'shell' (permanent key), 'trying' (tickets, key still there), 'only' (tickets).
              receiver TEXT NOT NULL DEFAULT 'shell', receiver_since TEXT, shell_key TEXT NOT NULL DEFAULT '',
              imported INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1,
              agent_token_hash TEXT,
              agent_log_level TEXT NOT NULL DEFAULT 'INFO',
              agent_log_local INTEGER NOT NULL DEFAULT 1,
              agent_log_portal INTEGER NOT NULL DEFAULT 1,
              agent_log_traceback INTEGER NOT NULL DEFAULT 1,
              agent_log_max_bytes INTEGER NOT NULL DEFAULT 262144,
              agent_config_version INTEGER NOT NULL DEFAULT 1,
              agent_config_updated_at TEXT,
              mariadb_available INTEGER NOT NULL DEFAULT 0,
              agent_script_sha256 TEXT NOT NULL DEFAULT '',
              storage_bytes INTEGER,
              storage_checked_at TEXT,
              storage_error TEXT NOT NULL DEFAULT '',
              last_event TEXT, last_event_at TEXT, last_success_at TEXT,
              last_poll_at TEXT, last_payload TEXT,
              created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS deployment_tokens (
              token_hash TEXT PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
              token_ciphertext TEXT, expires_at INTEGER NOT NULL, used_at TEXT,
              rotate_ssh_key INTEGER NOT NULL DEFAULT 0,
              created_by INTEGER REFERENCES users(id), created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS status_events (
              id INTEGER PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
              event TEXT NOT NULL, run_id TEXT, payload TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS backup_policies (
              id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT NOT NULL DEFAULT '',
              mariadb_enabled INTEGER NOT NULL DEFAULT 1,
              mariadb_databases_enabled INTEGER NOT NULL DEFAULT 1,
              mariadb_users_enabled INTEGER NOT NULL DEFAULT 1,
              schedule_hour INTEGER NOT NULL DEFAULT 2,
              schedule_minute INTEGER NOT NULL DEFAULT 0,
              interval_hours INTEGER NOT NULL DEFAULT 24,
              start_offset_minutes INTEGER NOT NULL DEFAULT 0,
              mail_on_success INTEGER NOT NULL DEFAULT 1,
              mail_on_failure INTEGER NOT NULL DEFAULT 1,
              mail_on_skipped INTEGER NOT NULL DEFAULT 0,
              cleanup_enabled INTEGER NOT NULL DEFAULT 1,
              retention_days INTEGER NOT NULL DEFAULT 7,
              minimum_snapshots_to_keep INTEGER NOT NULL DEFAULT 2,
              -- Where the backups of its servers stay; none means this host. The agent writes there itself if it can.
              target_id INTEGER REFERENCES storage_targets(id), direct INTEGER NOT NULL DEFAULT 1,
              active INTEGER NOT NULL DEFAULT 1,
              is_default INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            -- The backup of a whole server. A server without one is complete, and none has two.
            CREATE TABLE IF NOT EXISTS server_backups (
              client_id INTEGER PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
              policy_id INTEGER NOT NULL REFERENCES backup_policies(id),
              active INTEGER NOT NULL DEFAULT 1,
              -- The main target of this server alone: none follows the policy, 0 is this host.
              target_override INTEGER, retention_error TEXT NOT NULL DEFAULT '',
              -- From when on a missing backup counts; empty for those from before this table.
              since TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS policy_paths (
              id INTEGER PRIMARY KEY, policy_id INTEGER NOT NULL REFERENCES backup_policies(id) ON DELETE CASCADE,
              source_path TEXT NOT NULL, target_name TEXT NOT NULL,
              mode TEXT NOT NULL CHECK(mode IN ('sync','snapshot','tar')), sort_order INTEGER NOT NULL DEFAULT 0,
              UNIQUE(policy_id,source_path), UNIQUE(policy_id,target_name)
            );
            CREATE TABLE IF NOT EXISTS policy_exclusions (
              id INTEGER PRIMARY KEY, policy_id INTEGER NOT NULL REFERENCES backup_policies(id) ON DELETE CASCADE,
              pattern TEXT NOT NULL, sort_order INTEGER NOT NULL DEFAULT 0,
              UNIQUE(policy_id,pattern)
            );
            CREATE TABLE IF NOT EXISTS backup_commands (
              id INTEGER PRIMARY KEY, client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
              kind TEXT NOT NULL DEFAULT 'backup', reason TEXT NOT NULL, status TEXT NOT NULL,
              force INTEGER NOT NULL DEFAULT 0, due_at TEXT,
              schedule_key TEXT UNIQUE, requested_by INTEGER REFERENCES users(id), requested_at TEXT NOT NULL,
              policy_snapshot TEXT, claimed_at TEXT, started_at TEXT, finished_at TEXT, run_id TEXT, message TEXT
            );
            CREATE TABLE IF NOT EXISTS backup_run_logs (
              id INTEGER PRIMARY KEY,
              client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
              command_id INTEGER REFERENCES backup_commands(id) ON DELETE SET NULL,
              upload_id TEXT NOT NULL,
              run_id TEXT,
              status TEXT NOT NULL CHECK(status IN ('success','failure','test')),
              source_hostname TEXT NOT NULL,
              phase TEXT,
              started_at TEXT,
              finished_at TEXT NOT NULL,
              log_level TEXT NOT NULL,
              log_text TEXT NOT NULL,
              log_bytes INTEGER NOT NULL,
              truncated INTEGER NOT NULL DEFAULT 0,
              report_json TEXT NOT NULL DEFAULT '{}',
              received_at TEXT NOT NULL,
              UNIQUE(client_id,upload_id)
            );
            CREATE TABLE IF NOT EXISTS audit_log (
              id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL, target TEXT,
              details TEXT, ip TEXT, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checker_settings (
              id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 1,
              interval_minutes INTEGER NOT NULL DEFAULT 60, next_run_at TEXT NOT NULL,
              mail_on_problem INTEGER NOT NULL DEFAULT 1,
              mail_on_recovery INTEGER NOT NULL DEFAULT 1,
              mail_on_clean_run INTEGER NOT NULL DEFAULT 0,
              alarm_on_unchanged INTEGER NOT NULL DEFAULT 0,
              reminder_hours INTEGER NOT NULL DEFAULT 24,
              updated_by INTEGER REFERENCES users(id), updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS smtp_settings (
              id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL DEFAULT 1,
              host TEXT NOT NULL, port INTEGER NOT NULL,
              username TEXT NOT NULL DEFAULT '', password_ciphertext TEXT NOT NULL DEFAULT '',
              from_address TEXT NOT NULL, recipients_json TEXT NOT NULL,
              timeout_seconds INTEGER NOT NULL DEFAULT 20,
              updated_by INTEGER REFERENCES users(id), updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS acme_settings (
              id INTEGER PRIMARY KEY CHECK(id=1),
              cloudflare_token_ciphertext TEXT NOT NULL DEFAULT '',
              cloudflare_zone_id TEXT NOT NULL DEFAULT '',
              cloudflare_ttl INTEGER NOT NULL DEFAULT 60,
              updated_by INTEGER REFERENCES users(id), updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS portal_settings (
              id INTEGER PRIMARY KEY CHECK(id=1),
              domain_tld TEXT NOT NULL, domain_subdomain TEXT NOT NULL DEFAULT '',
              pending_domain_tld TEXT NOT NULL DEFAULT '',
              pending_domain_subdomain TEXT NOT NULL DEFAULT '',
              domain_change_pending INTEGER NOT NULL DEFAULT 0,
              username_prefix TEXT NOT NULL, backup_ssh_port INTEGER NOT NULL,
              remote_hostname TEXT NOT NULL, deployment_token_minutes INTEGER NOT NULL,
              default_schedule_hour INTEGER NOT NULL, default_schedule_minute INTEGER NOT NULL,
              default_interval_hours INTEGER NOT NULL DEFAULT 24,
              min_remote_free_bytes INTEGER NOT NULL,
              database_split_threshold_bytes INTEGER NOT NULL,
              updated_by INTEGER REFERENCES users(id), updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshot_accounts (
              id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, provider TEXT NOT NULL,
              values_ciphertext TEXT NOT NULL,
              instances_json TEXT NOT NULL DEFAULT '[]', instances_checked_at TEXT,
              updated_by INTEGER REFERENCES users(id),
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snapshot_targets (
              id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
              account_id INTEGER NOT NULL REFERENCES snapshot_accounts(id),
              instance_ref TEXT NOT NULL, instance_label TEXT NOT NULL DEFAULT '',
              schedule_hour INTEGER NOT NULL DEFAULT 5, schedule_minute INTEGER NOT NULL DEFAULT 0,
              enabled INTEGER NOT NULL DEFAULT 1,
              next_run_at TEXT,
              last_status TEXT, last_run_at TEXT, last_message TEXT,
              updated_by INTEGER REFERENCES users(id),
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
              UNIQUE(account_id,instance_ref)
            );
            CREATE TABLE IF NOT EXISTS snapshot_runs (
              id INTEGER PRIMARY KEY,
              target_id INTEGER NOT NULL REFERENCES snapshot_targets(id) ON DELETE CASCADE,
              mode TEXT NOT NULL CHECK(mode IN ('scheduled','manual')),
              status TEXT NOT NULL CHECK(status IN ('queued','running','success','failure','interrupted')),
              requested_by INTEGER REFERENCES users(id), requested_at TEXT NOT NULL,
              started_at TEXT, finished_at TEXT, summary TEXT, output TEXT
            );
            CREATE TABLE IF NOT EXISTS cloudflare_test_runs (
              id INTEGER PRIMARY KEY,
              status TEXT NOT NULL CHECK(status IN ('success','failure')),
              requested_by INTEGER REFERENCES users(id), tested_at TEXT NOT NULL,
              duration_ms INTEGER NOT NULL, message TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS checker_runs (
              id INTEGER PRIMARY KEY, mode TEXT NOT NULL CHECK(mode IN ('normal','force','dry_run','smtp_check','smtp_test')),
              status TEXT NOT NULL CHECK(status IN ('queued','running','success','problems','error','interrupted')),
              requested_by INTEGER REFERENCES users(id), requested_at TEXT NOT NULL,
              started_at TEXT, finished_at TEXT, exit_code INTEGER, summary TEXT, output TEXT
            );
            CREATE TABLE IF NOT EXISTS policy_cleanup_runs (
              id INTEGER PRIMARY KEY,
              policy_id INTEGER REFERENCES backup_policies(id) ON DELETE SET NULL,
              policy_name TEXT NOT NULL,
              dry_run INTEGER NOT NULL DEFAULT 0,
              status TEXT NOT NULL CHECK(status IN ('queued','running','success','error','interrupted')),
              requested_by INTEGER REFERENCES users(id), requested_at TEXT NOT NULL,
              started_at TEXT, finished_at TEXT, exit_code INTEGER,
              reclaimed_bytes INTEGER, summary TEXT, output TEXT
            );
            CREATE TABLE IF NOT EXISTS storage_targets (
              id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
              -- The adapter defines what the values mean; they are encrypted as a whole.
              adapter TEXT NOT NULL, values_ciphertext TEXT NOT NULL, pin TEXT NOT NULL DEFAULT '',
              bandwidth_mbytes INTEGER,
              reindex_hours INTEGER NOT NULL DEFAULT 24, reindex_requested INTEGER NOT NULL DEFAULT 0,
              last_index_at TEXT, last_index_status TEXT NOT NULL DEFAULT '',
              last_index_message TEXT NOT NULL DEFAULT '',
              -- What lies in the folder of the target, what RAVEN may fill, and the disk behind it if it tells.
              used_bytes INTEGER, used_checked_at TEXT, quota_bytes INTEGER,
              total_bytes INTEGER, free_bytes INTEGER, space_checked_at TEXT,
              -- How the adapter copies to this server, as far as there is a choice.
              transfer_method TEXT NOT NULL DEFAULT '',
              -- 0: application backups may still lie where former releases put them, see application_inventory.
              app_layout INTEGER NOT NULL DEFAULT 1,
              -- Holds every copy that goes there, for instance while backups are brought back from it.
              paused INTEGER NOT NULL DEFAULT 0,
              -- Whether an agent may write there itself ('ok', 'no' or not tried yet), and why not; see tickets.
              direct_status TEXT NOT NULL DEFAULT '', direct_note TEXT NOT NULL DEFAULT '', direct_checked_at TEXT,
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            -- The targets the servers of a policy get a copy at, see copies.
            CREATE TABLE IF NOT EXISTS backup_policy_copies (
              -- Never used twice: a job that is still running names its copies by it.
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              policy_id INTEGER NOT NULL REFERENCES backup_policies(id) ON DELETE CASCADE,
              target_id INTEGER NOT NULL REFERENCES storage_targets(id),
              -- 0: after every backup.
              every_hours INTEGER NOT NULL DEFAULT 24,
              keep TEXT NOT NULL DEFAULT 'latest' CHECK(keep IN ('latest','same','days')),
              keep_days INTEGER NOT NULL DEFAULT 30, keep_minimum INTEGER NOT NULL DEFAULT 2,
              next_run_at TEXT, last_status TEXT, last_run_at TEXT, last_success_at TEXT, last_message TEXT,
              UNIQUE(policy_id,target_id)
            );
            -- What the worker of the copies did at a target.
            CREATE TABLE IF NOT EXISTS storage_jobs (
              id INTEGER PRIMARY KEY,
              target_id INTEGER NOT NULL REFERENCES storage_targets(id) ON DELETE CASCADE,
              kind TEXT NOT NULL DEFAULT 'copy' CHECK(kind IN ('copy','remove')),
              account TEXT NOT NULL DEFAULT '', copy_ids TEXT NOT NULL DEFAULT '[]',
              mode TEXT NOT NULL CHECK(mode IN ('scheduled','manual')),
              status TEXT NOT NULL CHECK(status IN ('queued','running','success','failure','interrupted')),
              requested_by INTEGER REFERENCES users(id), requested_at TEXT NOT NULL,
              started_at TEXT, finished_at TEXT, exit_code INTEGER,
              transferred_bytes INTEGER, summary TEXT, output TEXT
            );
            -- Every backup RAVEN knows of and where it lies; no target means this host.
            CREATE TABLE IF NOT EXISTS backups (
              id INTEGER PRIMARY KEY,
              -- The slug is that of the application, or the account of the server.
              kind TEXT NOT NULL DEFAULT 'application', slug TEXT NOT NULL, run_id TEXT NOT NULL,
              target_id INTEGER REFERENCES storage_targets(id) ON DELETE CASCADE,
              state TEXT NOT NULL CHECK(state IN ('stored','incomplete','missing','deleting')),
              completed_at TEXT, size_bytes INTEGER, file_count INTEGER,
              first_seen_at TEXT NOT NULL, seen_at TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
              transfer_status TEXT NOT NULL DEFAULT '', transfer_at TEXT, transfer_error TEXT NOT NULL DEFAULT ''
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_backups_place
              ON backups(kind,slug,run_id,COALESCE(target_id,0));
            CREATE TABLE IF NOT EXISTS application_policies (
              id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT NOT NULL DEFAULT '',
              schedule_mode TEXT NOT NULL CHECK(schedule_mode IN ('times','interval','manual')),
              schedule_times TEXT NOT NULL DEFAULT '',
              schedule_hour INTEGER NOT NULL DEFAULT 0, schedule_minute INTEGER NOT NULL DEFAULT 0,
              interval_hours INTEGER NOT NULL DEFAULT 12,
              schedule_since TEXT NOT NULL,
              cleanup_enabled INTEGER NOT NULL DEFAULT 1,
              retention_days INTEGER NOT NULL DEFAULT 7,
              minimum_backups_to_keep INTEGER NOT NULL DEFAULT 3,
              mail_on_success INTEGER NOT NULL DEFAULT 0, mail_on_failure INTEGER NOT NULL DEFAULT 1,
              target_id INTEGER REFERENCES storage_targets(id),
              -- The agent writes to the main target itself if it can.
              direct INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            -- Further targets that get a copy of what lies at the main place of a policy.
            CREATE TABLE IF NOT EXISTS application_policy_copies (
              policy_id INTEGER NOT NULL REFERENCES application_policies(id) ON DELETE CASCADE,
              target_id INTEGER NOT NULL REFERENCES storage_targets(id),
              every_hours INTEGER NOT NULL DEFAULT 0,
              keep TEXT NOT NULL DEFAULT 'same' CHECK(keep IN ('latest','same','days')),
              keep_days INTEGER NOT NULL DEFAULT 30, keep_minimum INTEGER NOT NULL DEFAULT 2,
              PRIMARY KEY(policy_id,target_id)
            );
            CREATE TABLE IF NOT EXISTS applications (
              id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
              description TEXT NOT NULL DEFAULT '',
              client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
              policy_id INTEGER NOT NULL REFERENCES application_policies(id),
              active INTEGER NOT NULL DEFAULT 1,
              schedule_since TEXT NOT NULL,
              retention_days INTEGER, minimum_backups_to_keep INTEGER,
              -- NULL: the target of the policy, 0: keep it on this host, otherwise a target of its own.
              target_override INTEGER,
              storage_error TEXT NOT NULL DEFAULT '',
              created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS application_sources (
              id INTEGER PRIMARY KEY,
              application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
              kind TEXT NOT NULL CHECK(kind IN ('mariadb','postgresql','path','volume','container','exclude')),
              container TEXT NOT NULL DEFAULT '', value TEXT NOT NULL,
              UNIQUE(application_id,kind,container,value)
            );
            CREATE TABLE IF NOT EXISTS application_runs (
              id INTEGER PRIMARY KEY,
              application_id INTEGER NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
              client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
              reason TEXT NOT NULL CHECK(reason IN ('schedule','manual','api','local')),
              status TEXT NOT NULL CHECK(status IN ('queued','claimed','running','success','failure')),
              due_at TEXT, schedule_key TEXT UNIQUE,
              requested_by INTEGER REFERENCES users(id), requested_via TEXT NOT NULL DEFAULT '',
              requested_at TEXT NOT NULL, claimed_at TEXT, started_at TEXT, finished_at TEXT,
              run_id TEXT, phase TEXT, message TEXT,
              duration_seconds REAL, size_bytes INTEGER,
              log_text TEXT NOT NULL DEFAULT '', log_truncated INTEGER NOT NULL DEFAULT 0,
              report_json TEXT NOT NULL DEFAULT '{}'
            );
            -- The keys agents got to write one run to a storage target; RAVEN never has the private half.
            CREATE TABLE IF NOT EXISTS storage_tickets (
              id TEXT PRIMARY KEY,
              -- NULL: this host itself.
              target_id INTEGER REFERENCES storage_targets(id) ON DELETE CASCADE,
              client_id INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
              application_run_id INTEGER REFERENCES application_runs(id) ON DELETE SET NULL,
              command_id INTEGER REFERENCES backup_commands(id) ON DELETE SET NULL,
              kind TEXT NOT NULL, slug TEXT NOT NULL, run_id TEXT NOT NULL, path TEXT NOT NULL,
              fingerprint TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
              -- 'sealed': the backup counts, 'incomplete': something is missing, 'unused': nothing arrived.
              closed_at TEXT, outcome TEXT NOT NULL DEFAULT '', message TEXT NOT NULL DEFAULT '',
              -- When the agent finished the backup; RAVEN may sign it off much later.
              completed_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_storage_tickets_run ON storage_tickets(kind,slug,run_id);
            CREATE TABLE IF NOT EXISTS api_tokens (
              id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, token_hash TEXT UNIQUE NOT NULL,
              application_id INTEGER REFERENCES applications(id) ON DELETE CASCADE,
              created_by INTEGER REFERENCES users(id), created_at TEXT NOT NULL, last_used_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_application_runs_app ON application_runs(application_id,id DESC);
            CREATE INDEX IF NOT EXISTS idx_application_runs_client ON application_runs(client_id,status,id);
            CREATE INDEX IF NOT EXISTS idx_status_client_time ON status_events(client_id, id DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(id DESC);
            CREATE INDEX IF NOT EXISTS idx_commands_client_status ON backup_commands(client_id,status,id);
            CREATE INDEX IF NOT EXISTS idx_run_logs_client_time ON backup_run_logs(client_id,id DESC);
            CREATE INDEX IF NOT EXISTS idx_checker_runs_status ON checker_runs(status,id);
            CREATE INDEX IF NOT EXISTS idx_policy_cleanup_runs_status ON policy_cleanup_runs(status,id);
            CREATE INDEX IF NOT EXISTS idx_policy_cleanup_runs_policy ON policy_cleanup_runs(policy_id,id DESC);
            CREATE INDEX IF NOT EXISTS idx_storage_jobs_target ON storage_jobs(target_id,id DESC);
            CREATE INDEX IF NOT EXISTS idx_storage_jobs_status ON storage_jobs(status,id);
            CREATE INDEX IF NOT EXISTS idx_snapshot_runs_target ON snapshot_runs(target_id,id DESC);
            CREATE INDEX IF NOT EXISTS idx_snapshot_runs_status ON snapshot_runs(status,id);
            CREATE INDEX IF NOT EXISTS idx_cloudflare_tests_time ON cloudflare_test_runs(id DESC);
            """
        )
        portal_defaults = bootstrap_settings(CONFIG)
        # Columns added by later releases must exist before the seed insert names them.
        portal_columns = {row[1] for row in connection.execute("PRAGMA table_info(portal_settings)")}
        if "default_interval_hours" not in portal_columns:
            connection.execute(
                "ALTER TABLE portal_settings ADD COLUMN default_interval_hours INTEGER NOT NULL DEFAULT "
                f"{backup_schedule.DEFAULT_INTERVAL_HOURS}"
            )
        connection.execute(
            "INSERT OR IGNORE INTO portal_settings("
            "id,domain_tld,domain_subdomain,username_prefix,backup_ssh_port,remote_hostname,"
            "deployment_token_minutes,default_schedule_hour,default_schedule_minute,default_interval_hours,"
            "min_remote_free_bytes,database_split_threshold_bytes,updated_at) "
            "VALUES(1,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                portal_defaults["domain_tld"], portal_defaults["domain_subdomain"],
                portal_defaults["username_prefix"], portal_defaults["backup_ssh_port"],
                portal_defaults["remote_hostname"], portal_defaults["deployment_token_minutes"],
                portal_defaults["default_schedule_hour"], portal_defaults["default_schedule_minute"],
                portal_defaults["default_interval_hours"], portal_defaults["min_remote_free_bytes"],
                portal_defaults["database_split_threshold_bytes"], now_iso(),
            ),
        )
        if "pending_domain_tld" not in portal_columns:
            connection.execute("ALTER TABLE portal_settings ADD COLUMN pending_domain_tld TEXT NOT NULL DEFAULT ''")
        if "pending_domain_subdomain" not in portal_columns:
            connection.execute("ALTER TABLE portal_settings ADD COLUMN pending_domain_subdomain TEXT NOT NULL DEFAULT ''")
        if "domain_change_pending" not in portal_columns:
            connection.execute("ALTER TABLE portal_settings ADD COLUMN domain_change_pending INTEGER NOT NULL DEFAULT 0")
        token_columns = {row[1] for row in connection.execute("PRAGMA table_info(deployment_tokens)")}
        if "token_ciphertext" not in token_columns:
            connection.execute("ALTER TABLE deployment_tokens ADD COLUMN token_ciphertext TEXT")
        if "rotate_ssh_key" not in token_columns:
            connection.execute("ALTER TABLE deployment_tokens ADD COLUMN rotate_ssh_key INTEGER NOT NULL DEFAULT 0")
        client_columns = {row[1] for row in connection.execute("PRAGMA table_info(clients)")}
        if "last_poll_at" not in client_columns:
            connection.execute("ALTER TABLE clients ADD COLUMN last_poll_at TEXT")
        if {"clients", "server_backups"} & tables_before == {"clients"} and "policy_id" not in client_columns:
            # From before there were policies. Each of these servers was backed up, so each gets its entry below.
            connection.execute("ALTER TABLE clients ADD COLUMN policy_id INTEGER REFERENCES backup_policies(id)")
            client_columns.add("policy_id")
        client_column_defaults = {
            "agent_log_level": "TEXT NOT NULL DEFAULT 'INFO'",
            "agent_log_local": "INTEGER NOT NULL DEFAULT 1",
            "agent_log_portal": "INTEGER NOT NULL DEFAULT 1",
            "agent_log_traceback": "INTEGER NOT NULL DEFAULT 1",
            "agent_log_max_bytes": "INTEGER NOT NULL DEFAULT 262144",
            "agent_config_version": "INTEGER NOT NULL DEFAULT 1",
            "agent_config_updated_at": "TEXT",
            "mariadb_available": "INTEGER NOT NULL DEFAULT 0",
            "agent_script_sha256": "TEXT NOT NULL DEFAULT ''",
            "storage_bytes": "INTEGER",
            "storage_checked_at": "TEXT",
            "storage_error": "TEXT NOT NULL DEFAULT ''",
            "last_success_at": "TEXT",
            "reported_hostname": "TEXT",
            "reported_hostname_at": "TEXT",
            "receiver": "TEXT NOT NULL DEFAULT 'shell'",
            "receiver_since": "TEXT",
            "shell_key": "TEXT NOT NULL DEFAULT ''",
        }
        for column, definition in client_column_defaults.items():
            if column not in client_columns:
                connection.execute(f"ALTER TABLE clients ADD COLUMN {column} {definition}")
        if "last_success_at" not in client_columns:
            connection.execute(
                "UPDATE clients SET last_success_at="
                "(SELECT MAX(created_at) FROM status_events WHERE client_id=clients.id AND event='success')"
            )
        connection.execute(
            "CREATE TABLE IF NOT EXISTS webauthn_credentials ("
            "id INTEGER PRIMARY KEY, "
            "user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, "
            "credential_id TEXT UNIQUE NOT NULL, public_key BLOB NOT NULL, algorithm INTEGER NOT NULL, "
            "sign_count INTEGER NOT NULL DEFAULT 0, name TEXT NOT NULL, aaguid TEXT NOT NULL DEFAULT '', "
            "transports TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, last_used_at TEXT)"
        )
        user_columns = {row[1] for row in connection.execute("PRAGMA table_info(users)")}
        if "webauthn_handle" not in user_columns:
            connection.execute("ALTER TABLE users ADD COLUMN webauthn_handle TEXT")
        if "email" not in user_columns:
            connection.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
        if "receive_notifications" not in user_columns:
            connection.execute(
                "ALTER TABLE users ADD COLUMN receive_notifications INTEGER NOT NULL DEFAULT 0"
            )
        command_columns = {row[1] for row in connection.execute("PRAGMA table_info(backup_commands)")}
        if "policy_snapshot" not in command_columns:
            connection.execute("ALTER TABLE backup_commands ADD COLUMN policy_snapshot TEXT")
        if "force" not in command_columns:
            connection.execute("ALTER TABLE backup_commands ADD COLUMN force INTEGER NOT NULL DEFAULT 0")
            connection.execute("UPDATE backup_commands SET force=1 WHERE reason='manual'")
        if "due_at" not in command_columns:
            connection.execute("ALTER TABLE backup_commands ADD COLUMN due_at TEXT")
        policy_columns = {row[1] for row in connection.execute("PRAGMA table_info(backup_policies)")}
        if "mariadb_databases_enabled" not in policy_columns:
            connection.execute("ALTER TABLE backup_policies ADD COLUMN mariadb_databases_enabled INTEGER NOT NULL DEFAULT 1")
            connection.execute("UPDATE backup_policies SET mariadb_databases_enabled=mariadb_enabled")
        if "mariadb_users_enabled" not in policy_columns:
            connection.execute("ALTER TABLE backup_policies ADD COLUMN mariadb_users_enabled INTEGER NOT NULL DEFAULT 1")
            connection.execute("UPDATE backup_policies SET mariadb_users_enabled=mariadb_enabled")
        if "target_id" not in policy_columns:
            connection.execute("ALTER TABLE backup_policies ADD COLUMN target_id INTEGER REFERENCES storage_targets(id)")
            connection.execute("ALTER TABLE backup_policies ADD COLUMN direct INTEGER NOT NULL DEFAULT 1")
        # Existing policies follow their MariaDB choice: one that backs up
        # databases takes PostgreSQL along, one that deliberately skips them
        # keeps doing so. The agent only dumps instances it actually finds.
        if "postgresql_databases_enabled" not in policy_columns:
            connection.execute(
                "ALTER TABLE backup_policies ADD COLUMN postgresql_databases_enabled INTEGER NOT NULL DEFAULT 1"
            )
            connection.execute("UPDATE backup_policies SET postgresql_databases_enabled=mariadb_databases_enabled")
        if "postgresql_roles_enabled" not in policy_columns:
            connection.execute(
                "ALTER TABLE backup_policies ADD COLUMN postgresql_roles_enabled INTEGER NOT NULL DEFAULT 1"
            )
            connection.execute("UPDATE backup_policies SET postgresql_roles_enabled=mariadb_users_enabled")
        # The root crontab is small and host-independent, so every existing
        # policy starts with it enabled (the column default).
        if "crontab_enabled" not in policy_columns:
            connection.execute("ALTER TABLE backup_policies ADD COLUMN crontab_enabled INTEGER NOT NULL DEFAULT 1")
        # Both start off: agents update themselves on every host at once, and the
        # volumes of a host can be far larger than its folders. Each policy opts in.
        for column in ("sqlite_enabled", "docker_volumes_enabled"):
            if column not in policy_columns:
                connection.execute(f"ALTER TABLE backup_policies ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
        # The policy preselected when onboarding a server. Until now that was
        # simply the alphabetically first one, so existing installations keep it.
        if "is_default" not in policy_columns:
            connection.execute("ALTER TABLE backup_policies ADD COLUMN is_default INTEGER NOT NULL DEFAULT 0")
            connection.execute(
                "UPDATE backup_policies SET is_default=1 WHERE id="
                "(SELECT id FROM backup_policies WHERE active=1 ORDER BY name LIMIT 1)"
            )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_backup_policies_default "
            "ON backup_policies(is_default) WHERE is_default=1"
        )
        migrate_policy_schedule(connection, policy_columns, client_columns, portal_defaults)
        migrate_policy_notifications(connection, policy_columns, client_columns)
        cleanup_defaults = checker_cleanup_configuration()
        if "cleanup_enabled" not in policy_columns:
            connection.execute(
                "ALTER TABLE backup_policies ADD COLUMN cleanup_enabled INTEGER NOT NULL DEFAULT "
                f"{1 if cleanup_defaults['enabled'] else 0}"
            )
        if "retention_days" not in policy_columns:
            connection.execute(
                "ALTER TABLE backup_policies ADD COLUMN retention_days INTEGER NOT NULL DEFAULT "
                f"{int(cleanup_defaults['snapshot_retention_days'])}"
            )
        if "minimum_snapshots_to_keep" not in policy_columns:
            connection.execute(
                "ALTER TABLE backup_policies ADD COLUMN minimum_snapshots_to_keep INTEGER NOT NULL DEFAULT "
                f"{int(cleanup_defaults['minimum_snapshots_to_keep'])}"
            )
        if "start_offset_minutes" not in policy_columns:
            connection.execute(
                "ALTER TABLE backup_policies ADD COLUMN start_offset_minutes INTEGER NOT NULL DEFAULT 0"
            )
        default_policy = connection.execute(
            "SELECT id,name FROM backup_policies WHERE name IN ('Standard Zstd Archive','Standard Snapshot') "
            "ORDER BY (name='Standard Zstd Archive') DESC LIMIT 1"
        ).fetchone()
        # Seed the starter policy only into an empty installation. Once an admin
        # renamed or replaced it, recreating it on every restart would leave an
        # unused duplicate behind.
        existing_policy = None if default_policy else connection.execute(
            "SELECT id FROM backup_policies ORDER BY is_default DESC,active DESC,id LIMIT 1"
        ).fetchone()
        if existing_policy:
            default_policy_id = existing_policy["id"]
        elif not default_policy:
            cursor = connection.execute(
                "INSERT INTO backup_policies(name,description,mariadb_enabled,schedule_hour,schedule_minute,"
                "interval_hours,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                (
                    "Standard Zstd Archive",
                    "Standard-Policy: /etc und /home als persistente Tar.Zstd-Archive, MariaDB aktiviert.",
                    1,
                    portal_defaults["default_schedule_hour"],
                    portal_defaults["default_schedule_minute"],
                    portal_defaults["default_interval_hours"],
                    now_iso(),
                    now_iso(),
                ),
            )
            default_policy_id = cursor.lastrowid
            connection.executemany(
                "INSERT INTO policy_paths(policy_id,source_path,target_name,mode,sort_order) VALUES(?,?,?,?,?)",
                [
                    (default_policy_id, "/etc", "etc", "tar", 10),
                    (default_policy_id, "/home", "home", "tar", 20),
                ],
            )
        else:
            default_policy_id = default_policy["id"]
            if default_policy["name"] == "Standard Snapshot" and not connection.execute(
                "SELECT 1 FROM backup_policies WHERE name='Standard Zstd Archive'"
            ).fetchone():
                connection.execute(
                    "UPDATE backup_policies SET name='Standard Zstd Archive',description=?,updated_at=? WHERE id=?",
                    ("Standard-Policy: /etc und /home als persistente Tar.Zstd-Archive, MariaDB aktiviert.", now_iso(), default_policy_id),
                )
        if not connection.execute("SELECT 1 FROM backup_policies WHERE is_default=1").fetchone():
            connection.execute("UPDATE backup_policies SET is_default=1 WHERE id=?", (default_policy_id,))
        backups_from_clients(connection, client_columns, default_policy_id)
        migrated_policy_ids = [
            row[0] for row in connection.execute("SELECT DISTINCT policy_id FROM policy_paths WHERE mode<>'tar'")
        ]
        if migrated_policy_ids:
            migration_time = now_iso()
            connection.execute("UPDATE policy_paths SET mode='tar' WHERE mode<>'tar'")
            placeholders = ",".join("?" for _ in migrated_policy_ids)
            connection.execute(
                f"UPDATE backup_policies SET updated_at=? WHERE id IN ({placeholders})",
                (migration_time, *migrated_policy_ids),
            )
            connection.execute(
                f"UPDATE clients SET agent_config_version=agent_config_version+1,agent_config_updated_at=? "
                f"WHERE id IN (SELECT client_id FROM server_backups WHERE policy_id IN ({placeholders}))",
                (migration_time, *migrated_policy_ids),
            )
        queued_commands = connection.execute(
            "SELECT id,policy_snapshot FROM backup_commands WHERE status='queued' AND policy_snapshot IS NOT NULL"
        ).fetchall()
        for command in queued_commands:
            try:
                queued_policy = json.loads(command["policy_snapshot"])
                changed = False
                for item in queued_policy.get("paths", []):
                    if item.get("mode") != "tar":
                        item["mode"] = "tar"
                        changed = True
                if changed:
                    connection.execute(
                        "UPDATE backup_commands SET policy_snapshot=? WHERE id=?",
                        (json.dumps(queued_policy, ensure_ascii=False), command["id"]),
                    )
            except (TypeError, json.JSONDecodeError):
                LOG.warning("Policy-Snapshot von Auftrag %s konnte nicht auf tar.zst migriert werden", command["id"])
        storage_columns = {row[1] for row in connection.execute("PRAGMA table_info(storage_targets)")}
        for column in (
            "used_bytes INTEGER", "used_checked_at TEXT", "quota_bytes INTEGER", "total_bytes INTEGER",
            "free_bytes INTEGER", "space_checked_at TEXT", "transfer_method TEXT NOT NULL DEFAULT ''",
        ):
            if column.split()[0] not in storage_columns:
                connection.execute(f"ALTER TABLE storage_targets ADD COLUMN {column}")
        if not {"used_bytes", "transfer_method"} <= storage_columns:
            # Nobody has asked these targets yet.
            connection.execute("UPDATE storage_targets SET reindex_requested=1")
        if "app_layout" not in storage_columns:
            connection.execute("ALTER TABLE storage_targets ADD COLUMN app_layout INTEGER NOT NULL DEFAULT 1")
            connection.execute("UPDATE storage_targets SET app_layout=0")
        if "paused" not in storage_columns:
            connection.execute("ALTER TABLE storage_targets ADD COLUMN paused INTEGER NOT NULL DEFAULT 0")
        ticket_columns = {row[1] for row in connection.execute("PRAGMA table_info(storage_tickets)")}
        if "completed_at" not in ticket_columns:
            connection.execute("ALTER TABLE storage_tickets ADD COLUMN completed_at TEXT")
        if "command_id" not in ticket_columns:
            connection.execute(
                "ALTER TABLE storage_tickets ADD COLUMN command_id INTEGER REFERENCES backup_commands(id) ON DELETE SET NULL")
        tickets_for_this_host(connection)
        for column in ("direct_status TEXT NOT NULL DEFAULT ''", "direct_note TEXT NOT NULL DEFAULT ''", "direct_checked_at TEXT"):
            if column.split()[0] not in storage_columns:
                connection.execute(f"ALTER TABLE storage_targets ADD COLUMN {column}")
        if "direct" not in {row[1] for row in connection.execute("PRAGMA table_info(application_policies)")}:
            connection.execute("ALTER TABLE application_policies ADD COLUMN direct INTEGER NOT NULL DEFAULT 0")
        copy_columns = {row[1] for row in connection.execute("PRAGMA table_info(application_policy_copies)")}
        for column in (
            "every_hours INTEGER NOT NULL DEFAULT 0",
            "keep TEXT NOT NULL DEFAULT 'same' CHECK(keep IN ('latest','same','days'))",
            "keep_days INTEGER NOT NULL DEFAULT 30", "keep_minimum INTEGER NOT NULL DEFAULT 2",
        ):
            if column.split()[0] not in copy_columns:
                connection.execute(f"ALTER TABLE application_policy_copies ADD COLUMN {column}")
        if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mirror_targets'").fetchone():
            mirrors_to_copies(connection)
        checker_defaults = CONFIG.get("checker", {})
        checker_interval = max(5, min(1440, int(checker_defaults.get("interval_minutes", 60))))
        checker_enabled = bool(checker_defaults.get("enabled", True))
        checker_columns = {row[1] for row in connection.execute("PRAGMA table_info(checker_settings)")}
        checker_alert_defaults = {
            "mail_on_problem": "INTEGER NOT NULL DEFAULT 1",
            "mail_on_recovery": "INTEGER NOT NULL DEFAULT 1",
            "mail_on_clean_run": "INTEGER NOT NULL DEFAULT 0",
            "alarm_on_unchanged": "INTEGER NOT NULL DEFAULT 0",
            "reminder_hours": "INTEGER NOT NULL DEFAULT 24",
        }
        for column, definition in checker_alert_defaults.items():
            if column not in checker_columns:
                connection.execute(f"ALTER TABLE checker_settings ADD COLUMN {column} {definition}")
        connection.execute(
            "INSERT OR IGNORE INTO checker_settings(id,enabled,interval_minutes,next_run_at,updated_at) VALUES(1,?,?,?,?)",
            (
                checker_enabled,
                checker_interval,
                (datetime.now(timezone.utc) + timedelta(minutes=checker_interval)).isoformat(),
                now_iso(),
            ),
        )
        smtp_defaults = CONFIG.get("smtp", {})
        if smtp_defaults and not connection.execute("SELECT 1 FROM smtp_settings WHERE id=1").fetchone():
            password = str(smtp_defaults.get("password", ""))
            connection.execute(
                "INSERT INTO smtp_settings(id,enabled,host,port,username,password_ciphertext,from_address,"
                "recipients_json,timeout_seconds,updated_at) VALUES(1,?,?,?,?,?,?,?,?,?)",
                (
                    bool(smtp_defaults.get("enabled", True)),
                    str(smtp_defaults.get("host", "")),
                    int(smtp_defaults.get("port", 25)),
                    str(smtp_defaults.get("username", "")),
                    encrypt_deployment_token(password) if password else "",
                    str(smtp_defaults.get("from_address", "")),
                    json.dumps(list(smtp_defaults.get("to", []))),
                    int(smtp_defaults.get("timeout_seconds", 20)),
                    now_iso(),
                ),
            )
        smtp_row = connection.execute(
            "SELECT recipients_json FROM smtp_settings WHERE id=1"
        ).fetchone()
        if smtp_row and not connection.execute(
            "SELECT 1 FROM users WHERE receive_notifications=1"
        ).fetchone():
            try:
                legacy_recipients = [
                    str(item).strip()
                    for item in json.loads(smtp_row["recipients_json"] or "[]")
                    if str(item).strip() and EMAIL_RE.fullmatch(str(item).strip())
                ]
            except (TypeError, json.JSONDecodeError):
                legacy_recipients = []
            candidates = connection.execute(
                "SELECT id,email FROM users WHERE active=1 "
                "ORDER BY (role='admin') DESC,id"
            ).fetchall()
            for candidate, email in zip(candidates, legacy_recipients):
                connection.execute(
                    "UPDATE users SET email=?,receive_notifications=1 WHERE id=?",
                    (email, candidate["id"]),
                )
            if legacy_recipients and candidates:
                connection.execute(
                    "UPDATE smtp_settings SET recipients_json='[]' WHERE id=1"
                )
                connection.execute(
                    "UPDATE clients SET agent_config_version=agent_config_version+1,"
                    "agent_config_updated_at=? WHERE active=1",
                    (now_iso(),),
                )
        cloudflare_defaults = ACME_CONFIG.get("cloudflare", {})
        if not isinstance(cloudflare_defaults, dict):
            cloudflare_defaults = {}
        legacy_cloudflare = legacy_cloudflare_credentials()
        legacy_token = str(legacy_cloudflare.get("api_token", "")).strip()
        existing_acme = connection.execute("SELECT * FROM acme_settings WHERE id=1").fetchone()
        if not existing_acme:
            connection.execute(
                "INSERT INTO acme_settings(id,cloudflare_token_ciphertext,cloudflare_zone_id,cloudflare_ttl,updated_at) "
                "VALUES(1,?,?,?,?)",
                (
                    encrypt_deployment_token(legacy_token) if legacy_token else "",
                    str(legacy_cloudflare.get("zone_id", cloudflare_defaults.get("zone_id", ""))).strip(),
                    int(legacy_cloudflare.get("ttl", cloudflare_defaults.get("ttl", 60))),
                    now_iso(),
                ),
            )
        elif legacy_token:
            connection.execute(
                "UPDATE acme_settings SET cloudflare_token_ciphertext=?,updated_at=? WHERE id=1",
                (encrypt_deployment_token(legacy_token), now_iso()),
            )
    os.chmod(DB_PATH, 0o600)
    if (
        legacy_token
        and LEGACY_CLOUDFLARE_CREDENTIALS_PATH == Path("/etc/backup-portal/cloudflare-acme.toml")
        and not LEGACY_CLOUDFLARE_CREDENTIALS_PATH.is_symlink()
    ):
        try:
            LEGACY_CLOUDFLARE_CREDENTIALS_PATH.unlink()
            LOG.info("Legacy-Cloudflare-Credentials nach SQLite-Migration entfernt")
        except FileNotFoundError:
            pass


def acme_configuration(*, include_token: bool = False) -> dict[str, Any]:
    with db() as connection:
        row = connection.execute("SELECT * FROM acme_settings WHERE id=1").fetchone()
    if not row:
        return {"token_configured": False, "zone_id": "", "ttl": 60}
    token = decrypt_deployment_token(row["cloudflare_token_ciphertext"]) if row["cloudflare_token_ciphertext"] else ""
    result = {
        "token_configured": bool(token),
        "zone_id": row["cloudflare_zone_id"],
        "ttl": int(row["cloudflare_ttl"]),
        "updated_at": row["updated_at"],
    }
    if include_token:
        result["api_token"] = token
    return result


def application_settings(*, prefer_pending_domain: bool = False) -> dict[str, Any]:
    """Return database-owned settings and the public address derived from them."""
    values = effective_settings(CONFIG, prefer_pending_domain=prefer_pending_domain)
    derived_config = copy.deepcopy(CONFIG)
    derived_config["domain"] = {
        "tld": values["domain_tld"],
        "subdomain": values["domain_subdomain"],
    }
    resolved = resolve_domain_config(derived_config)
    values.update(
        {
            "fqdn": resolved["fqdn"],
            "public_base_url": resolved["public_base_url"],
            "portal_port": resolved["port"],
        }
    )
    return values


def normalized_email(value: str) -> str:
    email = value.strip()
    if email and (len(email) > 254 or not EMAIL_RE.fullmatch(email)):
        raise ValueError("Ungueltige E-Mail-Adresse")
    return email


def notification_recipients(connection: sqlite3.Connection | None = None) -> list[str]:
    owns_connection = connection is None
    active_connection = connection or db()
    try:
        rows = active_connection.execute(
            "SELECT email FROM users WHERE active=1 AND receive_notifications=1 "
            "AND TRIM(email)<>'' ORDER BY username"
        ).fetchall()
        recipients: list[str] = []
        seen: set[str] = set()
        for row in rows:
            try:
                email = normalized_email(str(row["email"]))
            except ValueError:
                continue
            identity = email.casefold()
            if identity not in seen:
                seen.add(identity)
                recipients.append(email)
        return recipients
    finally:
        if owns_connection:
            active_connection.close()


def smtp_configuration() -> dict[str, Any]:
    with db() as connection:
        row = connection.execute("SELECT * FROM smtp_settings WHERE id=1").fetchone()
        recipients = notification_recipients(connection)
    if not row:
        raise RuntimeError("SMTP ist noch nicht in SQLite konfiguriert")
    return {
        "enabled": bool(row["enabled"]) and bool(recipients),
        "configured_enabled": bool(row["enabled"]),
        "host": str(row["host"]),
        "port": int(row["port"]),
        "username": str(row["username"]),
        "password": decrypt_deployment_token(row["password_ciphertext"]) if row["password_ciphertext"] else "",
        "from_address": str(row["from_address"]),
        "to": recipients,
        "starttls": False,
        "timeout_seconds": int(row["timeout_seconds"]),
    }


def manifest_hostname(home: Path) -> str | None:
    """Return the source hostname from the newest run of a home that names one.

    The home belongs to the source server, so anything can lie in place of a
    manifest: a pipe would hold the start of the portal forever, a link leads
    out of the home.
    """
    for manifest in sorted(home.glob("[0-9]*/manifest.json"), reverse=True)[:MANIFESTS_READ]:
        try:
            # open() closes the descriptor when a folder lies there, os.fdopen() would not.
            with open(
                manifest, "rb", opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
            ) as handle:
                if not statlib.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    continue
                content = handle.read(MANIFEST_LIMIT + 1)
            hostname = json_object(content).get("source_hostname") if len(content) <= MANIFEST_LIMIT else None
        except (OSError, ValueError):
            continue
        if isinstance(hostname, str) and HOST_RE.fullmatch(hostname):
            return hostname
    return None


def import_existing_clients() -> int:
    """Register every backup account the portal does not know yet; runs at each start.

    It gets a backup with the default policy at once: backups lie there already,
    and without one nobody would clean up or notice that no more arrive.
    """
    imported = 0
    prefix = str(application_settings()["username_prefix"])
    with db() as connection:
        known = {str(row["username"]) for row in connection.execute("SELECT username FROM clients")}
        for home in sorted(HOME_ROOT.glob(prefix + "*")):
            username = home.name
            if username in known:
                continue
            try:
                account = pwd.getpwnam(username)
            except KeyError:
                continue
            try:
                if not home.is_dir():
                    continue
                source_hostname = manifest_hostname(home)
            except Exception:
                LOG.exception("Bestandsimport: Hostname aus %s konnte nicht gelesen werden", home)
                source_hostname = None
            cursor = connection.execute(
                "INSERT OR IGNORE INTO clients(slug,username,source_hostname,home_path,imported,created_at) "
                "VALUES(?,?,?,?,1,?)",
                (username[len(prefix):], username, source_hostname, account.pw_dir, now_iso()),
            )
            if cursor.rowcount:
                connection.execute(
                    "INSERT INTO server_backups(client_id,policy_id,created_at,updated_at) "
                    "SELECT ?,id,?,? FROM backup_policies WHERE is_default=1", (cursor.lastrowid, now_iso(), now_iso()))
            imported += cursor.rowcount
    return imported


def format_size(value: int | None) -> str:
    if value is None:
        return "–"
    amount = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(amount) < 1024 or unit == "PB":
            return f"{amount:.0f} {unit}" if unit == "B" else f"{amount:.2f} {unit}"
        amount /= 1024
    return str(value)


def parsed_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=datetime.now().astimezone().tzinfo)
    except (TypeError, ValueError):
        return None


def format_stamp(value: str | None) -> str:
    """Compact local display of an ISO timestamp: 10.11.2026 02:01."""
    parsed = parsed_timestamp(value)
    if parsed is None:
        # systemd writes "Mon 2026-11-30 17:30:57 CET", already in local time.
        systemd = re.fullmatch(r"[A-Z][a-z]{2} (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) [A-Z]+", str(value or ""))
        if systemd:
            return format_stamp(systemd.group(1))
        return str(value) if value else "–"
    return parsed.astimezone().strftime("%d.%m.%Y %H:%M")


def hours_since(value: str | None) -> float | None:
    moment = parsed_timestamp(value)
    return (datetime.now(timezone.utc) - moment).total_seconds() / 3600 if moment else None


def age_text(hours: float | None) -> str:
    if hours is None:
        return ""
    if hours * 60 < 1:
        return "gerade eben"
    if hours < 1:
        return f"vor {int(hours * 60)} Min."
    if hours < 48:
        return f"vor {int(hours)} Std."
    return f"vor {int(hours // 24)} Tagen"


def system_account_exists(username: str) -> bool:
    try:
        pwd.getpwnam(str(username))
    except KeyError:
        return False
    return True


def client_already_deployed(client: sqlite3.Row) -> bool:
    """True once a source server holds an agent or key for this client.

    Imported accounts were provisioned outside the portal and already carry a
    key in authorized_keys, so they count as deployed as well.
    """
    return bool(client["agent_token_hash"]) or bool(client["imported"])


def agent_script_asset() -> tuple[str, bytes]:
    """Return digest and content of the agent script, re-reading it when it changed."""
    global AGENT_SCRIPT_CACHE
    path = Path(CONFIG["paths"]["backup_script"])
    stamp = path.stat()
    signature = (stamp.st_mtime_ns, stamp.st_size)
    with AGENT_SCRIPT_LOCK:
        cached = AGENT_SCRIPT_CACHE
        if cached and cached[0] == signature:
            return cached[1], cached[2]
        content = path.read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        AGENT_SCRIPT_CACHE = (signature, digest, content)
    return digest, content
