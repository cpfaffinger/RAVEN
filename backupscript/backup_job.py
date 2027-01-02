#!/usr/bin/env python3
"""Unified, direct-to-SSH filesystem, database and Docker volume backup job, for a server and its applications."""

from __future__ import annotations

import fcntl
import os
import sys
import time


def leave_if_busy(argv: list[str]) -> None:
    """End a --poll call at once while a run of this host holds the lock.

    Cron starts the agent every minute. Loaded in full it peaks near 25 MB,
    a bare interpreter near 10 MB; on a 128 MB host a run that already
    competes for memory got the OOM killer from these calls. So the lock is
    probed before anything heavy is imported. Without Python's own TOML
    reader, or with anything unclear, the normal start decides.
    """
    if "--poll" not in argv:
        return
    config = "/root/backup-job.toml"
    for index, argument in enumerate(argv):
        if argument == "--config" and index + 1 < len(argv):
            config = argv[index + 1]
        elif argument.startswith("--config="):
            config = argument.split("=", 1)[1]
    try:
        import tomllib as light_toml
        with open(config, "rb") as handle:
            settings = light_toml.load(handle)
        lock_path = str(settings["backup"].get("local_lock_path", "/run/raven-backup-agent.lock"))
        logging_settings = settings.get("logging", {})
        descriptor = os.open(lock_path, os.O_RDONLY | os.O_CLOEXEC)
    except Exception:
        return
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        if logging_settings.get("local_enabled", True) and str(
            logging_settings.get("level", "INFO")
        ).upper() in {"DEBUG", "INFO"}:
            stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z")
            print(f"{stamp} INFO Backup-Agent ist bereits aktiv; dieser Aufruf wird uebersprungen", flush=True)
        os._exit(0)
    except OSError:
        pass
    finally:
        os.close(descriptor)


if __name__ == "__main__":
    leave_if_busy(sys.argv)

import argparse  # noqa: E402 - only after the lock probe above
import base64  # noqa: E402
import copy  # noqa: E402
import fnmatch  # noqa: E402
import hashlib  # noqa: E402
import html  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import logging  # noqa: E402
import pwd  # noqa: E402
import re  # noqa: E402
import shlex  # noqa: E402
import shutil  # noqa: E402
import signal  # noqa: E402
import smtplib  # noqa: E402
import socket  # noqa: E402
import stat  # noqa: E402
import subprocess  # noqa: E402
import tarfile  # noqa: E402
import tempfile  # noqa: E402
import traceback  # noqa: E402
import urllib.error  # noqa: E402
import urllib.request  # noqa: E402
import uuid  # noqa: E402
from contextlib import contextmanager, nullcontext  # noqa: E402
from datetime import datetime, timedelta, timezone  # noqa: E402
from email.message import EmailMessage  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, Callable, Iterator  # noqa: E402
from urllib.parse import quote  # noqa: E402

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 on supported older Ubuntu releases
    import tomli as tomllib


SYSTEM_DATABASES = {"information_schema", "performance_schema", "mysql", "sys"}
DEFAULT_STATE_PATH = "/var/lib/raven-backup/agent-state.json"
DEFAULT_INTERVAL_HOURS = 24
LOG = logging.getLogger("raven-backup")
CURRENT_PHASE = "startup"
CURRENT_RUN_ID: str | None = None
CURRENT_COMMAND_ID: int | None = None
ATTEMPT_STARTED_AT: str | None = None
LOG_UPLOAD_ID = uuid.uuid4().hex
RUN_CONTENT_HASHES: dict[str, str] = {}
# What a run wrote straight to a storage target: nothing can be asked there, so the agent keeps count.
RUN_FILE_SIZES: dict[str, int] = {}
STREAM_TIMEOUT_SECONDS = 43200
# The portal signs in at the storage target while the agent waits for its answer.
DIRECT_PORTAL_SECONDS = 300.0
DIRECT_SEAL_ATTEMPTS = 5
TICKET_ATTEMPTS = 6
# What the portal may ask of this agent; it has to know before it hands out an order.
AGENT_FEATURES = ["applications", "receiver"]
DIRECT_RESERVE_BYTES = 1024**3
# Below this much RAM, zstd compresses on its own thread instead of buffering
# whole jobs for worker threads (about 20 MB less at level 3).
SMALL_HOST_MEMORY_BYTES = 512 * 1024 * 1024
PORTAL_LOG_HANDLER: "BoundedLogHandler | None" = None


def format_size(value: int, *, signed: bool = False) -> str:
    sign = "-" if value < 0 else "+" if signed and value > 0 else ""
    amount = float(abs(value))
    units = ("B", "KB", "MB", "GB", "TB", "PB")
    unit = units[0]
    for candidate in units:
        unit = candidate
        if amount < 1024 or candidate == units[-1]:
            break
        amount /= 1024
    precision = 0 if unit == "B" else 2
    return f"{sign}{amount:.{precision}f} {unit}"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="/root/backup-job.toml")
    parser.add_argument(
        "--preflight-only", action="store_true",
        help="Nur pruefen, ob ein Backup starten koennte: Portal, Backup-Server, Datenbanken und Groesse; "
        "das Ergebnis steht nur hier",
    )
    parser.add_argument("--check-status", action="store_true", help="Portal-Verbindung testen, ohne Backup zu starten")
    parser.add_argument("--poll", action="store_true", help="Zentralen Backup-Auftrag abfragen und gegebenenfalls ausfuehren")
    parser.add_argument("--test-email", action="store_true")
    parser.add_argument("--notify-success", action="store_true", help="Erfolgsmail fuer diesen Lauf erzwingen")
    parser.add_argument(
        "--force",
        action="store_true",
        help="Diesen Server jetzt sichern, auch wenn das Intervall der Policy noch nicht abgelaufen ist; "
        "laeuft schon ein Backup, wird der Auftrag eingereiht",
    )
    parser.add_argument(
        "--application", "--app", metavar="KURZNAME",
        help="Eine Applikation dieses Servers sofort sichern; laeuft ein Server-Backup, wird der Auftrag eingereiht",
    )
    parser.add_argument("--wait", action="store_true", help="Auf einen eingereihten Auftrag warten")
    parser.add_argument(
        "--list-applications", "--apps", action="store_true", help="Die Applikationen dieses Servers auflisten",
    )
    return parser.parse_args()


def load_config(path: str) -> dict[str, Any]:
    with open(path, "rb") as handle:
        cfg = tomllib.load(handle)
    for name in ("backup", "smtp"):
        if name not in cfg:
            raise ValueError(f"Konfigurationsabschnitt [{name}] fehlt")
    return cfg


def configured_backup_paths(cfg: dict[str, Any]) -> list[dict[str, str]]:
    raw_paths = cfg.get("backup_paths")
    if raw_paths is None:
        return [
            {"source_path": str(source), "target_name": Path(str(source)).name, "mode": "tar"}
            for source in cfg["backup"].get("sources", ["/etc", "/home"])
        ]
    normalized: list[dict[str, str]] = []
    seen_targets: set[str] = set()
    for raw in raw_paths:
        source = str(raw.get("source_path", "")).rstrip("/") or "/"
        target = str(raw.get("target_name", "")).strip()
        mode = str(raw.get("mode", "")).strip()
        if not source.startswith("/") or source == "/" or ".." in Path(source).parts:
            raise ValueError(f"ungueltiger Policy-Quellpfad: {source!r}")
        if not target or any(char not in "abcdefghijklmnopqrstuvwxyz0123456789_-" for char in target):
            raise ValueError(f"ungueltiger Policy-Zielname: {target!r}")
        if target in seen_targets:
            raise ValueError(f"doppelter Policy-Zielname: {target}")
        if mode not in {"sync", "snapshot", "tar"}:
            raise ValueError(f"ungueltiger Policy-Modus fuer {source}: {mode}")
        # Older policies also knew folders that were only kept in step; every run has its archive now.
        mode = "tar"
        seen_targets.add(target)
        normalized.append({"source_path": source, "target_name": target, "mode": mode})
    return normalized


def apply_command_policy(cfg: dict[str, Any], command: dict[str, Any]) -> None:
    policy = command.get("policy")
    if not isinstance(policy, dict):
        return
    paths = policy.get("paths")
    if not isinstance(paths, list):
        raise RuntimeError("Zentraler Auftrag enthaelt keine gueltige Policy")
    cfg["backup_paths"] = paths
    cfg["backup"]["policy_id"] = int(policy["id"])
    cfg["backup"]["policy_name"] = str(policy["name"])
    mariadb_available = bool(cfg["backup"].get("mariadb_available", cfg["backup"].get("mariadb_enabled", True)))
    legacy_enabled = bool(policy.get("mariadb_enabled", True))
    databases_enabled = mariadb_available and bool(policy.get("mariadb_databases_enabled", legacy_enabled))
    users_enabled = mariadb_available and bool(policy.get("mariadb_users_enabled", legacy_enabled))
    cfg["backup"]["mariadb_databases_enabled"] = databases_enabled
    cfg["backup"]["mariadb_users_enabled"] = users_enabled
    cfg["backup"]["mariadb_enabled"] = databases_enabled or users_enabled
    # Containers follow the policy itself, whether or not the host has a MariaDB of its own.
    cfg["backup"]["mariadb_policy_databases_enabled"] = bool(policy.get("mariadb_databases_enabled", legacy_enabled))
    cfg["backup"]["mariadb_policy_users_enabled"] = bool(policy.get("mariadb_users_enabled", legacy_enabled))
    cfg["backup"]["postgresql_databases_enabled"] = bool(policy.get("postgresql_databases_enabled", False))
    cfg["backup"]["postgresql_roles_enabled"] = bool(policy.get("postgresql_roles_enabled", False))
    cfg["backup"]["crontab_enabled"] = bool(policy.get("crontab_enabled", True))
    cfg["backup"]["sqlite_enabled"] = bool(policy.get("sqlite_enabled", False))
    cfg["backup"]["docker_volumes_enabled"] = bool(policy.get("docker_volumes_enabled", False))
    cfg["backup"]["exclude_patterns"] = list(policy.get("exclude_patterns", []))


EXCLUDE_PATTERN_MAX_LENGTH = 300


def normalized_exclude_pattern(value: str) -> str:
    """Return a policy exclusion in its canonical form or raise ValueError.

    A pattern starting with / is an absolute path below a backup source; any
    other pattern matches a name or the end of a path at any depth. *, ? and
    [...] are wildcards that never cross a /. ** and backslashes are refused
    because tar and rsync would read them differently.
    """
    pattern = value.strip()
    if len(pattern) > 1:
        pattern = pattern.rstrip("/")
    parts = pattern.lstrip("/").split("/")
    if (
        not pattern or pattern == "/" or len(pattern) > EXCLUDE_PATTERN_MAX_LENGTH
        or any(ord(char) < 32 or char in "\\\x7f" for char in pattern)
        or "**" in pattern or any(part in {"", ".", ".."} for part in parts)
    ):
        raise ValueError(f"ungueltiges Ausschlussmuster: {value!r}")
    return pattern


def configured_exclude_patterns(cfg: dict[str, Any]) -> list[str]:
    raw = cfg["backup"].get("exclude_patterns", [])
    if not isinstance(raw, list):
        raise ValueError("exclude_patterns muss eine Liste sein")
    patterns: list[str] = []
    for item in raw:
        pattern = normalized_exclude_pattern(str(item))
        if pattern not in patterns:
            patterns.append(pattern)
    return patterns


def exclusions_for_source(source: str, patterns: list[str]) -> tuple[list[str], list[str], list[str]]:
    """Split the policy exclusions that apply to one source.

    Returns the absolute patterns rewritten relative to the source, the
    patterns that match at any depth, and the original patterns that apply.
    A pattern that would cover the source itself is skipped with a warning:
    leaving out a whole configured folder is what removing it is for.
    """
    base = [part for part in source.split("/") if part]
    leaf = base[-1]
    below: list[str] = []
    anywhere: list[str] = []
    applied: list[str] = []
    for pattern in patterns:
        if pattern.startswith("/"):
            parts = pattern[1:].split("/")
            if not all(fnmatch.fnmatchcase(name, part) for name, part in zip(base, parts)):
                continue
            if len(parts) <= len(base):
                LOG.warning("Ausschluss %s umfasst die ganze Quelle %s und wird dort nicht angewendet", pattern, source)
                continue
            below.append("/".join(parts[len(base):]))
        else:
            # tar sees the source's own name as the first path component, so a
            # pattern that matches it would empty the whole archive.
            if fnmatch.fnmatchcase(leaf, pattern.split("/")[0]):
                LOG.warning("Ausschluss %s trifft den Quellordner %s selbst und wird dort nicht angewendet", pattern, source)
                continue
            anywhere.append(pattern)
        applied.append(pattern)
    return below, anywhere, applied


def tar_exclude_args(leaf: str, data_directories: list[str], below: list[str], anywhere: list[str]) -> list[str]:
    """Build tar's exclude options; the matching options apply to the excludes after them."""
    args: list[str] = []
    if data_directories:
        args += ["--anchored", "--no-wildcards", *(f"--exclude={leaf}/{path}" for path in data_directories)]
    if below or anywhere:
        args += ["--wildcards", "--no-wildcards-match-slash"]
    if below:
        args += ["--anchored", *(f"--exclude={leaf}/{pattern}" for pattern in below)]
    if anywhere:
        args += ["--no-anchored", *(f"--exclude={pattern}" for pattern in anywhere)]
    return args


class BoundedLogHandler(logging.Handler):
    def __init__(self, max_bytes: int) -> None:
        super().__init__()
        self.max_bytes = max(16 * 1024, min(512 * 1024, int(max_bytes)))
        self.buffer = bytearray()
        self.truncated = False

    def emit(self, record: logging.LogRecord) -> None:
        self.acquire()
        try:
            encoded = (self.format(record) + "\n").encode("utf-8", "replace")
            self.buffer.extend(encoded)
            if len(self.buffer) > self.max_bytes:
                del self.buffer[: len(self.buffer) - self.max_bytes]
                self.truncated = True
        except Exception:
            self.handleError(record)
        finally:
            self.release()

    def snapshot(self) -> tuple[str, bool]:
        self.acquire()
        try:
            if self.truncated:
                marker = "[... ältere Logzeilen wegen Größenlimit entfernt ...]\n".encode("utf-8")
                available = max(0, self.max_bytes - len(marker))
                body = bytes(self.buffer[-available:]) if available else b""
                return marker.decode("utf-8") + body.decode("utf-8", "ignore"), True
            return bytes(self.buffer).decode("utf-8", "replace"), False
        finally:
            self.release()


def setup_logging(cfg: dict[str, Any] | None = None) -> None:
    global PORTAL_LOG_HANDLER
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(line_buffering=True)
    log_cfg = (cfg or {}).get("logging", {})
    level_name = str(log_cfg.get("level", "INFO")).upper()
    level = getattr(logging, level_name, logging.INFO)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%dT%H:%M:%S%z")
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(level)
    if bool(log_cfg.get("local_enabled", True)):
        stream = logging.StreamHandler(sys.stdout)
        stream.setFormatter(formatter)
        root.addHandler(stream)
    PORTAL_LOG_HANDLER = None
    if bool(log_cfg.get("portal_enabled", False)):
        PORTAL_LOG_HANDLER = BoundedLogHandler(int(log_cfg.get("portal_max_bytes", 262144)))
        PORTAL_LOG_HANDLER.setFormatter(formatter)
        root.addHandler(PORTAL_LOG_HANDLER)


def failure_reason(exc: BaseException) -> str:
    """Name why a command failed in one line, without the command line itself."""
    lines = [line.strip() for line in (getattr(exc, "stderr", "") or str(exc)).splitlines() if line.strip()]
    return lines[-1][:300] if lines else "unbekannter Fehler"


def run(
    args: list[str],
    *,
    input_text: str | None = None,
    capture: bool = False,
    timeout: float | None = None,
    check: bool = True,
    tolerated_exit_codes: frozenset[int] = frozenset(),
) -> subprocess.CompletedProcess[str]:
    LOG.debug("run: %s", shlex.join(args))
    proc = subprocess.run(
        args,
        input=input_text,
        text=True,
        # One odd byte, say in a crontab comment, must not end the backup.
        errors="replace",
        capture_output=capture,
        timeout=timeout,
        check=False,
    )
    if proc.returncode in tolerated_exit_codes:
        LOG.info("%s endete mit Status %d (toleriert)", args[0], proc.returncode)
    elif check and proc.returncode != 0:
        stderr = (proc.stderr or "").strip() if capture else ""
        error = RuntimeError(
            f"Befehl fehlgeschlagen ({proc.returncode}): {shlex.join(args)}{': ' + stderr if stderr else ''}"
        )
        # What the program said, apart from its command line, for a one-line reason.
        error.stderr = stderr  # type: ignore[attr-defined]
        raise error
    return proc


def ssh_options(cfg: dict[str, Any]) -> list[str]:
    control_path = str(cfg["backup"].get("ssh_control_path", "/run/raven-backup-ssh-%C"))
    return [
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=20",
        "-o", "ConnectionAttempts=3",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=4",
        "-o", "Compression=yes",
        "-o", "ControlMaster=auto",
        "-o", "ControlPersist=300",
        "-o", f"ControlPath={control_path}",
    ]


def direct_ssh_command(direct: dict[str, Any], remote_command: str) -> list[str]:
    """Return the ssh call that hands one order to the receiver of a storage target."""
    folder = direct["folder"]
    return [
        "/usr/bin/ssh", "-F", "none", "-p", str(direct["port"]), "-l", direct["user"], "-i", f"{folder}/key",
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={folder}/known_hosts",
        "-o", "GlobalKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=20",
        "-o", "ConnectionAttempts=3",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=4",
        "-o", "ControlMaster=auto",
        "-o", "ControlPersist=300",
        "-o", f"ControlPath={folder}/ssh",
        direct["host"], remote_command,
    ]


def direct_path(cfg: dict[str, Any], path: str) -> str:
    """Return the place of an artefact within its run, quoted for the receiver."""
    return shlex.quote(path.removeprefix(cfg["direct"]["run_dir"] + "/"))


def ssh_command(cfg: dict[str, Any], remote_command: str) -> list[str]:
    if cfg.get("direct"):
        return direct_ssh_command(cfg["direct"], remote_command)
    return ["/usr/bin/ssh", *ssh_options(cfg), str(cfg["backup"]["ssh_target"]), remote_command]


def ssh(
    cfg: dict[str, Any],
    remote_command: str,
    *,
    input_text: str | None = None,
    capture: bool = False,
    timeout: float | None = None,
) -> subprocess.CompletedProcess[str]:
    return run(
        ssh_command(cfg, remote_command),
        input_text=input_text,
        capture=capture,
        timeout=timeout,
    )


def effective_ssh_config(target: str) -> dict[str, str]:
    proc = run(["/usr/bin/ssh", "-G", target], capture=True, timeout=15)
    parsed: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        key, _, value = line.partition(" ")
        if key and value and key not in parsed:
            parsed[key] = value.strip()
    return parsed


def command_exists(command: str) -> bool:
    return subprocess.run(["/usr/bin/sh", "-c", f"command -v {shlex.quote(command)} >/dev/null 2>&1"]).returncode == 0


# The MariaDB of the host itself, reached on its socket as root through unix_socket authentication.
# Preflight puts in the client and dump programs it finds on the host.
LOCAL_MARIADB: dict[str, Any] = {
    "name": "local",
    "kind": "local",
    "label": "lokale MariaDB",
    "client": "/usr/bin/mariadb",
    "dump": "/usr/bin/mariadb-dump",
    "connection": ["--protocol=socket"],
    "flavor": "mariadb",
}
# A server installed on the host leaves its program here even while it is
# stopped, so a stopped server fails the run instead of being left out.
MARIADB_SERVER_PROGRAMS = ("/usr/sbin/mariadbd", "/usr/sbin/mysqld", "/usr/libexec/mysqld")
MARIADB_SERVER_PROCESSES = {"mariadbd", "mysqld"}
# MariaDB's own names first; mysql and mysqldump are the drop-ins of MySQL
# hosts and of MariaDB's compatibility links.
MARIADB_CLIENT_PROGRAMS = ("mariadb", "mysql")
MARIADB_DUMP_PROGRAMS = ("mariadb-dump", "mysqldump")
AGENT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


def host_runs_mariadb(proc: Path = Path("/proc")) -> bool:
    """Tell whether a mariadbd or mysqld of the host itself runs, not one of a container.

    Container processes are visible in the host's /proc as well; they live in
    a mount namespace of their own. Where namespaces cannot be read every
    server process counts as the host's.
    """
    try:
        own_namespace: str | None = os.readlink(proc / "self" / "ns" / "mnt")
    except OSError:
        own_namespace = None
    for comm in proc.glob("[0-9]*/comm"):
        try:
            if comm.read_text(encoding="utf-8", errors="replace").strip() not in MARIADB_SERVER_PROCESSES:
                continue
            if own_namespace is None or os.readlink(comm.parent / "ns" / "mnt") == own_namespace:
                return True
        except OSError:
            continue
    return False


def local_mariadb_server() -> str | None:
    """Name what shows a MariaDB or MySQL server on the host itself, or None without one.

    The host is asked on every run rather than trusting what onboarding saw:
    a server removed later is no longer backed up and fails nothing, one
    installed later is backed up from its first run. Servers in containers
    are found separately and dumped with their own programs.
    """
    for program in MARIADB_SERVER_PROGRAMS:
        if Path(program).exists():
            return program
    return "laufender Serverprozess" if host_runs_mariadb() else None


def local_mariadb_tools() -> tuple[str | None, str | None]:
    """Find the client and dump programs for the host's own server, MariaDB's names before MySQL's."""
    def first(names: tuple[str, ...]) -> str | None:
        return next((found for found in (shutil.which(name, path=AGENT_PATH) for name in names) if found), None)
    return first(MARIADB_CLIENT_PROGRAMS), first(MARIADB_DUMP_PROGRAMS)


def mariadb_dump_flavor(dump: str) -> str:
    """Tell MariaDB's dump program from MySQL's: only MariaDB's can export users and grants."""
    proc = run([dump, "--version"], capture=True, timeout=30, check=False)
    return "mariadb" if "mariadb" in (proc.stdout + proc.stderr).lower() else "mysql"
# The root password of a container stays in the container: it is read there
# from MARIADB_ROOT_PASSWORD or MYSQL_ROOT_PASSWORD, or the file a *_FILE
# variable names, and handed to the client as MYSQL_PWD. It never appears on a
# command line, in the agent's memory or in a log. Without one the client
# still tries, since root may log in through unix_socket authentication.
MARIADB_DOCKER_WRAPPER = (
    'pw=; '
    'if [ -n "${MARIADB_ROOT_PASSWORD_FILE:-}" ] && [ -r "$MARIADB_ROOT_PASSWORD_FILE" ]; then '
    'pw=$(cat "$MARIADB_ROOT_PASSWORD_FILE"); '
    'elif [ -n "${MYSQL_ROOT_PASSWORD_FILE:-}" ] && [ -r "$MYSQL_ROOT_PASSWORD_FILE" ]; then '
    'pw=$(cat "$MYSQL_ROOT_PASSWORD_FILE"); '
    'elif [ -n "${MARIADB_ROOT_PASSWORD:-}" ]; then pw=$MARIADB_ROOT_PASSWORD; '
    'elif [ -n "${MYSQL_ROOT_PASSWORD:-}" ]; then pw=$MYSQL_ROOT_PASSWORD; fi; '
    'if [ -n "$pw" ]; then MYSQL_PWD=$pw; export MYSQL_PWD; fi; unset pw; '
    'exec "$0" --user=root "$@"'
)


def mariadb_command(instance: dict[str, Any] | None, tool: str, *args: str) -> list[str]:
    """Return the command that runs the client or the dump program of a MariaDB/MySQL server."""
    instance = instance or LOCAL_MARIADB
    program = instance[tool]
    if instance["kind"] == "docker":
        return [
            "/usr/bin/docker", "exec", instance["container"], "sh", "-c", MARIADB_DOCKER_WRAPPER,
            program, *instance["connection"], *args,
        ]
    return [program, *instance["connection"], *args]


def mariadb_query(
    sql: str, *, database: str | None = None, instance: dict[str, Any] | None = None,
) -> list[list[str]]:
    args = ["--batch", "--skip-column-names"]
    if database:
        args.extend(["--database", database])
    args.extend(["--execute", sql])
    proc = run(mariadb_command(instance, "client", *args), capture=True, timeout=120)
    return [line.split("\t") for line in proc.stdout.splitlines() if line]


def require_programs(names: list[str]) -> None:
    missing = [name for name in names if not command_exists(name)]
    if missing:
        raise RuntimeError("fehlende Programme: " + ", ".join(missing))


def find_local_mariadb_tools(server: str) -> None:
    """Put the client and dump programs for the host's own server into ``LOCAL_MARIADB``."""
    client, dump = local_mariadb_tools()
    if not client or not dump:
        absent = [names for names, found in (("mariadb/mysql", client), ("mariadb-dump/mysqldump", dump)) if not found]
        raise RuntimeError(
            f"lokaler MariaDB-Server vorhanden ({server}), aber es fehlen {', '.join(absent)}; "
            "nur den Client nachinstallieren: apt-get install --no-install-recommends --no-remove mariadb-client"
        )
    LOCAL_MARIADB.update(client=client, dump=dump, flavor="mariadb")


def check_local_mariadb() -> str:
    """Return the version of the host's own server and note whether it is MariaDB or MySQL."""
    version = mariadb_query("SELECT VERSION()")
    if not version:
        raise RuntimeError("lokale MariaDB ist nicht per Unix-Socket erreichbar")
    if not ("mariadb" in version[0][0].lower() and mariadb_dump_flavor(LOCAL_MARIADB["dump"]) == "mariadb"):
        LOCAL_MARIADB["flavor"] = "mysql"
    return version[0][0]


def check_source(cfg: dict[str, Any]) -> str:
    """Check that this is still the host that was onboarded and return its name."""
    actual_source = socket.getfqdn()
    expected_source = str(cfg["backup"]["expected_source_hostname"])
    if actual_source != expected_source:
        raise RuntimeError(f"Quellhostname geaendert: {actual_source!r}, erwartet {expected_source!r}")
    return actual_source


def check_ssh_alias(cfg: dict[str, Any]) -> dict[str, str]:
    """Check that the SSH configuration leads to the expected account and return host name, user and port."""
    backup = cfg["backup"]
    target = str(backup["ssh_target"])
    effective = effective_ssh_config(target)
    expected_values = {
        "hostname": str(backup["expected_ssh_hostname"]),
        "user": str(backup["expected_ssh_user"]),
        "port": str(backup["expected_ssh_port"]),
    }
    for key, expected in expected_values.items():
        actual = effective.get(key)
        if actual != expected:
            raise RuntimeError(f"SSH-Alias {target!r}: {key}={actual!r}, erwartet {expected!r}")
    return expected_values


def check_connection(cfg: dict[str, Any]) -> tuple[str, dict[str, str], str, int]:
    """Check that this is the onboarded host and that SSH ends at the expected account of the backup server.

    Returns the own host name, the checked SSH values, the home on the target
    and the free bytes there.
    """
    backup = cfg["backup"]
    actual_source = check_source(cfg)
    expected_values = check_ssh_alias(cfg)
    try:
        probe = ssh(cfg, "hostname; pwd; df -PB1 . | tail -n 1", capture=True, timeout=60)
    except RuntimeError as exc:
        if "Permission denied" not in str(exc):
            raise
        raise RuntimeError(
            "der Backup-Server laesst diesen Server nicht direkt anmelden; nimmt er nur noch ueber den Empfaenger an, ist "
            "das richtig so: Zugang gibt es dann je Auftrag, und --force fordert einen an") from exc
    lines = probe.stdout.splitlines()
    if len(lines) < 3:
        raise RuntimeError("ungueltige Antwort beim SSH-Preflight")
    remote_hostname, remote_home = lines[0].strip(), lines[1].strip()
    if remote_hostname != str(backup["expected_remote_hostname"]):
        raise RuntimeError(
            f"falscher SSH-Zielhost: {remote_hostname!r}, erwartet {backup['expected_remote_hostname']!r}"
        )
    if remote_home != str(backup["expected_remote_home"]):
        raise RuntimeError(f"falsches Remote-Home: {remote_home!r}, erwartet {backup['expected_remote_home']!r}")
    try:
        available_bytes = int(lines[2].split()[3])
    except (IndexError, ValueError) as exc:
        raise RuntimeError("freier Zielspeicher konnte nicht ermittelt werden") from exc
    return actual_source, expected_values, remote_home, available_bytes


def check_free_space(cfg: dict[str, Any], available_bytes: int, estimated_bytes: int) -> int:
    """Refuse a run that might not fit on the target and return the reserve that has to stay free."""
    minimum_free = int(cfg["backup"].get("min_remote_free_bytes", 20 * 1024**3))
    required_free = minimum_free + estimated_bytes
    if available_bytes < required_free:
        raise RuntimeError(
            f"zu wenig freier Zielspeicher: {format_size(available_bytes)} vorhanden, "
            f"mindestens {format_size(required_free)} fuer Worst-Case-Backup plus Reserve erforderlich"
        )
    return minimum_free


def inspect_source(cfg: dict[str, Any]) -> dict[str, Any]:
    """Look at everything on this host that a run depends on, without the place the backup goes to."""
    backup = cfg["backup"]
    mariadb_policy_databases, mariadb_policy_users = mariadb_policy_flags(backup)
    # Whether the host runs a MariaDB of its own is asked now, not taken from
    # onboarding; the backup of the local server below follows this answer.
    local_server = local_mariadb_server() if mariadb_policy_databases or mariadb_policy_users else None
    mariadb_databases_enabled = local_server is not None and mariadb_policy_databases
    mariadb_users_enabled = local_server is not None and mariadb_policy_users
    mariadb_enabled = mariadb_databases_enabled or mariadb_users_enabled
    backup["mariadb_databases_enabled"] = mariadb_databases_enabled
    backup["mariadb_users_enabled"] = mariadb_users_enabled
    backup["mariadb_enabled"] = mariadb_enabled
    if not local_server and backup.get("mariadb_available") and (mariadb_policy_databases or mariadb_policy_users):
        LOG.info("Keine lokale MariaDB mehr auf dem Host; nur Container werden nach MariaDB durchsucht")
    postgresql_enabled = bool(backup.get("postgresql_databases_enabled", False)) or bool(
        backup.get("postgresql_roles_enabled", False)
    )
    required = ["ssh", "zstd", "du"]
    configured_exclude_patterns(cfg)
    if configured_backup_paths(cfg):
        required.append("tar")
    require_programs(required)
    if local_server and mariadb_enabled:
        find_local_mariadb_tools(local_server)
    actual_source = check_source(cfg)
    version = check_local_mariadb() if mariadb_enabled else "deaktiviert"
    mariadb_containers, mariadb_skipped = (
        docker_mariadb_instances() if mariadb_policy_databases or mariadb_policy_users else ([], [])
    )
    postgres, postgres_skipped = postgres_instances() if postgresql_enabled else ([], [])
    in_containers = [item for item in mariadb_containers + postgres if item.get("container")]
    if in_containers:
        containers = docker_containers() or {}
        for instance in in_containers:
            instance["container_id"] = containers.get(instance["container"])
    excluded_paths = dumped_data_directories(cfg, postgres)
    source_estimated_bytes = 0
    for item in configured_backup_paths(cfg):
        source = item["source_path"]
        source_estimated_bytes += source_bytes(source)
        for path in excluded_below(source, excluded_paths):
            source_estimated_bytes -= folder_bytes(f"{source}/{path}")
    volumes = plan_docker_volumes(
        cfg, excluded_paths + mariadb_data_directories(cfg, mariadb_containers),
    ) if bool(backup.get("docker_volumes_enabled", False)) else []
    source_estimated_bytes += sum(int(item.get("logical_bytes", 0)) for item in volumes)
    database_estimated_bytes = 0
    if mariadb_databases_enabled:
        db_size_rows = mariadb_query(
            "SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables "
            "WHERE table_schema NOT IN ('information_schema','performance_schema','mysql','sys')"
        )
        database_estimated_bytes = int(db_size_rows[0][0])
    if mariadb_policy_databases:
        for instance in mariadb_containers:
            database_estimated_bytes += estimated_database_bytes(instance, database_inventory)
    if bool(backup.get("postgresql_databases_enabled", False)):
        for instance in postgres:
            database_estimated_bytes += estimated_database_bytes(instance, postgres_database_inventory)
    return {
        "source": actual_source,
        "estimated_upper_bound": source_estimated_bytes + database_estimated_bytes,
        "mariadb_version": version,
        "mariadb_enabled": mariadb_enabled,
        "mariadb_databases_enabled": mariadb_databases_enabled,
        "mariadb_users_enabled": mariadb_users_enabled,
        "mariadb_instances": mariadb_containers,
        "mariadb_skipped": mariadb_skipped,
        "postgresql_instances": postgres,
        "postgresql_skipped": postgres_skipped,
        "docker_volumes": volumes,
        "mariadb_text": ", ".join(
            ([f"lokal {version}"] if mariadb_enabled and mariadb_containers else [version])
            + [f"{item['label']} {item['version']}" for item in mariadb_containers]
        ) if mariadb_enabled or mariadb_containers else (
            "keine Instanz gefunden" if mariadb_policy_databases or mariadb_policy_users else "deaktiviert"
        ),
        "postgresql_text": ", ".join(f"{item['label']} {item['version']}" for item in postgres)
        or ("keine Instanz gefunden" if postgresql_enabled else "deaktiviert"),
    }


def preflight(cfg: dict[str, Any]) -> dict[str, Any]:
    found = inspect_source(cfg)
    estimated_upper_bound = found["estimated_upper_bound"]
    remote_home = str(cfg["backup"]["expected_remote_home"])
    if cfg.get("direct") and direct_ready(cfg, estimated_upper_bound):
        place = cfg["direct"]["target"]
    else:
        expected_values, remote_home, available_bytes = check_connection(cfg)[1:]
        minimum_free = check_free_space(cfg, available_bytes, estimated_upper_bound)
        place = (
            f"{expected_values['user']}@{expected_values['hostname']}:{expected_values['port']} remote_home={remote_home} "
            f"free={format_size(available_bytes)} reserve={format_size(minimum_free)}"
        )
    LOG.info(
        "Preflight OK: source=%s target=%s estimated=%s mariadb=%s postgresql=%s",
        found["source"], place, format_size(estimated_upper_bound), found["mariadb_text"], found["postgresql_text"],
    )
    return {**found, "remote_home": remote_home}


def post_status(cfg: dict[str, Any], event: str, payload: dict[str, Any]) -> bool:
    status_cfg = cfg.get("status", {})
    if not bool(status_cfg.get("enabled", False)):
        return False
    endpoint = str(status_cfg.get("endpoint", "")).strip()
    token = str(status_cfg.get("token", "")).strip()
    if not endpoint or not token:
        LOG.warning("Status-Reporting aktiviert, aber endpoint/token fehlt")
        return False
    enriched_payload = dict(payload)
    if CURRENT_COMMAND_ID is not None:
        enriched_payload.setdefault("command_id", CURRENT_COMMAND_ID)
    body = json.dumps({"event": event, "payload": enriched_payload}, ensure_ascii=False).encode("utf-8", "replace")
    request = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=float(status_cfg.get("timeout_seconds", 15))) as response:
            if response.status >= 300:
                raise RuntimeError(f"HTTP {response.status}")
        return True
    except Exception as exc:
        LOG.warning("Status-Reporting (%s) fehlgeschlagen: %s", event, exc)
        return False


def status_api_post(
    cfg: dict[str, Any], endpoint: str, payload: dict[str, Any], timeout: float | None = None,
) -> dict[str, Any]:
    status_cfg = cfg.get("status", {})
    token = str(status_cfg.get("token", "")).strip()
    if not endpoint or not token:
        raise RuntimeError("Portal-Endpoint oder Agent-Token fehlt")
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8", "replace"),
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=timeout or float(status_cfg.get("timeout_seconds", 15))) as response:
        if response.status >= 300:
            raise RuntimeError(f"Portal antwortet mit HTTP {response.status}")
        return json.loads(response.read().decode("utf-8"))


def apply_config_update(cfg: dict[str, Any], config_path: str, update: dict[str, Any]) -> None:
    try:
        expected_version = int(update["version"])
        decoded = base64.b64decode(str(update["content_b64"]), validate=True)
        parsed = tomllib.loads(decoded.decode("utf-8"))
    except (KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise RuntimeError("Portal lieferte eine ungueltige Agent-Konfiguration") from exc
    if int(parsed.get("backup", {}).get("config_version", -1)) != expected_version:
        raise RuntimeError("Versionsnummer der Portal-Konfiguration ist inkonsistent")
    write_private_file(Path(config_path), decoded, 0o600)
    cfg.clear()
    cfg.update(parsed)
    LOG.info("Agent-Konfiguration auf Portal-Version %s aktualisiert", expected_version)


def script_path() -> Path:
    return Path(__file__).resolve()


def script_digest() -> str:
    return hashlib.sha256(script_path().read_bytes()).hexdigest()


def write_private_file(path: Path, payload: bytes, mode: int) -> None:
    """Replace a file atomically without ever following a symlink."""
    if path.is_symlink():
        raise RuntimeError(f"Datei darf kein Symlink sein: {path}")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.raven-{os.getpid()}.tmp")
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def apply_script_update(update: dict[str, Any]) -> None:
    """Store a newer agent script; the next scheduled run executes it."""
    try:
        expected_digest = str(update["sha256"]).strip().lower()
        decoded = base64.b64decode(str(update["content_b64"]), validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise RuntimeError("Portal lieferte ein ungueltiges Agent-Skript") from exc
    if hashlib.sha256(decoded).hexdigest() != expected_digest:
        raise RuntimeError("Pruefsumme des ausgelieferten Agent-Skripts stimmt nicht")
    if not decoded.startswith(b"#!"):
        raise RuntimeError("Ausgeliefertes Agent-Skript hat keinen Interpreter-Header")
    write_private_file(script_path(), decoded, 0o700)
    LOG.info("Agent-Skript auf Portal-Version %s aktualisiert; gilt ab dem naechsten Lauf", expected_digest[:12])


def state_file(cfg: dict[str, Any]) -> Path:
    return Path(str(cfg.get("backup", {}).get("state_path", DEFAULT_STATE_PATH)))


def load_agent_state(cfg: dict[str, Any]) -> dict[str, Any]:
    try:
        state = json.loads(state_file(cfg).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


def record_successful_backup(cfg: dict[str, Any], report: dict[str, Any]) -> None:
    """Remember the last success locally so the agent can judge the interval itself."""
    state = load_agent_state(cfg)
    state.update(
        {
            "last_success_at": str(report.get("finished_at") or datetime.now().astimezone().isoformat()),
            "last_run_id": str(report.get("run_id", "")),
            "policy_id": report.get("policy", {}).get("id"),
        }
    )
    try:
        write_private_file(state_file(cfg), json.dumps(state, ensure_ascii=False).encode("utf-8"), 0o600)
    except (OSError, RuntimeError) as exc:
        LOG.warning("Lokaler Backup-Zustand konnte nicht gespeichert werden: %s", exc)


def parsed_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
    except (TypeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.astimezone()


def last_known_success(cfg: dict[str, Any], portal_schedule: dict[str, Any] | None) -> datetime | None:
    """Return the most recent successful backup known locally or reported by the portal."""
    candidates = [parsed_time(load_agent_state(cfg).get("last_success_at"))]
    if portal_schedule:
        candidates.append(parsed_time(portal_schedule.get("last_success_at")))
    known = [item for item in candidates if item]
    return max(known) if known else None


def interval_hours(cfg: dict[str, Any], portal_schedule: dict[str, Any] | None) -> int:
    source = portal_schedule if portal_schedule else cfg.get("schedule", {})
    try:
        hours = int(source.get("interval_hours", DEFAULT_INTERVAL_HOURS))
    except (TypeError, ValueError):
        hours = DEFAULT_INTERVAL_HOURS
    return hours if hours > 0 else DEFAULT_INTERVAL_HOURS


def backup_due(cfg: dict[str, Any], portal_schedule: dict[str, Any] | None) -> tuple[bool, str]:
    """Decide whether the configured interval has elapsed since the last success.

    The portal delivers the currently open slot with every poll, so a changed
    policy takes effect immediately. Without a portal answer the agent falls
    back to the interval of its own configuration.
    """
    last_success = last_known_success(cfg, portal_schedule)
    hours = interval_hours(cfg, portal_schedule)
    if last_success is None:
        return True, "noch kein erfolgreiches Backup vorhanden"
    current_slot = parsed_time((portal_schedule or {}).get("current_slot"))
    if current_slot is None:
        current_slot = datetime.now().astimezone() - timedelta(hours=hours)
        if last_success > current_slot:
            return False, (
                f"letztes erfolgreiches Backup {last_success.isoformat()} liegt weniger als "
                f"{hours} Stunden zurueck"
            )
        return True, f"letztes erfolgreiches Backup {last_success.isoformat()} ist aelter als {hours} Stunden"
    if last_success >= current_slot:
        next_due = (portal_schedule or {}).get("next_slot") or "unbekannt"
        return False, (
            f"Termin {current_slot.isoformat()} ist durch das Backup vom {last_success.isoformat()} "
            f"bereits erfuellt; naechster Termin {next_due}"
        )
    return True, f"Termin {current_slot.isoformat()} ist offen"


def poll_portal(cfg: dict[str, Any], config_path: str) -> dict[str, Any]:
    """Ask the portal for the live schedule, pending orders and agent updates."""
    status_cfg = cfg.get("status", {})
    if not bool(status_cfg.get("enabled", False)):
        raise RuntimeError("Zentrale Steuerung ist in [status] deaktiviert")
    endpoint = str(status_cfg.get("poll_endpoint", "")).strip()
    result = status_api_post(
        cfg,
        endpoint,
        {
            "hostname": socket.getfqdn(),
            "time": datetime.now(timezone.utc).isoformat(),
            "config_version": int(cfg["backup"].get("config_version", 0)),
            "mariadb_available": local_mariadb_server() is not None,
            "script_sha256": script_digest(),
            "features": AGENT_FEATURES,
        },
    )
    if isinstance(result.get("config_update"), dict):
        apply_config_update(cfg, config_path, result["config_update"])
    if isinstance(result.get("script_update"), dict):
        try:
            apply_script_update(result["script_update"])
        except (OSError, RuntimeError) as exc:
            LOG.warning("Agent-Skript konnte nicht aktualisiert werden: %s", exc)
    if result.get("action") not in {"none", "backup"}:
        raise RuntimeError("Portal lieferte eine unbekannte Anweisung")
    if result.get("action") == "backup" and not isinstance(result.get("command_id"), int):
        raise RuntimeError("Portal lieferte einen ungueltigen Backup-Auftrag")
    return result


def command_endpoint(cfg: dict[str, Any], command_id: int) -> str:
    return f"{str(cfg.get('status', {}).get('command_endpoint', '')).rstrip('/')}/{command_id}"


def post_command_state(
    cfg: dict[str, Any], command_id: int, status: str, *, run_id: str | None = None, message: str = ""
) -> bool:
    try:
        status_api_post(
            cfg,
            command_endpoint(cfg, command_id),
            {"status": status, "run_id": run_id, "message": message},
        )
        return True
    except Exception as exc:
        LOG.warning("Command-Status %s fuer Auftrag %s fehlgeschlagen: %s", status, command_id, exc)
        return False


def without_details(section: dict[str, Any] | None, *keys: str) -> dict[str, Any]:
    return {key: value for key, value in (section or {}).items() if key not in keys}


def compact_portal_report(report: dict[str, Any] | None, error: BaseException | None) -> dict[str, Any]:
    if report:
        mariadb = dict(report.get("mariadb", {}))
        mariadb.pop("databases", None)
        mariadb.pop("instances", None)
        postgresql = dict(report.get("postgresql", {}))
        postgresql.pop("instances", None)
        return {
            "status": report.get("status"),
            "run_id": report.get("run_id"),
            "duration_seconds": report.get("duration_seconds"),
            "logical_run_bytes": report.get("logical_run_bytes"),
            "protected_logical_bytes": report.get("protected_logical_bytes"),
            "previous_successful_backup": report.get("previous_successful_backup"),
            "policy": report.get("policy"),
            "classifications": report.get("classifications"),
            "filesystem": report.get("filesystem"),
            "mariadb": mariadb,
            "postgresql": postgresql,
            "crontab": report.get("crontab"),
            "sqlite": without_details(report.get("sqlite"), "files"),
            "docker_volumes": without_details(report.get("docker_volumes"), "volumes"),
        }
    if error:
        return {
            "status": "failure",
            "error_type": type(error).__name__,
            "error": str(error),
            "phase": CURRENT_PHASE,
        }
    return {}


def upload_agent_log(
    cfg: dict[str, Any], status: str, report: dict[str, Any] | None, error: BaseException | None
) -> bool:
    log_cfg = cfg.get("logging", {})
    if not bool(log_cfg.get("portal_enabled", False)) or PORTAL_LOG_HANDLER is None:
        return False
    endpoint = str(cfg.get("status", {}).get("log_endpoint", "")).strip()
    if not endpoint:
        LOG.warning("Portal-Logging aktiviert, aber log_endpoint fehlt")
        return False
    log_text, truncated = PORTAL_LOG_HANDLER.snapshot()
    payload = {
        "upload_id": LOG_UPLOAD_ID,
        "run_id": CURRENT_RUN_ID,
        "command_id": CURRENT_COMMAND_ID,
        "status": status,
        "source_hostname": socket.getfqdn(),
        "phase": CURRENT_PHASE,
        "started_at": ATTEMPT_STARTED_AT,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "log_level": str(log_cfg.get("level", "INFO")).upper(),
        "log_text": log_text,
        "truncated": truncated,
        "report": compact_portal_report(report, error),
    }
    try:
        status_api_post(cfg, endpoint, payload)
        return True
    except Exception as exc:
        LOG.warning("Dauerhaftes Agentenlog konnte nicht an das Portal gesendet werden: %s", exc)
        return False


def acquire_local_lock(cfg: dict[str, Any]) -> Any | None:
    path = str(cfg["backup"].get("local_lock_path", "/run/raven-backup-agent.lock"))
    handle = open(path, "a+", encoding="utf-8")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        handle.close()
        return None
    handle.seek(0)
    handle.truncate()
    handle.write(str(os.getpid()) + "\n")
    handle.flush()
    return handle


def retry(operation_name: str, attempts: int, function: Any) -> Any:
    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            return function()
        except Exception as exc:
            last_error = exc
            LOG.warning("%s fehlgeschlagen (Versuch %d/%d): %s", operation_name, attempt, attempts, exc)
            if attempt < attempts:
                time.sleep(min(30, 5 * attempt))
    raise RuntimeError(f"{operation_name} nach {attempts} Versuchen fehlgeschlagen: {last_error}")


def producer_shell(producer: list[str], tolerated_exit_codes: frozenset[int]) -> str:
    """Return the producer as shell code that reports tolerated exit codes as success.

    The status line goes to stderr, where the caller collects it, so the
    tolerated code is still visible in the log.
    """
    command = shlex.join(producer)
    if not tolerated_exit_codes:
        return command
    accepted = " ".join(str(code) for code in sorted(tolerated_exit_codes))
    return (
        f"{{ {command}; rc=$?; for ok in {accepted}; do "
        f"if [ \"$rc\" -eq \"$ok\" ]; then echo \"raven: producer exit $rc toleriert\" >&2; rc=0; fi; "
        f"done; exit $rc; }}"
    )


def run_pipeline(pipeline: str, timeout: int = STREAM_TIMEOUT_SECONDS) -> subprocess.CompletedProcess:
    """Run one shell pipeline; a stalled one dies as a whole so it releases the run lock."""
    process = subprocess.Popen(
        ["/usr/bin/bash", "-o", "pipefail", "-c", pipeline],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate()
        return subprocess.CompletedProcess(
            process.args, 124, stdout, f"{stderr}\nZeitlimit von {timeout} Sekunden ueberschritten"
        )
    return subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr)


PG_DUMP_CIRCULAR_FK = "there are circular foreign-key constraints"


def harmless_dump_diagnostics(lines: list[str]) -> bool:
    """Tell whether pg_dump only warned about circular foreign keys.

    TimescaleDB's catalog (hypertables, continuous aggregates) always has them.
    They matter for a --data-only dump; a full plain dump restores them fine.
    The table names follow the warning as "detail" lines, or indented before
    PostgreSQL 15, and two hints close the block.
    """
    in_block = False
    for line in lines:
        text = line.strip()
        if text.startswith("pg_dump:") and PG_DUMP_CIRCULAR_FK in text:
            in_block = True
            continue
        if in_block and (
            text.startswith("pg_dump: detail:")
            or re.match(r"^pg_dump:\s{2,}\S", line)
            or "--disable-triggers" in text
            or "instead of a --data-only dump" in text
        ):
            continue
        return False
    return in_block


def host_memory_bytes() -> int | None:
    try:
        with open("/proc/meminfo", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return None


def zstd_compress_command(level: int) -> str:
    """Return the zstd compressor for pipelines, sized to the host's memory.

    -T0 keeps the compressor in multithreaded mode even on one core, where it
    holds whole jobs in memory. On a host with little RAM that alone can push
    the backup over the limit, so there zstd runs single-threaded.
    """
    memory = host_memory_bytes()
    threads = "--single-thread" if memory is not None and memory < SMALL_HOST_MEMORY_BYTES else "-T0"
    return f"/usr/bin/zstd -q {threads} -{level}"


def note_stored(path: str, answer: str) -> None:
    """Keep what the receiver of a storage target said about a file it took."""
    told = re.fullmatch(r"stored ([0-9a-f]{64}) ([0-9]+)", (answer or "").strip())
    if not told:
        raise RuntimeError(f"Das Speicherziel hat {path} nicht bestaetigt")
    RUN_CONTENT_HASHES[path], RUN_FILE_SIZES[path] = told.group(1), int(told.group(2))


def put_file(cfg: dict[str, Any], path: str, content: bytes) -> None:
    """Write one small file straight to a storage target."""
    proc = subprocess.run(
        ssh_command(cfg, f"put {direct_path(cfg, path)} {len(content)}"), input=content, capture_output=True,
        timeout=300, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"{path} nicht geschrieben: {proc.stderr.decode('utf-8', 'replace').strip()[-500:]}")
    note_stored(path, proc.stdout.decode("utf-8", "replace"))
    if RUN_CONTENT_HASHES.pop(path) != hashlib.sha256(content).hexdigest():
        raise RuntimeError(f"{path} kam veraendert an")


def discard(cfg: dict[str, Any], path: str) -> None:
    """Remove a part of the run from the target, with everything that was noted about it."""
    if cfg.get("direct"):
        ssh(cfg, f"remove {direct_path(cfg, path)}", timeout=600)
    else:
        ssh(cfg, f"rm -rf -- {shlex.quote(path)}", timeout=600)
    for known in (RUN_CONTENT_HASHES, RUN_FILE_SIZES):
        for name in [name for name in known if name == path or name.startswith(path + "/")]:
            del known[name]


def stream_compressed(
    cfg: dict[str, Any], producer: list[str], remote_file: str, *, attempts: int,
    tolerated_exit_codes: frozenset[int] = frozenset(),
) -> None:
    """Stream one compressed artefact and record the checksum of what landed.

    The target hashes the temporary file before renaming it, so the content
    fingerprint costs one warm read instead of a second transfer, and a failed
    checksum keeps the incomplete file from being published. zstd -t reads the
    file back there: every frame carries a checksum of its content, so a damaged
    transfer fails here and not at the restore.
    """
    compression_level = int(cfg["backup"].get("zstd_level", 3))
    remote_tmp = remote_file + ".partial"
    remote_write = (
        f"umask 077; mkdir -p {shlex.quote(str(Path(remote_file).parent))}; "
        f"cat > {shlex.quote(remote_tmp)} && zstd -tq < {shlex.quote(remote_tmp)} && "
        f"sha256sum -- {shlex.quote(remote_tmp)} && "
        f"mv -f {shlex.quote(remote_tmp)} {shlex.quote(remote_file)}"
    )
    if cfg.get("direct"):
        # The receiver does the same and answers with the checksum and the size.
        remote_write = f"put {direct_path(cfg, remote_file)}"
    pipeline = (
        f"{producer_shell(producer, tolerated_exit_codes)} | {zstd_compress_command(compression_level)} | "
        f"{shlex.join(ssh_command(cfg, remote_write))}"
    )

    def attempt() -> None:
        proc = run_pipeline(pipeline)
        diagnostics = [line for line in (proc.stderr or "").splitlines() if line.strip()]
        if proc.returncode != 0:
            try:
                ssh(
                    cfg,
                    f"remove {direct_path(cfg, remote_file)}" if cfg.get("direct")
                    else f"rm -f -- {shlex.quote(remote_tmp)} {shlex.quote(remote_file)}",
                    timeout=60,
                )
            except Exception as exc:
                LOG.warning("Teildatei %s konnte nicht entfernt werden: %s", remote_tmp, exc)
            detail = "; ".join(diagnostics[-5:])
            raise RuntimeError(
                f"Streaming-Pipeline endete mit Status {proc.returncode}" + (f": {detail}" if detail else "")
            )
        if diagnostics and harmless_dump_diagnostics(diagnostics):
            LOG.info(
                "%s geschrieben; pg_dump meldet zirkulaere Fremdschluessel (bei TimescaleDB normal, "
                "fuer einen vollstaendigen Dump unkritisch)", remote_file,
            )
        elif diagnostics:
            shown = diagnostics[:20]
            LOG.warning(
                "%s mit %d Hinweisen geschrieben:\n%s%s",
                remote_file, len(diagnostics), "\n".join(shown),
                f"\n... {len(diagnostics) - len(shown)} weitere" if len(diagnostics) > len(shown) else "",
            )
        if cfg.get("direct"):
            note_stored(remote_file, proc.stdout)
            return
        digest = (proc.stdout or "").split(maxsplit=1)
        if digest and re.fullmatch(r"[0-9a-f]{64}", digest[0]):
            RUN_CONTENT_HASHES[remote_file] = digest[0]
        else:
            LOG.warning("Keine Pruefsumme fuer %s erhalten", remote_file)

    retry(f"Stream {remote_file}", attempts, attempt)


ARCHIVE_INDEX_SUFFIX = ".index.zst"


def upload_archive_index(cfg: dict[str, Any], index_file: str, archive: str, archive_bytes: int) -> None:
    """Store the member list of a tar archive next to it, as ``<archive>.index.zst``.

    The first line names the archive's size and checksum, so the portal uses
    the list only for exactly this archive. A missing list costs the portal a
    slow read later, never the backup: failures are only logged.
    """
    try:
        if os.path.getsize(index_file) == 0:
            return
        header = json.dumps({
            "raven_archive_index": 1,
            "archive_bytes": archive_bytes,
            "archive_sha256": RUN_CONTENT_HASHES.get(archive, ""),
        }, sort_keys=True)
        remote_file = archive + ARCHIVE_INDEX_SUFFIX
        remote_tmp = remote_file + ".partial"
        remote_write = (
            f"umask 077; cat > {shlex.quote(remote_tmp)} && mv -f {shlex.quote(remote_tmp)} {shlex.quote(remote_file)}"
        )
        if cfg.get("direct"):
            remote_write = f"put {direct_path(cfg, remote_file)}"
        pipeline = (
            f"{{ printf '%s\\n' {shlex.quote(header)}; cat -- {shlex.quote(index_file)}; }} | "
            f"{zstd_compress_command(3)} | {shlex.join(ssh_command(cfg, remote_write))}"
        )
        proc = run_pipeline(pipeline, timeout=3600)
        if proc.returncode != 0:
            detail = "; ".join(line for line in (proc.stderr or "").splitlines() if line.strip())[-500:]
            raise RuntimeError(f"Status {proc.returncode}" + (f": {detail}" if detail else ""))
        if cfg.get("direct"):
            note_stored(remote_file, proc.stdout)
            # The checksums name what was backed up; the list is only an aid.
            del RUN_CONTENT_HASHES[remote_file]
    except Exception as exc:
        LOG.warning("Inhaltsverzeichnis fuer %s nicht abgelegt, das Portal liest das Archiv selbst: %s", archive, exc)
        if cfg.get("direct"):
            try:
                # It may have arrived all the same, and then it would be missing in the list of files.
                discard(cfg, archive + ARCHIVE_INDEX_SUFFIX)
            except Exception as problem:
                LOG.warning("Inhaltsverzeichnis am Speicherziel nicht entfernt: %s", problem)


def remote_file_size(cfg: dict[str, Any], remote_file: str) -> int:
    if cfg.get("direct"):
        return RUN_FILE_SIZES[remote_file]
    proc = ssh(cfg, f"stat -c %s -- {shlex.quote(remote_file)}", capture=True, timeout=60)
    return int(proc.stdout.strip())


def database_inventory(instance: dict[str, Any] | None = None) -> tuple[list[str], dict[str, int]]:
    databases = [
        row[0] for row in mariadb_query("SHOW DATABASES", instance=instance) if row[0] not in SYSTEM_DATABASES
    ]
    sizes = {name: 0 for name in databases}
    rows = mariadb_query(
        "SELECT table_schema,COALESCE(SUM(data_length+index_length),0) "
        "FROM information_schema.tables "
        "WHERE table_schema NOT IN ('information_schema','performance_schema','mysql','sys') "
        "GROUP BY table_schema",
        instance=instance,
    )
    for name, value in rows:
        if name in sizes:
            sizes[name] = int(value)
    return sorted(databases), sizes


# The database is always named positionally, never via --databases: that keeps
# CREATE DATABASE and USE out of the dump, so it restores into any target schema.
def dump_schema(
    cfg: dict[str, Any], db: str, db_dir: str, attempts: int, instance: dict[str, Any] | None = None,
) -> int:
    producer = mariadb_command(
        instance, "dump", "--skip-comments", "--hex-blob",
        "--routines", "--events", "--triggers", "--no-data", db,
    )
    destination = f"{db_dir}/schema.sql.zst"
    stream_compressed(cfg, producer, destination, attempts=attempts)
    return remote_file_size(cfg, destination)


def dump_database_data(
    cfg: dict[str, Any], db: str, db_dir: str, attempts: int, instance: dict[str, Any] | None = None,
) -> int:
    producer = mariadb_command(
        instance, "dump", "--skip-comments", "--hex-blob",
        "--single-transaction", "--quick", "--no-create-info", "--skip-triggers", db,
    )
    destination = f"{db_dir}/data.sql.zst"
    stream_compressed(cfg, producer, destination, attempts=attempts)
    return remote_file_size(cfg, destination)


def dump_database_by_table(
    cfg: dict[str, Any], db: str, db_dir: str, attempts: int, instance: dict[str, Any] | None = None,
) -> tuple[int, int]:
    rows = mariadb_query("SHOW FULL TABLES WHERE Table_type IN ('BASE TABLE','SYSTEM VERSIONED')", database=db, instance=instance)
    table_count = 0
    compressed_bytes = 0
    for row in rows:
        table = row[0]
        safe_name = quote(table, safe="._-")
        destination = f"{db_dir}/tables/{safe_name}.sql.zst"
        producer = mariadb_command(
            instance, "dump", "--skip-comments", "--hex-blob",
            "--single-transaction", "--quick", "--no-create-info", "--skip-triggers", db, table,
        )
        stream_compressed(cfg, producer, destination, attempts=attempts)
        compressed_bytes += remote_file_size(cfg, destination)
        table_count += 1
    return table_count, compressed_bytes


def chosen_databases(databases: list[str], only: list[str] | None, label: str) -> list[str]:
    """Return the databases to dump: all, or the named ones, each of which has to exist."""
    if only is None:
        return databases
    missing = sorted(set(only) - set(databases))
    if missing:
        raise RuntimeError(f"Datenbank fehlt auf {label}: {', '.join(missing)}")
    return [name for name in databases if name in only]


def backup_databases(
    cfg: dict[str, Any], run_dir: str, instance: dict[str, Any] | None = None, only: list[str] | None = None,
) -> dict[str, Any]:
    """Dump one MariaDB/MySQL server: the host's own under database/, a container under mariadb/<instanz>/.

    Both use the same layout and the same policy switches; the local server is
    additionally gated by whether the host has one at all.
    """
    backup = cfg["backup"]
    attempts = int(backup.get("stream_attempts", 2))
    split_threshold = int(backup.get("database_split_threshold_bytes", 2 * 1024**3))
    if instance is None:
        legacy_enabled = bool(backup.get("mariadb_enabled", True))
        databases_enabled = bool(backup.get("mariadb_databases_enabled", legacy_enabled))
        users_enabled = bool(backup.get("mariadb_users_enabled", legacy_enabled))
        base = f"{run_dir}/database"
    else:
        databases_enabled, users_enabled = mariadb_policy_flags(backup)
        base = f"{run_dir}/mariadb/{instance['name']}"
    label = (instance or LOCAL_MARIADB)["label"]
    databases, sizes = database_inventory(instance) if databases_enabled else ([], {})
    databases = chosen_databases(databases, only, label)
    report: dict[str, Any] = {
        "databases_enabled": databases_enabled,
        "users_enabled": users_enabled,
        "database_count": len(databases),
        "estimated_bytes": sum(sizes[name] for name in databases),
        "compressed_bytes": 0,
        "schema_compressed_bytes": 0,
        "data_compressed_bytes": 0,
        "data_file_count": 0,
        "split_database_count": 0,
        "users_and_grants_bytes": 0,
        "users_and_grants_statements": 0,
        "databases": {},
    }

    if users_enabled and (instance or LOCAL_MARIADB).get("flavor") != "mariadb":
        # --system=users is MariaDB's; MySQL's mysqldump has no equivalent.
        LOG.info("%s ist ein MySQL-Server; Benutzer und Rechte werden nicht exportiert", label)
        report["users_enabled"] = False
        report["users_skipped_reason"] = "mysqldump kann Benutzer und Rechte nicht exportieren"
    elif users_enabled:
        users_file = f"{base}/system/users-and-grants.sql.zst"
        stream_compressed(
            cfg,
            mariadb_command(instance, "dump", "--skip-comments", "--system=users"),
            users_file,
            attempts=attempts,
        )
        users_size = remote_file_size(cfg, users_file)
        report["compressed_bytes"] += users_size
        report["users_and_grants_bytes"] = users_size
    if users_enabled and report["users_and_grants_bytes"] and cfg.get("direct"):
        # A storage target cannot be read from here, so the few lines are asked for once more.
        listed = run(mariadb_command(instance, "dump", "--skip-comments", "--system=users"), capture=True, timeout=300).stdout
        report["users_and_grants_statements"] = len(re.findall(r"^(?:CREATE USER|GRANT)", listed, re.MULTILINE))
    elif users_enabled and report["users_and_grants_bytes"]:
        statement_proc = ssh(
            cfg,
            f"zstdcat {shlex.quote(users_file)} | awk '/^(CREATE USER|GRANT)/ {{count++}} END {{print count+0}}'",
            capture=True,
            timeout=60,
        )
        report["users_and_grants_statements"] = int(statement_proc.stdout.strip())

    for index, db in enumerate(databases, start=1):
        safe_db = quote(db, safe="._-")
        db_dir = f"{base}/{safe_db}"
        estimated = sizes.get(db, 0)
        if instance is None:
            LOG.info("MariaDB %d/%d: %s (%s geschaetzt)", index, len(databases), db, format_size(estimated))
        else:
            LOG.info(
                "MariaDB %s %d/%d: %s (%s geschaetzt)", label, index, len(databases), db, format_size(estimated),
            )
        schema_bytes = dump_schema(cfg, db, db_dir, attempts, instance)
        mode = "single-file"
        table_count: int | None = None
        try:
            if estimated > split_threshold:
                raise OverflowError(
                    f"Datenbankgroesse {format_size(estimated)} ueber Split-Schwelle {format_size(split_threshold)}"
                )
            data_bytes = dump_database_data(cfg, db, db_dir, attempts, instance)
        except Exception as exc:
            LOG.warning("%s: Wechsel auf Tabellen-Fallback: %s", db, exc)
            if cfg.get("direct"):
                discard(cfg, db_dir + "/data.sql.zst")
            else:
                ssh(cfg, f"rm -f -- {shlex.quote(db_dir + '/data.sql.zst')} {shlex.quote(db_dir + '/data.sql.zst.partial')}")
            table_count, data_bytes = dump_database_by_table(cfg, db, db_dir, attempts, instance)
            mode = "per-table"
        report["compressed_bytes"] += schema_bytes + data_bytes
        report["schema_compressed_bytes"] += schema_bytes
        report["data_compressed_bytes"] += data_bytes
        report["data_file_count"] += table_count if table_count is not None else 1
        if mode == "per-table":
            report["split_database_count"] += 1
        report["databases"][db] = {
            "estimated_bytes": estimated,
            "schema_bytes": schema_bytes,
            "data_bytes": data_bytes,
            "mode": mode,
            "table_count": table_count,
        }
    return report


def mariadb_policy_flags(backup: dict[str, Any]) -> tuple[bool, bool]:
    """Return what the policy asks of MariaDB, whether or not the host runs one itself.

    The local switches are off on a host without a local MariaDB; containers
    follow the policy as it is, so they are not tied to that.
    """
    legacy_enabled = bool(backup.get("mariadb_enabled", True))
    databases = backup.get("mariadb_policy_databases_enabled", backup.get("mariadb_databases_enabled", legacy_enabled))
    users = backup.get("mariadb_policy_users_enabled", backup.get("mariadb_users_enabled", legacy_enabled))
    return bool(databases), bool(users)


MARIADB_SOCKET_PATHS = ("/run/mysqld/mysqld.sock", "/var/run/mysqld/mysqld.sock", "/var/lib/mysql/mysql.sock")
MARIADB_DEFAULT_PORT = "3306"
MARIADB_DOCKER_ENV_PREFIXES = ("MARIADB_", "MYSQL_")
MARIADB_PASSWORD_ENV_KEYS = (
    "MARIADB_ROOT_PASSWORD", "MYSQL_ROOT_PASSWORD", "MARIADB_ROOT_PASSWORD_FILE", "MYSQL_ROOT_PASSWORD_FILE",
)
MARIADB_RANDOM_PASSWORD_ENV_KEYS = ("MARIADB_RANDOM_ROOT_PASSWORD", "MYSQL_RANDOM_ROOT_PASSWORD")
# Names the client and dump programs, then the server's options: those it was
# started with, then those of its configuration files, and keeps the sockets
# among them and the usual ones that exist. The first socket named wins.
MARIADB_DOCKER_PROBE = (
    "for t in mariadb mysql; do command -v \"$t\" >/dev/null 2>&1 && { echo \"client $t\"; break; }; done; "
    "for t in mariadb-dump mysqldump; do command -v \"$t\" >/dev/null 2>&1 && { echo \"dump $t\"; break; }; done; "
    "{ for p in /proc/[0-9]*; do case \"$(cat \"$p/comm\" 2>/dev/null)\" in mariadbd|mysqld) "
    "tr '\\000' '\\n' < \"$p/cmdline\" 2>/dev/null; echo ;; esac; done; "
    "my_print_defaults mysqld server mariadbd mariadb 2>/dev/null; } | "
    "while IFS= read -r a; do case \"$a\" in "
    "--socket=*) s=${a#--socket=}; [ -S \"$s\" ] && echo \"socket $s\" ;; "
    "--port=*) echo \"port ${a#--port=}\" ;; esac; done; "
    "for s in " + " ".join(MARIADB_SOCKET_PATHS) + "; do [ -S \"$s\" ] && echo \"socket $s\"; done; true"
)


def docker_mariadb_containers() -> list[tuple[str, dict[str, str]]]:
    """Name the running containers whose environment looks like a MariaDB or MySQL server, with that environment."""
    found: list[tuple[str, dict[str, str]]] = []
    for name in docker_container_names():
        env = docker_container_env(name)
        if env is not None and any(key.startswith(MARIADB_DOCKER_ENV_PREFIXES) for key in env):
            found.append((name, env))
    return found


def docker_container_runs_mariadb(container: str) -> bool:
    """Tell a server from a container that only carries the variables, such as an application using it."""
    probe = run(
        ["/usr/bin/docker", "exec", container, "sh", "-c",
         "grep -lxE 'mariadbd|mysqld' /proc/[0-9]*/comm >/dev/null 2>&1"],
        capture=True, timeout=60, check=False,
    )
    return probe.returncode == 0


def mariadb_connection(lines: list[str]) -> tuple[list[str], str]:
    """Choose how to reach the server from the probe's answer: a socket if there is one, else TCP on loopback."""
    sockets = [line.split(" ", 1)[1].strip() for line in lines if line.startswith("socket ")]
    ports = [line.split(" ", 1)[1].strip() for line in lines if line.startswith("port ")]
    if sockets:
        return ["--protocol=socket", f"--socket={sockets[0]}"], f"Socket {sockets[0]}"
    port = next((value for value in ports if re.fullmatch(r"\d{1,5}", value)), MARIADB_DEFAULT_PORT)
    return (
        ["--protocol=tcp", "--host=127.0.0.1", f"--port={port}"],
        f"TCP 127.0.0.1:{port} (kein Unix-Socket in {', '.join(MARIADB_SOCKET_PATHS)})",
    )


def mariadb_credentials_note(env: dict[str, str]) -> str:
    """Explain a refused login by what the container offers, without naming any value."""
    if any(env.get(key) for key in MARIADB_PASSWORD_ENV_KEYS):
        return ""
    if any(env.get(key) for key in MARIADB_RANDOM_PASSWORD_ENV_KEYS):
        return "; das Root-Passwort wurde zufaellig erzeugt und steht nicht im Container"
    return "; kein Root-Passwort im Container (MARIADB_ROOT_PASSWORD, MYSQL_ROOT_PASSWORD oder *_FILE)"


def read_mariadb_server(instance: dict[str, Any]) -> None:
    """Log in to a server and note its version."""
    version = mariadb_query("SELECT VERSION()", instance=instance)
    instance["version"] = version[0][0] if version and version[0] else "unbekannt"
    instance["flavor"] = "mariadb" if "mariadb" in instance["version"].lower() else "mysql"


def docker_mariadb_instances(only: set[str] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Find MariaDB and MySQL servers in containers and how to reach each.

    A container counts when its environment names MariaDB or MySQL, a
    mariadbd or mysqld process runs in it and it carries mariadb-dump or
    mysqldump. The socket comes from the server's options or the usual paths,
    else TCP on 127.0.0.1 at the server's port. A server that refuses the
    login is returned as skipped with the reason and the way it was tried.
    ``only`` limits the search to the named containers.
    """
    instances: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for container, env in docker_mariadb_containers():
        if only is not None and container not in only:
            continue
        if not docker_container_runs_mariadb(container):
            LOG.debug("Container %s nennt MariaDB/MySQL, fuehrt aber keinen Server aus; uebersprungen", container)
            continue
        probe = run(["/usr/bin/docker", "exec", container, "sh", "-c", MARIADB_DOCKER_PROBE],
                    capture=True, timeout=60, check=False)
        lines = [line.strip() for line in probe.stdout.splitlines() if line.strip()] if probe.returncode == 0 else []
        tools = {kind: value for kind, _, value in (line.partition(" ") for line in lines) if kind in {"client", "dump"}}
        if "dump" not in tools or "client" not in tools:
            LOG.info(
                "Container %s fuehrt MariaDB/MySQL aus, enthaelt aber kein mariadb-dump/mysqldump; uebersprungen",
                container,
            )
            continue
        connection, endpoint = mariadb_connection(lines)
        instance: dict[str, Any] = {
            "name": "docker_" + re.sub(r"[^A-Za-z0-9_.-]", "_", container),
            "kind": "docker",
            "container": container,
            "label": f"Docker-Container {container}",
            "client": tools["client"],
            "dump": tools["dump"],
            "connection": connection,
            "endpoint": endpoint,
        }
        try:
            read_mariadb_server(instance)
        except RuntimeError as exc:
            reason = f"{failure_reason(exc)} (versucht: {endpoint}){mariadb_credentials_note(env)}"
            LOG.warning("MariaDB %s ist nicht erreichbar und wird nicht gesichert: %s", instance["label"], reason)
            skipped.append({"instance": instance["label"], "reason": reason})
            continue
        instances.append(instance)
    return instances, skipped


MARIADB_REPORT_COUNTERS = (
    "database_count", "estimated_bytes", "compressed_bytes", "schema_compressed_bytes", "data_compressed_bytes",
    "data_file_count", "split_database_count", "users_and_grants_bytes", "users_and_grants_statements",
)


def backup_mariadb_instances(
    cfg: dict[str, Any], run_dir: str, instances: list[dict[str, Any]], report: dict[str, Any],
) -> dict[str, Any]:
    """Dump every MariaDB container into ``mariadb/<instanz>/`` and add it to the MariaDB report.

    The totals cover the host and its containers together, so mail, portal and
    classifications count every MariaDB database; ``instances`` keeps each
    container apart. A container that is removed meanwhile is left out and named
    in ``skipped_instances``; any other failure ends the run.
    """
    report.setdefault("instances", {})
    report.setdefault("skipped_instances", [])
    for instance in instances:
        try:
            if instance.get("returned"):
                retry(f"Anmeldung an {instance['label']}", 6, lambda: read_mariadb_server(instance))
                if instance.pop("data_directory", None):
                    mariadb_data_directories(cfg, [instance])
            part = backup_databases(cfg, run_dir, instance)
        except Exception:
            skipped = leave_out_removed_server(cfg, "MariaDB", instance, f"{run_dir}/mariadb/{instance['name']}")
            if skipped is None:
                raise
            report["skipped_instances"].append(skipped)
            continue
        report["instances"][instance["name"]] = {
            "label": instance["label"],
            "version": instance.get("version"),
            "connection": instance.get("endpoint"),
            **part,
        }
        for key in MARIADB_REPORT_COUNTERS:
            report[key] = int(report.get(key, 0)) + int(part[key])
        report["databases_enabled"] = bool(report.get("databases_enabled")) or part["databases_enabled"]
        report["users_enabled"] = bool(report.get("users_enabled")) or part["users_enabled"]
        report.pop("disabled", None)
    return report


POSTGRES_SOCKET_DIR = Path("/var/run/postgresql")
# Where servers put their unix sockets. /var/run usually links to /run, so the
# same socket shows up twice; the first directory named here wins, and it is
# the one the client library looks in when PGHOST is unset.
POSTGRES_SOCKET_DIRS = ("/var/run/postgresql", "/run/postgresql", "/tmp")
POSTGRES_DEFAULT_PORT = "5432"
POSTGRES_DOCKER_ENV_KEYS = {"PGDATA", "PG_MAJOR", "PG_VERSION"}
# Inside a container the superuser is whatever the image was started with;
# the official images and their derivatives publish it as POSTGRES_USER. The
# password stays in the container: it is read there from POSTGRES_PASSWORD or
# the file POSTGRES_PASSWORD_FILE names, never passed on a command line. A
# socket connection with trust or peer authentication does not use it.
POSTGRES_DOCKER_WRAPPER = (
    'PGUSER="${POSTGRES_USER:-postgres}"; export PGUSER; '
    'if [ -z "${PGPASSWORD:-}" ]; then '
    'if [ -n "${POSTGRES_PASSWORD_FILE:-}" ] && [ -r "$POSTGRES_PASSWORD_FILE" ]; then '
    'PGPASSWORD=$(cat "$POSTGRES_PASSWORD_FILE"); else PGPASSWORD=${POSTGRES_PASSWORD:-}; fi; '
    'if [ -n "$PGPASSWORD" ]; then export PGPASSWORD; else unset PGPASSWORD; fi; fi; '
    'exec "$0" "$@"'
)
# Lists the sockets of the container, the command lines of its postmasters and
# the port in postmaster.pid, whose fifth line names a socket directory outside
# the usual ones. Children rename themselves to "postgres: <role>" and are left out.
POSTGRES_DOCKER_PROBE = (
    "for d in " + " ".join(POSTGRES_SOCKET_DIRS) + "; do for s in \"$d\"/.s.PGSQL.*; do "
    '[ -S "$s" ] && echo "socket $s"; done; done; '
    'if [ -n "${PGDATA:-}" ] && [ -r "$PGDATA/postmaster.pid" ]; then '
    'port=$(sed -n 4p "$PGDATA/postmaster.pid"); dir=$(sed -n 5p "$PGDATA/postmaster.pid"); '
    '[ -n "$dir" ] && [ -S "$dir/.s.PGSQL.$port" ] && echo "socket $dir/.s.PGSQL.$port"; '
    'echo "pidport $port"; fi; '
    'for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = postgres ] || continue; '
    "c=$(tr '\\000' ' ' < \"$p/cmdline\" 2>/dev/null); "
    'case "$c" in "postgres: "*) continue ;; esac; echo "cmdline $c"; done; true'
)
POSTGRES_LIST_DATABASES = (
    "SELECT datname, pg_database_size(datname) FROM pg_database "
    "WHERE datallowconn AND NOT datistemplate ORDER BY datname"
)
# Environment variables whose values the agent does not keep, only whether they are set.
SECRET_ENV_KEY = re.compile(r"PASSWORD|PASSWD|SECRET|TOKEN|CREDENTIAL|(^|_)KEY($|_)", re.IGNORECASE)


def postgres_command(instance: dict[str, Any], program: str, *args: str) -> list[str]:
    """Return the command that runs one PostgreSQL client program for an instance.

    ``env`` carries PGPORT and PGHOST where the server is not where the client
    looks by default. Neither is a secret, so both may show on the command line.
    """
    env = instance.get("env") or {}
    if instance["kind"] == "docker":
        flags = [item for key, value in sorted(env.items()) for item in ("-e", f"{key}={value}")]
        return [
            "/usr/bin/docker", "exec", *flags, instance["container"],
            "sh", "-c", POSTGRES_DOCKER_WRAPPER, program, *args,
        ]
    prefix = ["/usr/bin/env", *(f"{key}={value}" for key, value in sorted(env.items()))] if env else []
    return [instance["runuser"], "-u", "postgres", "--", *prefix, program, *args]


def postgres_conninfo(database: str) -> str:
    """Name a database as a conninfo string.

    pg_dump reads a --dbname containing "=" as connection parameters; quoting
    the name keeps an unusual database name from turning into one.
    """
    escaped = database.replace("\\", "\\\\").replace("'", r"\'")
    return f"dbname='{escaped}'"


def postgres_query(instance: dict[str, Any], sql: str, database: str = "postgres") -> list[list[str]]:
    args = postgres_command(
        instance, "psql", "--no-password", "--no-psqlrc", "--quiet", "--tuples-only",
        "--no-align", "--field-separator=\t", f"--dbname={postgres_conninfo(database)}", "--command", sql,
    )
    proc = run(args, capture=True, timeout=120)
    return [line.split("\t") for line in proc.stdout.splitlines() if line]


def docker_container_names() -> list[str]:
    """Name the running containers, or none when Docker is missing or does not answer."""
    if not Path("/usr/bin/docker").exists():
        return []
    listing = run(["/usr/bin/docker", "ps", "--format", "{{.Names}}"], capture=True, timeout=60, check=False)
    if listing.returncode != 0:
        LOG.warning("Docker-Container konnten nicht gelistet werden: %s", (listing.stderr or "").strip()[:300])
        return []
    return sorted(line.strip() for line in listing.stdout.splitlines() if line.strip())


# A container that is replaced is missing for a moment, and one that is taken
# down counts as running until its process has ended, so one answer proves
# neither. The checks last longer than a database usually takes to stop.
CONTAINER_GONE_CONFIRMATIONS = 3
CONTAINER_GONE_CHECKS = 10
CONTAINER_GONE_PAUSE_SECONDS = 10
# `docker compose down` removes the database early and then waits for the
# slowest service of the stack, before `up` can bring the database back.
RETURN_WAIT_SECONDS = 180


def docker_containers() -> dict[str, str] | None:
    """Map the name of every container, running or not, to its ID; None if Docker does not answer."""
    try:
        listing = run(
            ["/usr/bin/docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}"],
            capture=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if listing.returncode != 0:
        return None
    return {
        name: identifier
        for identifier, _, names in (line.strip().partition("\t") for line in listing.stdout.splitlines())
        for name in names.split(",")
    }


def docker_container_gone(instance: dict[str, Any]) -> bool:
    """Tell whether Docker answers and does not know the container of a server any more, not even as a stopped one.

    The list of all containers decides, not the text of an error, which
    differs between Docker's commands. Any doubt counts as not gone: a silent
    daemon, a container that stays, one that was only renamed, or one that came
    back. A server of the host itself has no container and is never gone.
    """
    if not instance.get("container"):
        return False
    missing = 0
    for check in range(CONTAINER_GONE_CHECKS):
        if check:
            time.sleep(CONTAINER_GONE_PAUSE_SECONDS)
        containers = docker_containers()
        if containers is None:
            return False
        listed = instance["container"] in containers or instance.get("container_id") in containers.values()
        missing = 0 if listed else missing + 1
        if missing == CONTAINER_GONE_CONFIRMATIONS:
            return True
    return False


def leave_out_removed_server(
    cfg: dict[str, Any], engine: str, instance: dict[str, Any], base: str,
) -> dict[str, str] | None:
    """Take a server whose dump failed out of the run if its container was removed; None if it was not.

    What is already stored of it goes, with its checksums: half a server must
    not pass for a whole one. If that fails, the run fails.
    """
    if not docker_container_gone(instance):
        return None
    reason = "Container wurde waehrend des Laufs entfernt"
    LOG.warning("%s %s wird nicht gesichert: %s", engine, instance["label"], reason)
    attempts = int(cfg["backup"].get("stream_attempts", 2))
    retry(f"Entfernen von {base}", attempts, lambda: discard(cfg, base))
    instance["left_out_at"] = time.monotonic()
    return {"instance": instance["label"], "reason": reason}


def dump_returned_servers(
    cfg: dict[str, Any], run_dir: str, sections: list[tuple[Any, list[dict[str, Any]], dict[str, Any]]],
) -> None:
    """Dump the servers that were left out but are back, for example because their stack was restarted.

    ``sections`` holds for each engine its dump function, its servers and its
    report. The other dumps are done by now; if they were quick, the rest of
    the time a stack may need to come back is waited for. A new container can
    differ from the old one in ID, version and storage, so ``returned`` makes
    the dump function ask again.
    """
    left_out = [
        item for _dump, instances, report in sections for item in instances if item["name"] not in report["instances"]
    ]
    if not left_out:
        return
    pause = max(item["left_out_at"] for item in left_out) + RETURN_WAIT_SECONDS - time.monotonic()
    if pause > 0:
        LOG.info("Warte %d Sekunden, ob ein entfernter Datenbank-Container wiederkommt", pause)
        time.sleep(pause)
    containers = docker_containers() or {}
    for dump, instances, report in sections:
        returned = [
            item for item in instances if item["name"] not in report["instances"] and item["container"] in containers
        ]
        if not returned:
            continue
        labels = {item["label"] for item in returned}
        LOG.info("Wieder da, der Dump wird nachgeholt: %s", ", ".join(sorted(labels)))
        report["skipped_instances"] = [item for item in report["skipped_instances"] if item["instance"] not in labels]
        for item in returned:
            item.update({"returned": True, "container_id": containers[item["container"]]})
        dump(cfg, run_dir, returned, report)


def estimated_database_bytes(instance: dict[str, Any], inventory: Any) -> int:
    """Return the size of a server's databases, or 0 if its container was removed since it was found.

    The dump decides what happens to such a server; the estimate only must not
    end the run before.
    """
    try:
        return sum(inventory(instance)[1].values())
    except Exception as exc:
        if not docker_container_gone(instance):
            raise
        LOG.warning("Groesse von %s nicht ermittelt, Container entfernt: %s", instance["label"], failure_reason(exc))
        return 0


def docker_container_env(container: str) -> dict[str, str] | None:
    """Return the environment a container was started with, secrets reduced to whether they are set.

    A password is only ever read inside the container, so the agent has no use
    for its value and does not hold it.
    """
    inspect = run(
        ["/usr/bin/docker", "inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}", container],
        capture=True, timeout=60, check=False,
    )
    if inspect.returncode != 0:
        return None
    env: dict[str, str] = {}
    for line in inspect.stdout.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            env[key] = ("***" if value else "") if SECRET_ENV_KEY.search(key) else value
    return env


def docker_postgres_containers() -> list[str]:
    """Name the running containers whose image is a PostgreSQL server.

    The environment of the image decides, not its name, so derivatives such as
    PostGIS or TimescaleDB are found as well as the official image.
    """
    found: list[str] = []
    for name in docker_container_names():
        env = docker_container_env(name)
        if env is not None and set(env) & POSTGRES_DOCKER_ENV_KEYS:
            found.append(name)
    return found


def docker_container_runs_postgres(container: str) -> bool:
    """Tell a running server from a container that only carries PostgreSQL tooling.

    Backup helpers such as pgbackrest or pg_dump cron images are built on the
    server image and inherit its environment, but they talk to a server in
    another container. Only a container with a postgres process is one.
    """
    probe = run(
        ["/usr/bin/docker", "exec", container, "sh", "-c", "grep -lx postgres /proc/[0-9]*/comm >/dev/null 2>&1"],
        capture=True, timeout=60, check=False,
    )
    return probe.returncode == 0


def postgres_port_from_cmdline(cmdline: str) -> str | None:
    """Read the port a postmaster was started with: ``-p 5433``, ``-c port=5433`` or ``--port=5433``."""
    tokens = cmdline.split()
    for index, token in enumerate(tokens):
        following = tokens[index + 1] if index + 1 < len(tokens) else ""
        value: str | None = None
        if token in {"-p", "--port"}:
            value = following
        elif token.startswith("--port="):
            value = token[len("--port="):]
        elif token.startswith("-p"):
            value = token[2:]
        elif token == "-c" and following.replace(" ", "").startswith("port="):
            value = following.split("=", 1)[1]
        elif token.startswith("-cport="):
            value = token[len("-cport="):]
        if value and re.fullmatch(r"\d{1,5}", value.strip()):
            return value.strip()
    return None


def postgres_socket_ports(paths: list[str]) -> list[tuple[str, str]]:
    """Return (port, directory) for each server socket; the port is part of the file name."""
    found: dict[str, str] = {}
    for path in paths:
        match = re.fullmatch(r"(/.*)/\.s\.PGSQL\.(\d{1,5})", path.strip())
        if match and match.group(2) not in found:
            found[match.group(2)] = match.group(1)
    return sorted(((port, directory) for port, directory in found.items()), key=lambda item: int(item[0]))


def postgres_connections(
    sockets: list[str], fallback_port: str | None, own_env: dict[str, str] | None = None, *, tcp: bool = True,
) -> list[dict[str, Any]]:
    """Decide how to reach each server: one connection per socket, else TCP on loopback.

    PGPORT and PGHOST the container sets itself stay in force wherever they
    already lead to the server; only a value that differs is passed on top. A
    server without a unix socket is reached on 127.0.0.1 at the port its
    process was started with, with the password the container holds.
    """
    own_env = own_env or {}
    own_port = own_env.get("PGPORT", "").strip() or POSTGRES_DEFAULT_PORT
    own_host = own_env.get("PGHOST", "").strip() or str(POSTGRES_SOCKET_DIR)
    connections: list[dict[str, Any]] = []
    for port, directory in postgres_socket_ports(sockets):
        env: dict[str, str] = {}
        if port != own_port:
            env["PGPORT"] = port
        if directory != own_host:
            env["PGHOST"] = directory
        connections.append({"port": port, "env": env, "endpoint": f"Socket {directory}/.s.PGSQL.{port}"})
    if connections or not tcp:
        return connections
    port = fallback_port or own_port
    env = {"PGHOST": "127.0.0.1"}
    if port != own_port:
        env["PGPORT"] = port
    return [{
        "port": port,
        "env": env,
        "endpoint": f"TCP 127.0.0.1:{port} (kein Unix-Socket in {', '.join(POSTGRES_SOCKET_DIRS)})",
    }]


def named_connections(base: str, label: str, connections: list[dict[str, Any]]) -> list[tuple[str, str, dict[str, Any]]]:
    """Name one instance per connection.

    The only server, or the one on the default port, keeps the plain name, so a
    host with one server keeps its backup paths and history. Any other server
    gets its port appended.
    """
    named: list[tuple[str, str, dict[str, Any]]] = []
    for connection in connections:
        port = connection["port"]
        if len(connections) == 1:
            named.append((base, label, connection))
        elif port == POSTGRES_DEFAULT_PORT:
            named.append((base, f"{label} Port {port}", connection))
        else:
            named.append((f"{base}_{port}", f"{label} Port {port}", connection))
    return named


def local_postgres_sockets() -> list[str]:
    found: list[str] = []
    for directory in POSTGRES_SOCKET_DIRS:
        path = Path(directory)
        if not path.is_dir():
            continue
        for item in sorted(path.glob(".s.PGSQL.*")):
            if item.is_socket():
                found.append(f"{directory}/{item.name}")
    return found


def docker_postgres_probe(container: str) -> tuple[list[str], str | None] | None:
    """Return the sockets of a container and the port its server process names, or None if it cannot be asked."""
    probe = run(["/usr/bin/docker", "exec", container, "sh", "-c", POSTGRES_DOCKER_PROBE],
                capture=True, timeout=60, check=False)
    if probe.returncode != 0:
        return None
    sockets: list[str] = []
    command_port: str | None = None
    pid_port: str | None = None
    for line in probe.stdout.splitlines():
        kind, _, value = line.partition(" ")
        if kind == "socket":
            sockets.append(value.strip())
        elif kind == "cmdline" and command_port is None:
            command_port = postgres_port_from_cmdline(value)
        elif kind == "pidport" and re.fullmatch(r"\d{1,5}", value.strip()):
            pid_port = value.strip()
    return sockets, command_port or pid_port


def read_postgres_server(instance: dict[str, Any]) -> None:
    """Log in to a server and note its version and where its data lies on the host."""
    version = postgres_query(instance, "SHOW server_version")
    data_directory = postgres_query(instance, "SHOW data_directory")
    instance["version"] = version[0][0] if version else "unbekannt"
    directory = data_directory[0][0] if data_directory else ""
    instance["data_directory"] = (
        docker_host_path(instance["container"], directory) if instance["kind"] == "docker" else directory
    ) or None


def postgres_instances(only: set[str] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Find the PostgreSQL servers on this host: local clusters and containers.

    Every unix socket is a server, its port is part of the socket's name, so a
    second cluster on 5433 or a container on 33026 is found like the default.
    A container without a socket is asked over TCP on loopback. Whatever is not
    found is not backed up, so a host without PostgreSQL needs no special
    policy. A server that is running but refuses the connection is returned as
    skipped with its reason and the way it was tried instead of failing the
    run: the files of the host are still worth saving, and the skip is
    reported by mail. ``only`` limits the search to the named containers; an
    empty name stands for the host itself.
    """
    instances: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    runuser = next((path for path in ("/usr/sbin/runuser", "/sbin/runuser") if Path(path).exists()), None)
    sockets = local_postgres_sockets() if only is None or "" in only else []
    if sockets and runuser and Path("/usr/bin/pg_dump").exists():
        try:
            pwd.getpwnam("postgres")
        except KeyError:
            LOG.warning("PostgreSQL-Socket vorhanden, aber kein Systembenutzer postgres; lokaler Cluster wird uebersprungen")
        else:
            connections = postgres_connections(sockets, None, tcp=False)
            for name, label, connection in named_connections("local", "lokaler Cluster", connections):
                instances.append({
                    "name": name, "kind": "local", "runuser": runuser, "label": label,
                    "env": connection["env"], "port": connection["port"], "endpoint": connection["endpoint"],
                })
    for container in docker_postgres_containers():
        if only is not None and container not in only:
            continue
        if not docker_container_runs_postgres(container):
            LOG.info("Container %s enthaelt PostgreSQL-Werkzeuge, fuehrt aber keinen Server aus; uebersprungen", container)
            continue
        probe = run(
            ["/usr/bin/docker", "exec", container, "sh", "-c", "command -v pg_dump && command -v pg_dumpall"],
            capture=True, timeout=60, check=False,
        )
        if probe.returncode != 0:
            LOG.info("Container %s sieht nach PostgreSQL aus, enthaelt aber kein pg_dump; uebersprungen", container)
            continue
        found = docker_postgres_probe(container)
        if found is None:
            # The container cannot list its sockets; its own defaults are all there is.
            connections = [{"port": None, "env": {}, "endpoint": "Standardverbindung des Containers"}]
        else:
            connections = postgres_connections(found[0], found[1], docker_container_env(container) or {})
        base = "docker_" + re.sub(r"[^A-Za-z0-9_.-]", "_", container)
        for name, label, connection in named_connections(base, f"Docker-Container {container}", connections):
            instances.append({
                "name": name, "kind": "docker", "container": container, "label": label,
                "env": connection["env"], "port": connection["port"], "endpoint": connection["endpoint"],
            })
    reachable: list[dict[str, Any]] = []
    for instance in instances:
        try:
            read_postgres_server(instance)
        except RuntimeError as exc:
            reason = f"{failure_reason(exc)} (versucht: {instance['endpoint']})"
            LOG.warning("PostgreSQL %s ist nicht erreichbar und wird nicht gesichert: %s", instance["label"], reason)
            skipped.append({"instance": instance["label"], "reason": reason})
            continue
        reachable.append(instance)
    return reachable, skipped


def docker_host_path(container: str, path: str) -> str | None:
    """Translate a path inside a container to the host path of its bind mount or volume."""
    if not path.startswith("/"):
        return None
    inspect = run(
        ["/usr/bin/docker", "inspect", "--format",
         "{{range .Mounts}}{{if or (eq .Type \"bind\") (eq .Type \"volume\")}}{{.Destination}}\t{{.Source}}{{println}}{{end}}{{end}}",
         container],
        capture=True, timeout=60, check=False,
    )
    best: tuple[str, str] | None = None
    for line in inspect.stdout.splitlines():
        destination, _, source = line.partition("\t")
        destination = destination.rstrip("/") or "/"
        inside = path == destination or path.startswith(destination.rstrip("/") + "/")
        if source and inside and (best is None or len(destination) > len(best[0])):
            best = (destination, source)
    if best is None:
        return None
    remainder = path[len(best[0]):].lstrip("/")
    return str(Path(best[1]) / remainder) if remainder else best[1]


def dumped_data_directories(cfg: dict[str, Any], instances: list[dict[str, Any]]) -> list[str]:
    """Return the data directories whose content the database dumps already cover.

    A running server rewrites these files while tar reads them, so the raw copy
    is neither consistent nor needed next to a pg_dump of every database.
    """
    if not bool(cfg["backup"].get("postgresql_databases_enabled", False)):
        return []
    return sorted({str(item["data_directory"]) for item in instances if item.get("data_directory")})


POSTGRES_EXTENSIONS = (
    "SELECT e.extname, e.extversion, n.nspname FROM pg_extension e "
    "JOIN pg_namespace n ON n.oid = e.extnamespace ORDER BY e.oid"
)
POSTGRES_CHANGED_SETTINGS = (
    "SELECT name, setting, COALESCE(unit, ''), source FROM pg_settings "
    "WHERE source NOT IN ('default', 'override') ORDER BY name"
)
# The files a fresh cluster lacks when the data directory is restored from the
# dump alone, by the name they get in the backup.
POSTGRES_CONFIG_FILES = (
    ("postgresql.conf", "SELECT setting FROM pg_settings WHERE name = 'config_file'"),
    ("pg_hba.conf", "SELECT setting FROM pg_settings WHERE name = 'hba_file'"),
    ("pg_ident.conf", "SELECT setting FROM pg_settings WHERE name = 'ident_file'"),
    ("postgresql.auto.conf", "SELECT current_setting('data_directory') || '/postgresql.auto.conf'"),
    ("PG_VERSION", "SELECT current_setting('data_directory') || '/PG_VERSION'"),
)
# initdb creates it, so a restore cannot create it again.
POSTGRES_PRESENT_DATABASES = {"postgres"}
# Settings a restore has to carry over before the services connect again.
POSTGRES_KEY_SETTINGS = (
    "max_connections", "max_locks_per_transaction", "max_worker_processes", "max_parallel_workers",
    "shared_buffers", "shared_preload_libraries", "timescaledb.max_background_workers",
)


def postgres_extensions(instance: dict[str, Any], database: str) -> list[dict[str, str]]:
    """Name the extensions of a database with their exact version.

    A plain dump creates extensions without a version. TimescaleDB keeps its
    catalog as table data, which only fits the version it was dumped from.
    """
    try:
        rows = postgres_query(instance, POSTGRES_EXTENSIONS, database)
    except RuntimeError as exc:
        LOG.warning("Extensions von %s/%s nicht ermittelt: %s", instance["label"], database, str(exc)[-300:])
        return []
    return [{"name": row[0], "version": row[1], "schema": row[2]} for row in rows if len(row) >= 3]


def postgres_changed_settings(instance: dict[str, Any]) -> list[dict[str, str]]:
    try:
        rows = postgres_query(instance, POSTGRES_CHANGED_SETTINGS)
    except RuntimeError as exc:
        LOG.warning("Einstellungen von %s nicht ermittelt: %s", instance["label"], str(exc)[-300:])
        return []
    return [
        {"name": row[0], "setting": row[1], "unit": row[2], "source": row[3]}
        for row in rows if len(row) >= 4
    ]


def write_remote_files(cfg: dict[str, Any], base: str, files: dict[str, tuple[bytes, int]]) -> None:
    """Write small files below ``base`` on the target in one SSH round trip."""
    if not files:
        return
    if cfg.get("direct"):
        for name, (content, _mode) in sorted(files.items()):
            put_file(cfg, f"{base}/{name}", content)
        return
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        for name, (content, mode) in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = mode
            info.mtime = int(time.time())
            archive.addfile(info, io.BytesIO(content))
    command = (
        f"umask 077; mkdir -p {shlex.quote(base)} && "
        f"base64 -d | tar -x --no-same-owner -f - -C {shlex.quote(base)}"
    )
    ssh(cfg, command, input_text=base64.b64encode(buffer.getvalue()).decode("ascii"), timeout=120)


def read_postgres_file(instance: dict[str, Any], locate: str) -> bytes | None:
    located = postgres_query(instance, locate)
    path = located[0][0] if located and located[0] else ""
    if not path:
        return None
    encoded = postgres_query(instance, f"SELECT encode(pg_read_binary_file({sql_literal(path)}), 'base64')")
    return base64.b64decode("".join(row[0] for row in encoded if row))


def read_postgres_config(instance: dict[str, Any]) -> dict[str, bytes]:
    """Read the configuration files through the server itself.

    The data directory is left out of the file backup because the dump covers
    it, and with it go postgresql.conf, postgresql.auto.conf and pg_hba.conf.
    Reading them through PostgreSQL works the same for a local cluster and a
    container, wherever the files live. All files come in one query; when one
    of them cannot be read, each is tried alone and only that one is skipped.
    """
    union = " UNION ALL ".join(
        f"SELECT {sql_literal(name)}, translate(encode(pg_read_binary_file(({locate})), 'base64'), E'\\n', '')"
        for name, locate in POSTGRES_CONFIG_FILES
    )
    try:
        rows = postgres_query(instance, union)
        return {row[0]: base64.b64decode(row[1]) for row in rows if len(row) >= 2}
    except (RuntimeError, ValueError):
        pass
    found: dict[str, bytes] = {}
    for name, locate in POSTGRES_CONFIG_FILES:
        try:
            content = read_postgres_file(instance, locate)
        except (RuntimeError, ValueError) as exc:
            LOG.warning("PostgreSQL %s: %s nicht gesichert: %s", instance["label"], name, str(exc)[-300:])
            continue
        if content is not None:
            found[name] = content
    return found


def shell_word(value: str) -> str:
    return shlex.quote(value)


def sql_identifier(value: str) -> str:
    return '"' + value.replace('"', '""') + '"'


def sql_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def postgres_restore_script(
    instance: dict[str, Any], entry: dict[str, Any], run_id: str, base: str, hashes: dict[str, str],
) -> str:
    """Write the restore of one instance as a shell script that lives beside its dumps.

    It checks every file against the checksum the target computed, creates
    each database from template0, creates its extensions in the version of the
    source, wraps the TimescaleDB import in pre/post restore and analyzes at
    the end. psql stops at the first error so a half import does not go unseen.
    """
    prefix = base.rstrip("/") + "/"
    local = {path[len(prefix):]: digest for path, digest in hashes.items() if path.startswith(prefix)}
    settings = {item["name"]: item for item in entry.get("settings", [])}
    lines = [
        "#!/bin/sh",
        "# RAVEN: Wiederherstellung PostgreSQL " + instance["label"],
        f"# Version {instance.get('version') or 'unbekannt'}, Quelle {socket.getfqdn()}, Lauf {run_id}",
        f"# Verbindung der Quelle: {instance.get('endpoint') or 'Standard-Socket'}",
        "#",
        "# Ziel ist ein frisch initialisierter Cluster mit demselben Image bzw. derselben",
        "# Hauptversion und denselben Extensions. Den Dienst, der die Datenbanken nutzt,",
        "# vorher anhalten (auch Watchdogs, die ihn neu starten). Aufruf im Ordner dieses Skripts:",
        "#",
        '#   PSQL="docker exec -i <container> psql -U postgres" sh restore.sh          alle Datenbanken',
        '#   PSQL="docker exec -i <container> psql -U postgres" sh restore.sh <name>   nur diese',
        "#",
        "# Laeuft der Zielserver nicht auf Port 5432 am Standard-Socket, Port und Socket-",
        "# Verzeichnis (oder -h 127.0.0.1 samt PGPASSWORD) mitgeben, etwa",
        '#   PSQL="docker exec -i -e PGPORT=<port> <container> psql -U postgres" sh restore.sh',
        '#   PSQL="runuser -u postgres -- psql -p <port>" sh restore.sh                lokaler Cluster',
        "#",
        "# Die Datenbanken duerfen im Ziel noch nicht existieren. Rollen kommen zuerst aus",
        "# globals.sql.zst (SKIP_GLOBALS=1 laesst das aus). Jede Datei wird vorher gegen ihre",
        "# SHA-256-Pruefsumme geprueft.",
        "#",
        "# Konfiguration der Quelle: config/ (postgresql.conf, postgresql.auto.conf, pg_hba.conf)",
        "# und manifest.json des Laufs. Vor dem Start der Dienste im Ziel uebernehmen:",
    ]
    for name in POSTGRES_KEY_SETTINGS:
        if name in settings:
            item = settings[name]
            unit = item["unit"]
            # Pages are counted in a unit such as 8kB: 16384 pages, not 163848 kB.
            value = f"{item['setting']} x {unit}" if unit[:1].isdigit() else f"{item['setting']}{unit}"
            lines.append(f"#   {name} = {value}  ({item['source']})")
    databases = entry.get("databases", {})
    lines += [
        "",
        "set -eu",
        'cd "$(dirname "$0")"',
        'PSQL=${PSQL:-psql}',
        "",
        "check() {",
        """    printf '%s  %s\\n' "$2" "$1" | sha256sum -c --quiet - || { echo "Pruefsumme falsch: $1" >&2; exit 1; }""",
        "}",
        "",
        "sql() {",
        '    $PSQL -X -q -v ON_ERROR_STOP=1 -d "$1" -c "$2"',
        "}",
        "",
        "restore_globals() {",
        '    [ "${SKIP_GLOBALS:-0}" = 1 ] && return 0',
        "    [ -f globals.sql.zst ] || return 0",
        '    echo "== Rollen und Rechte"',
    ]
    if "globals.sql.zst" in local:
        lines.append(f"    check globals.sql.zst {local['globals.sql.zst']}")
    lines += [
        "    # Ohne ON_ERROR_STOP: die Rolle des Superusers gibt es im Ziel schon.",
        "    zstd -dc globals.sql.zst | $PSQL -X -q -d postgres",
        "}",
        "",
    ]
    cases: list[str] = []
    for number, (db, details) in enumerate(sorted(databases.items()), start=1):
        dump = f"databases/{quote(db, safe='._-')}.sql.zst"
        target = shell_word(postgres_conninfo(db))
        extensions = details.get("extensions", [])
        timescale = any(item["name"] == "timescaledb" for item in extensions)
        lines += [f"restore_{number}() {{", f"    echo {shell_word('== ' + db)}"]
        if dump in local:
            lines.append(f"    check {shell_word(dump)} {local[dump]}")
        if db in POSTGRES_PRESENT_DATABASES:
            lines.append("    # Gibt es in jedem Cluster schon: der Dump geht in die vorhandene Datenbank.")
        else:
            lines.append(f"    sql postgres {shell_word(f'CREATE DATABASE {sql_identifier(db)} TEMPLATE template0')}")
        for item in extensions:
            if item["name"] == "plpgsql":
                continue
            statement = (
                f"CREATE EXTENSION IF NOT EXISTS {sql_identifier(item['name'])} "
                f"WITH SCHEMA {sql_identifier(item['schema'])} VERSION {sql_literal(item['version'])}"
            )
            if item["schema"] == "public":
                lines.append(f"    sql {target} {shell_word(statement)}")
            else:
                # The dump creates this schema itself; creating it first would stop the import.
                lines.append(f"    # Legt der Dump an, Version der Quelle: {statement}")
        if timescale:
            lines.append(f"    sql {target} 'SELECT timescaledb_pre_restore()'")
        lines.append(f"    zstd -dc {shell_word(dump)} | $PSQL -X -q -v ON_ERROR_STOP=1 -d {target}")
        if timescale:
            lines.append(f"    sql {target} 'SELECT timescaledb_post_restore()'")
        lines += [f"    sql {target} 'ANALYZE'", "}", ""]
        cases.append(f"        {shell_word(db)}) restore_{number} ;;")
    lines += [
        "restore_globals",
        'if [ "$#" -eq 0 ]; then',
        "    # postgres nur auf ausdruecklichen Wunsch: sie ist meist leer und existiert im Ziel schon.",
        "    set -- " + " ".join(shell_word(db) for db in sorted(databases) if db not in POSTGRES_PRESENT_DATABASES),
        "fi",
        'for database in "$@"; do',
        '    case "$database" in',
        *cases,
        '        *) echo "Keine Sicherung fuer Datenbank $database in diesem Lauf" >&2; exit 2 ;;',
        "    esac",
        "done",
        'echo "Fertig. Einstellungen pruefen, dann die Dienste wieder starten."',
        "",
    ]
    return "\n".join(lines)


def postgres_database_inventory(instance: dict[str, Any]) -> tuple[list[str], dict[str, int]]:
    rows = postgres_query(instance, POSTGRES_LIST_DATABASES)
    sizes = {row[0]: int(row[1]) for row in rows if len(row) >= 2}
    return sorted(sizes), sizes


def dump_postgres_instance(
    cfg: dict[str, Any], run_dir: str, instance: dict[str, Any], only: list[str] | None = None,
) -> dict[str, Any]:
    """Dump the global objects and every database of one server and return its entry for the report."""
    backup = cfg["backup"]
    attempts = int(backup.get("stream_attempts", 2))
    databases_enabled = bool(backup.get("postgresql_databases_enabled", False))
    base = f"{run_dir}/postgresql/{instance['name']}"
    entry: dict[str, Any] = {
        "label": instance["label"],
        "version": instance.get("version"),
        "connection": instance.get("endpoint"),
        "roles_bytes": 0,
        "databases": {},
        "settings": postgres_changed_settings(instance) if databases_enabled else [],
        "config_files": {},
    }
    if bool(backup.get("postgresql_roles_enabled", False)):
        destination = f"{base}/globals.sql.zst"
        LOG.info("PostgreSQL %s: Rollen und Rechte", instance["label"])
        stream_compressed(
            cfg,
            postgres_command(instance, "pg_dumpall", "--no-password", "--globals-only"),
            destination,
            attempts=attempts,
        )
        entry["roles_bytes"] = remote_file_size(cfg, destination)
    if databases_enabled:
        databases, sizes = postgres_database_inventory(instance)
        databases = chosen_databases(databases, only, instance["label"])
        for index, db in enumerate(databases, start=1):
            estimated = sizes.get(db, 0)
            LOG.info(
                "PostgreSQL %s %d/%d: %s (%s geschaetzt)",
                instance["label"], index, len(databases), db, format_size(estimated),
            )
            destination = f"{base}/databases/{quote(db, safe='._-')}.sql.zst"
            stream_compressed(
                cfg,
                postgres_command(instance, "pg_dump", "--no-password", f"--dbname={postgres_conninfo(db)}"),
                destination,
                attempts=attempts,
            )
            entry["databases"][db] = {
                "estimated_bytes": estimated,
                "data_bytes": remote_file_size(cfg, destination),
                "extensions": postgres_extensions(instance, db),
            }
    extra: dict[str, tuple[bytes, int]] = {}
    if databases_enabled:
        config = read_postgres_config(instance)
        entry["config_files"] = {name: len(content) for name, content in config.items()}
        extra.update({f"config/{name}": (content, 0o600) for name, content in config.items()})
    if entry["databases"]:
        script = postgres_restore_script(instance, entry, run_id_of(run_dir), base, RUN_CONTENT_HASHES)
        extra["restore.sh"] = (script.encode("utf-8"), 0o700)
    write_remote_files(cfg, base, extra)
    return entry


def backup_postgresql(
    cfg: dict[str, Any], run_dir: str, instances: list[dict[str, Any]], report: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Dump every database and the global objects of each PostgreSQL instance.

    pg_dump works from one snapshot per database, so the dump is consistent
    while the server keeps running, unlike a copy of its data directory. The
    plain SQL format keeps the archives readable in the explorer and restorable
    with psql alone. A container that is removed meanwhile is left out and named
    in ``skipped_instances``; any other failure ends the run. A given report is
    continued.
    """
    backup = cfg["backup"]
    report = report or {
        "databases_enabled": bool(backup.get("postgresql_databases_enabled", False)),
        "roles_enabled": bool(backup.get("postgresql_roles_enabled", False)),
        "instance_count": 0,
        "database_count": 0,
        "estimated_bytes": 0,
        "compressed_bytes": 0,
        "roles_bytes": 0,
        "data_compressed_bytes": 0,
        "instances": {},
        "skipped_instances": [],
    }
    for instance in instances:
        try:
            if instance.get("returned"):
                retry(f"Anmeldung an {instance['label']}", 6, lambda: read_postgres_server(instance))
            entry = dump_postgres_instance(cfg, run_dir, instance)
        except Exception:
            skipped = leave_out_removed_server(
                cfg, "PostgreSQL", instance, f"{run_dir}/postgresql/{instance['name']}",
            )
            if skipped is None:
                raise
            report["skipped_instances"].append(skipped)
            continue
        report["instances"][instance["name"]] = entry
        report["instance_count"] += 1
        report["roles_bytes"] += entry["roles_bytes"]
        for database in entry["databases"].values():
            report["database_count"] += 1
            report["estimated_bytes"] += database["estimated_bytes"]
            report["data_compressed_bytes"] += database["data_bytes"]
        report["compressed_bytes"] = report["roles_bytes"] + report["data_compressed_bytes"]
    return report


def run_id_of(run_dir: str) -> str:
    return run_dir.rstrip("/").rsplit("/", 1)[-1]


def backup_crontab(cfg: dict[str, Any], run_dir: str) -> dict[str, Any]:
    """Save the crontab of root, the one `crontab -e` edits and `crontab -l` prints.

    A host without cron or without a root crontab has nothing to save, which is
    reported but does not fail the run: the policy is shared by all hosts.
    """
    enabled = bool(cfg["backup"].get("crontab_enabled", True))
    report: dict[str, Any] = {
        "enabled": enabled,
        "available": False,
        "present": False,
        "entry_count": 0,
        "compressed_bytes": 0,
    }
    if not enabled:
        return report
    if not command_exists("crontab"):
        LOG.warning("Root-Crontab nicht gesichert: crontab ist auf diesem Host nicht installiert")
        return report
    report["available"] = True
    listing = run(["crontab", "-u", "root", "-l"], capture=True, timeout=60, check=False)
    if listing.returncode != 0:
        if listing.returncode == 1 and "no crontab" in (listing.stderr or "").lower():
            LOG.info("Root hat keine Crontab; nichts zu sichern")
            return report
        raise RuntimeError(
            f"crontab -u root -l fehlgeschlagen ({listing.returncode}): {(listing.stderr or '').strip()[:300]}"
        )
    report["present"] = True
    report["entry_count"] = sum(
        1 for line in listing.stdout.splitlines() if line.strip() and not line.lstrip().startswith("#")
    )
    destination = f"{run_dir}/system/root-crontab.txt.zst"
    LOG.info("Root-Crontab: %d Eintraege", report["entry_count"])
    stream_compressed(
        cfg,
        ["crontab", "-u", "root", "-l"],
        destination,
        attempts=int(cfg["backup"].get("stream_attempts", 2)),
    )
    report["compressed_bytes"] = remote_file_size(cfg, destination)
    return report


SQLITE_HEADER = b"SQLite format 3\x00"
SQLITE_SIDE_FILES = ("-wal", "-shm", "-journal")
# A database is a whole number of pages of at least 512 bytes, so any other file
# is not opened at all, unless its name says database: then it may be a damaged one.
SQLITE_PAGE_UNIT = 512
SQLITE_SUFFIXES = (".db", ".db3", ".sqlite", ".sqlite3", ".sqlitedb", ".s3db")
SQLITE_BUSY_TIMEOUT_SECONDS = 20
SQLITE_LOCK_DEADLINE_SECONDS = 120
SQLITE_WORK_PREFIX = "sqlite-dump-"
SQLITE_FREE_RESERVE_BYTES = 256 * 1024 * 1024
SQLITE_BUSY_CODES = {5, 6}  # SQLITE_BUSY and SQLITE_LOCKED; the module names them only from Python 3.11 on


def is_sqlite_file(path: str) -> bool:
    """Tell a SQLite database by its header. An empty file is none, however it is called."""
    try:
        details = os.lstat(path)
        if not stat.S_ISREG(details.st_mode) or details.st_size == 0:
            return False
        if details.st_size % SQLITE_PAGE_UNIT and not path.lower().endswith(SQLITE_SUFFIXES):
            return False
        with open(path, "rb") as handle:
            return handle.read(len(SQLITE_HEADER)) == SQLITE_HEADER
    except OSError:
        return False


def entry_excluded(parts: list[str], below: list[str], anywhere: list[str]) -> bool:
    """Match one path against the policy's exclusions the way tar does.

    ``parts`` starts with the source's own name. Parents are checked before
    their content, so only a match that ends at this entry matters.
    """
    def matches(pattern: str, names: list[str]) -> bool:
        wanted = pattern.split("/")
        return len(wanted) == len(names) and all(map(fnmatch.fnmatchcase, names, wanted))

    return any(matches(pattern, parts[1:]) for pattern in below) or any(
        matches(pattern, parts[-(pattern.count("/") + 1):]) for pattern in anywhere
    )


def find_sqlite_files(source: str, skipped: list[str], below: list[str], anywhere: list[str]) -> list[str]:
    """Return every SQLite database below a source that the policy backs up."""
    leaf = Path(source).name
    without = set(skipped)
    found: list[str] = []
    for directory, folders, files in os.walk(source):
        relative = os.path.relpath(directory, source)
        parts = [leaf] + ([] if relative == "." else relative.split("/"))
        folders[:] = [
            name for name in folders
            if os.path.join(directory, name) not in without and not entry_excluded(parts + [name], below, anywhere)
        ]
        for name in files:
            path = os.path.join(directory, name)
            if is_sqlite_file(path) and not entry_excluded(parts + [name], below, anywhere):
                found.append(path)
    return sorted(found)


def dump_sqlite(source: str, target: str) -> None:
    """Copy a live database through SQLite's online backup API and check the copy.

    The copy is one transaction and includes what is still in the WAL. Writers
    keep going in WAL mode. Python's backup() waits forever for a database
    that stays locked, so the deadline is kept here. As root, SQLite gives a
    -wal or -shm it has to create to the owner of the database.
    """
    import sqlite3  # only hosts with databases pay for it

    deadline = time.monotonic() + SQLITE_LOCK_DEADLINE_SECONDS

    def give_up(status: int, _remaining: int, _total: int) -> None:
        if status & 0xFF in SQLITE_BUSY_CODES and time.monotonic() > deadline:
            raise TimeoutError(f"Datenbank blieb {SQLITE_LOCK_DEADLINE_SECONDS} Sekunden gesperrt")

    # mode=rw: a missing file is an error instead of a new empty database, and a
    # WAL database without its -shm cannot be read with mode=ro.
    live = sqlite3.connect(f"file:{quote(source)}?mode=rw", uri=True, timeout=SQLITE_BUSY_TIMEOUT_SECONDS)
    try:
        copy = sqlite3.connect(target)
        try:
            copy.text_factory = lambda raw: raw.decode("utf-8", "replace")
            copy.execute("PRAGMA synchronous=OFF")
            live.backup(copy, progress=give_up)
            findings = [" ".join(str(row[0]).split()) for row in copy.execute("PRAGMA quick_check(5)")]
        finally:
            copy.close()
    finally:
        live.close()
    if findings != ["ok"]:
        raise RuntimeError("quick_check meldet: " + ("; ".join(findings)[:300] or "kein Ergebnis"))
    if os.path.exists(target + "-wal") and os.path.getsize(target + "-wal"):
        raise RuntimeError("Dump ist unvollstaendig: das WAL der Kopie wurde nicht uebernommen")


def sqlite_work_directory(cfg: dict[str, Any]) -> str:
    """Create the folder a dump rests in until it is sent, next to the agent's state.

    Not /tmp: it is often held in memory. The run lock is held, so whatever a
    killed run left behind can go.
    """
    parent = state_file(cfg).parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    for leftover in parent.glob(SQLITE_WORK_PREFIX + "*"):
        shutil.rmtree(leftover, ignore_errors=True)
    return tempfile.mkdtemp(prefix=SQLITE_WORK_PREFIX, dir=parent)


def sqlite_roots(
    cfg: dict[str, Any], data_directories: list[str], volumes: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return the folders to search for databases: the backup paths and the volumes that are saved."""
    if not bool(cfg["backup"].get("sqlite_enabled", False)):
        return []
    patterns = configured_exclude_patterns(cfg)
    folders = [(item["source_path"], data_directories) for item in configured_backup_paths(cfg)]
    folders += [
        (item["mountpoint"], [f"{item['mountpoint']}/{path}" for path in item["data_directories"]])
        for item in volumes if item["status"] == "save"
    ]
    roots = []
    for source, skipped in folders:
        below, anywhere, _applied = exclusions_for_source(source, patterns)
        roots.append({"source": source, "skipped": skipped, "below": below, "anywhere": anywhere})
    return roots


def backup_sqlite(cfg: dict[str, Any], run_dir: str, roots: list[dict[str, Any]]) -> dict[str, Any]:
    """Dump every SQLite database below the given roots into ``sqlite/<pfad>.zst``.

    A database that cannot be dumped does not end the run: its raw files stay
    in the archive of their folder and it is reported with the reason.
    """
    enabled = bool(cfg["backup"].get("sqlite_enabled", False))
    report: dict[str, Any] = {
        "enabled": enabled, "database_count": 0, "source_bytes": 0, "compressed_bytes": 0, "files": {}, "failed": [],
    }
    if not enabled:
        return report
    databases: list[str] = []
    for root in roots:
        for path in find_sqlite_files(root["source"], root["skipped"], root["below"], root["anywhere"]):
            if path not in databases:
                databases.append(path)
    if not databases:
        LOG.info("SQLite: keine Datenbank gefunden")
        return report
    attempts = int(cfg["backup"].get("stream_attempts", 2))
    work = sqlite_work_directory(cfg)
    try:
        for index, path in enumerate(databases, start=1):
            shown = path.encode("utf-8", "backslashreplace").decode("utf-8")
            target = os.path.join(work, "dump.sqlite")
            try:
                if shown != path or any(ord(char) < 32 for char in path):
                    raise RuntimeError("Dateiname enthaelt Steuerzeichen oder ist kein gueltiges UTF-8")
                details = os.stat(path)
                needed = details.st_size + (os.path.getsize(path + "-wal") if os.path.exists(path + "-wal") else 0)
                LOG.info("SQLite %d/%d: %s (%s)", index, len(databases), path, format_size(needed))
                free = shutil.disk_usage(work).free
                if free < needed + SQLITE_FREE_RESERVE_BYTES:
                    raise RuntimeError(
                        f"zu wenig Platz fuer den Dump in {Path(work).parent}: {format_size(free)} frei, "
                        f"{format_size(needed + SQLITE_FREE_RESERVE_BYTES)} noetig"
                    )
                dump_sqlite(path, target)
                destination = f"{run_dir}/sqlite{path}.zst"
                stream_compressed(cfg, ["/usr/bin/cat", "--", target], destination, attempts=attempts)
                stored = remote_file_size(cfg, destination)
            except Exception as exc:
                reason = failure_reason(exc)
                LOG.warning("SQLite %s nicht gedumpt, Rohkopie bleibt im Archiv: %s", shown, reason)
                report["failed"].append({"instance": shown, "reason": reason})
                continue
            finally:
                for suffix in ("", *SQLITE_SIDE_FILES):
                    Path(target + suffix).unlink(missing_ok=True)
            report["database_count"] += 1
            report["source_bytes"] += details.st_size
            report["compressed_bytes"] += stored
            report["files"][path] = {
                "source_bytes": details.st_size, "stored_bytes": stored,
                "uid": details.st_uid, "gid": details.st_gid, "mode": f"{stat.S_IMODE(details.st_mode):04o}",
            }
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if report["files"]:
        base = f"{run_dir}/sqlite"
        script = sqlite_restore_script(report["files"], run_id_of(run_dir), base, RUN_CONTENT_HASHES)
        write_remote_files(cfg, base, {"restore.sh": (script.encode("utf-8"), 0o700)})
    return report


def sqlite_live_files(report: dict[str, Any]) -> list[str]:
    """Return the files the dumps replace: each dumped database with its WAL, index and journal."""
    return [path + suffix for path in report["files"] for suffix in ("", *SQLITE_SIDE_FILES)]


def restore_selection(names: list[str], function: str) -> list[str]:
    """Return the end of a restore script: all entries without arguments, else the named ones."""
    return [
        'if [ "$#" -eq 0 ]; then',
        "    set -- " + " ".join(shell_word(name) for name in names),
        "fi",
        'for eintrag in "$@"; do',
        '    case "$eintrag" in',
        *(f"        {shell_word(name)}) {function}_{number} ;;" for number, name in enumerate(names, start=1)),
        '        *) echo "Nicht in diesem Lauf: $eintrag" >&2; exit 2 ;;',
        "    esac",
        "done",
        "",
    ]


RESTORE_CHECK = [
    "pruefen() {  # datei pruefsumme",
    '    [ "$2" != - ] || { echo "Ohne Pruefsumme: $1" >&2; return 0; }',
    """    printf '%s  %s\\n' "$2" "$1" | sha256sum -c --quiet - || { echo "Pruefsumme falsch: $1" >&2; exit 1; }""",
    "}",
    "",
]


def sqlite_restore_script(files: dict[str, dict[str, Any]], run_id: str, base: str, hashes: dict[str, str]) -> str:
    """Write the restore of the SQLite dumps as a shell script that lives beside them.

    It never replaces a file. A leftover -wal or -journal stops it as well,
    because SQLite would apply it to the restored database and damage it.
    """
    names = sorted(files)
    lines = [
        "#!/bin/sh",
        "# RAVEN: Wiederherstellung der SQLite-Datenbanken",
        f"# Quelle {socket.getfqdn()}, Lauf {run_id}",
        "#",
        "# Zuerst die Ordner und Volumes wiederherstellen (filesystem/, volumes/), dann im Ordner",
        "# dieses Skripts als root:",
        "#",
        "#   ZIEL=/tmp/probe sh restore.sh          alle, unterhalb von /tmp/probe",
        "#   ZIEL=/ sh restore.sh /etc/app/x.db     nur diese, an ihren Ort in der Quelle",
        "#",
        "# Den Dienst, der eine Datenbank nutzt, vorher anhalten. Vorhandene Dateien werden nie",
        "# ersetzt: die Datenbank samt -wal, -shm und -journal vorher beiseitelegen.",
        "",
        "set -eu",
        'cd "$(dirname "$0")"',
        ': "${ZIEL:?ZIEL angeben, etwa ZIEL=/tmp/probe oder ZIEL=/ fuer den Ort in der Quelle}"',
        "ZIEL=${ZIEL%/}",
        "",
        *RESTORE_CHECK,
        "wiederherstellen() {  # pfad pruefsumme uid gid modus",
        '    datei="$ZIEL$1"',
        '    for vorhanden in "$datei" "$datei-wal" "$datei-shm" "$datei-journal"; do',
        '        [ ! -e "$vorhanden" ] || { echo "Vorhanden, wird nicht ersetzt: $vorhanden" >&2; exit 1; }',
        "    done",
        '    pruefen "./${1#/}.zst" "$2"',
        '    mkdir -p "$(dirname "$datei")"',
        '    (umask 077; zstd -dc -- "./${1#/}.zst" > "$datei.raven-restore")',
        '    chown "$3:$4" "$datei.raven-restore"',
        '    chmod "$5" "$datei.raven-restore"',
        '    mv "$datei.raven-restore" "$datei"',
        '    echo "ok $datei"',
        "}",
        "",
    ]
    for number, path in enumerate(names, start=1):
        details = files[path]
        digest = hashes.get(f"{base}{path}.zst") or "-"
        lines.append(
            f"db_{number}() {{ wiederherstellen {shell_word(path)} {digest} "
            f"{details['uid']} {details['gid']} {details['mode']}; }}"
        )
    return "\n".join([*lines, "", *restore_selection(names, "db")])


DOCKER_VOLUME_ROOT = Path("/var/lib/docker/volumes")


def docker_volume_list() -> tuple[list[dict[str, Any]], str | None]:
    """Return what Docker knows about each volume, and why that is unknown if it is."""
    if not Path("/usr/bin/docker").exists():
        return [], None
    listing = run(["/usr/bin/docker", "volume", "ls", "-q"], capture=True, timeout=60, check=False)
    if listing.returncode != 0:
        reason = (listing.stderr or "").strip()[:300] or f"docker volume ls endete mit {listing.returncode}"
        if DOCKER_VOLUME_ROOT.is_dir() and any(entry.is_dir() for entry in DOCKER_VOLUME_ROOT.iterdir()):
            return [], reason
        LOG.info("Docker ist installiert, antwortet aber nicht und hat keine Volumes: %s", reason)
        return [], None
    volumes: list[dict[str, Any]] = []
    for name in sorted(set(listing.stdout.split())):
        # One call each: a volume removed since the listing must not hide the others.
        inspect = run(["/usr/bin/docker", "volume", "inspect", name], capture=True, timeout=60, check=False)
        if inspect.returncode == 0:
            volumes.extend(json.loads(inspect.stdout))
    return volumes, None


def docker_volume_users() -> dict[str, list[str]]:
    """Map each volume to the containers that mount it, running or not."""
    listing = run(
        ["/usr/bin/docker", "ps", "-a", "--no-trunc", "--format", "{{.Names}}\t{{.Mounts}}"],
        capture=True, timeout=60, check=False,
    )
    users: dict[str, list[str]] = {}
    for line in listing.stdout.splitlines() if listing.returncode == 0 else []:
        container, _, mounts = line.partition("\t")
        for mount in mounts.split(","):
            if mount and not mount.startswith("/"):
                users.setdefault(mount, []).append(container)
    return users


def volume_excluded_by(name: str, mountpoint: str, patterns: list[str]) -> str | None:
    """Return the policy exclusion that covers a whole volume, by its path or its name."""
    base = [part for part in mountpoint.split("/") if part]
    for pattern in patterns:
        if not pattern.startswith("/"):
            if fnmatch.fnmatchcase(name, pattern):
                return pattern
            continue
        parts = pattern[1:].split("/")
        if len(parts) <= len(base) and all(map(fnmatch.fnmatchcase, base, parts)):
            return pattern
    return None


def folder_entries(path: str) -> list[str] | None:
    """Return what a folder holds, or None if it cannot be read, for example because it was just removed."""
    try:
        return os.listdir(path)
    except OSError:
        return None


def holds_files(directory: str, without: list[str]) -> bool:
    """Tell whether a folder holds anything but folders, leaving out the given ones."""
    skipped = set(without)
    if directory in skipped:
        return False
    for current, folders, files in os.walk(directory):
        folders[:] = [name for name in folders if os.path.join(current, name) not in skipped]
        if files:
            return True
    return False


def folder_bytes(path: str) -> int:
    """Return the size of a folder; files that vanish while du reads do not matter for an estimate."""
    fields = run(["/usr/bin/du", "-sb", "--", path], capture=True, timeout=900, check=False).stdout.split()
    return int(fields[0]) if fields else 0


def source_bytes(source: str) -> int:
    """Return the size of a backup source.

    du ends with 1 as soon as one file vanishes while it reads, which a live
    system does all the time, but still prints the total. Only a missing total
    is an error, as for a source that does not exist.
    """
    proc = run(["/usr/bin/du", "-sb", "--", source], capture=True, timeout=900, check=False)
    fields = proc.stdout.split()
    if not fields:
        raise RuntimeError(f"Groesse der Backupquelle {source} nicht ermittelt: {proc.stderr.strip()[-300:]}")
    return int(fields[0])


def mariadb_data_directories(cfg: dict[str, Any], instances: list[dict[str, Any]]) -> list[str]:
    """Return the host paths of the data directories that the MariaDB dumps cover.

    The answer is kept with the instance: later in the run the server may no
    longer be there to give it.
    """
    if not mariadb_policy_flags(cfg["backup"])[0]:
        return []
    found: set[str] = set()
    for instance in instances:
        if "data_directory" not in instance:
            try:
                rows = mariadb_query("SELECT @@datadir", instance=instance)
            except RuntimeError as exc:
                LOG.info("Datenverzeichnis von %s nicht ermittelt: %s", instance["label"], failure_reason(exc))
                continue
            instance["data_directory"] = (
                docker_host_path(instance["container"], rows[0][0].rstrip("/")) if rows and rows[0] else None
            )
        if instance["data_directory"]:
            found.add(instance["data_directory"])
    return sorted(found)


def volume_state(cfg: dict[str, Any], volume: dict[str, Any], data_directories: list[str]) -> dict[str, Any]:
    """Decide what happens to one Docker volume, and why.

    ``status`` is save, excluded (by the policy), covered (by a database dump
    or a backup path), empty or failed; the last one is reported by mail.
    """
    name, mountpoint, driver, options = (volume[key] for key in ("name", "mountpoint", "driver", "options"))
    sources = [item["source_path"] for item in configured_backup_paths(cfg)]
    device = str(options.get("device", ""))
    inside = excluded_below(mountpoint, data_directories) if mountpoint else []
    pattern = volume_excluded_by(name, mountpoint, configured_exclude_patterns(cfg))
    source = next((item for item in sources for path in (mountpoint, device) if path.startswith(item + "/")), None)
    if pattern:
        status, reason = "excluded", f"Ausschluss {pattern} der Policy"
    elif source:
        status, reason = "covered", f"liegt unter {source} und ist dort enthalten"
    elif options.get("type") == "tmpfs":
        status, reason = "empty", "liegt nur im Arbeitsspeicher"
    elif driver != "local":
        status, reason = "failed", f"Treiber {driver or 'unbekannt'} wird nicht unterstuetzt"
    elif (entries := folder_entries(mountpoint)) is None:
        status, reason = "failed", f"Verzeichnis fehlt oder ist nicht lesbar: {mountpoint}"
    elif device and not os.path.ismount(mountpoint):
        status, reason = "failed", f"nicht eingehaengt: {device}"
    elif not entries:
        status, reason = "empty", "ist leer"
    elif (inside or mountpoint in data_directories) and not holds_files(mountpoint, data_directories):
        status, reason = "covered", "Inhalt ist durch den Datenbank-Dump gesichert"
    else:
        status, reason = "save", ""
    return {
        "data_directories": inside, "status": status, "reason": reason,
        "logical_bytes": folder_bytes(mountpoint) - sum(folder_bytes(f"{mountpoint}/{path}") for path in inside)
        if status == "save" else 0,
    }


def volume_entry(volume: dict[str, Any], users: dict[str, list[str]]) -> dict[str, Any]:
    name = str(volume["Name"])
    return {
        "name": name, "mountpoint": str(volume.get("Mountpoint") or ""), "driver": str(volume.get("Driver", "")),
        "options": volume.get("Options") or {}, "labels": volume.get("Labels") or {},
        "containers": sorted(users.get(name, [])),
    }


def plan_docker_volumes(cfg: dict[str, Any], data_directories: list[str]) -> list[dict[str, Any]]:
    """Decide for every Docker volume of the host what happens to it, and why.

    A volume is saved unless there is a reason not to, so a new one is part of
    the next run without anybody naming it.
    """
    volumes, unavailable = docker_volume_list()
    if unavailable:
        return [{"name": "alle", "status": "failed", "reason": f"Docker antwortet nicht: {unavailable}"}]
    if not volumes:
        return []
    users = docker_volume_users()
    plan: list[dict[str, Any]] = []
    for volume in volumes:
        entry = volume_entry(volume, users)
        plan.append({**entry, **volume_state(cfg, entry, data_directories)})
    return plan


def uncover_volumes(
    cfg: dict[str, Any], plan: list[dict[str, Any]], uncovered: list[str], data_directories: list[str],
) -> list[dict[str, Any]]:
    """Decide again on the volumes with data that no dump covers after all; ``data_directories`` are still covered.

    Docker is not asked. The plan holds all it takes, and a daemon that is
    silent by now must not cost the other volumes of the host. What was
    excluded or could not be saved anyway stays as it is.
    """
    result = []
    for entry in plan:
        if entry["status"] in {"save", "covered"} and (
            entry["mountpoint"] in uncovered or excluded_below(entry["mountpoint"], uncovered)
        ):
            if os.path.isdir(entry["mountpoint"]):
                entry = {**entry, **volume_state(cfg, entry, data_directories)}
            else:
                entry = {**entry, "status": "removed", "reason": "wurde mit seinem Container entfernt"}
        result.append(entry)
    return result


def backup_docker_volumes(
    cfg: dict[str, Any], run_dir: str, plan: list[dict[str, Any]], replaced: list[str],
) -> dict[str, Any]:
    """Store each planned volume as ``volumes/<name>.tar.zst``, with owners, modes, ACLs and attributes.

    A volume that fails is reported and the run goes on with the others.
    """
    report: dict[str, Any] = {
        "enabled": bool(cfg["backup"].get("docker_volumes_enabled", False)),
        "volume_count": 0, "logical_bytes": 0, "stored_bytes": 0, "volumes": {}, "failed": [],
    }
    attempts = int(cfg["backup"].get("stream_attempts", 2))
    patterns = configured_exclude_patterns(cfg)
    for entry in plan:
        name = entry["name"]
        if entry["status"] == "save":
            destination = f"{run_dir}/volumes/{name}.tar.zst"
            LOG.info("Docker-Volume %s (%s) -> %s", name, format_size(entry["logical_bytes"]), destination)
            try:
                below, anywhere, applied = exclusions_for_source(entry["mountpoint"], patterns)
                stored = stream_tar(
                    cfg, entry["mountpoint"], destination, attempts=attempts,
                    excluded=entry["data_directories"], below=below, anywhere=anywhere, replaced=replaced,
                )
            except Exception as exc:
                entry = {**entry, "status": "failed", "reason": failure_reason(exc)}
            else:
                entry = {
                    **entry, "status": "saved", "destination": destination, "stored_bytes": stored,
                    "exclude_patterns": applied,
                    "sqlite": [path for path in replaced if path.startswith(entry["mountpoint"] + "/")
                               and not path.endswith(SQLITE_SIDE_FILES)],
                }
                report["volume_count"] += 1
                report["logical_bytes"] += entry["logical_bytes"]
                report["stored_bytes"] += stored
        if entry["status"] == "failed":
            LOG.warning("Docker-Volume %s nicht gesichert: %s", name, entry["reason"])
            report["failed"].append({"instance": name, "reason": entry["reason"]})
        elif entry["status"] != "saved":
            LOG.info("Docker-Volume %s ausgelassen: %s", name, entry["reason"])
        report["volumes"][name] = {key: value for key, value in entry.items() if key != "name"}
    saved = {name: entry for name, entry in report["volumes"].items() if entry["status"] == "saved"}
    if saved:
        base = f"{run_dir}/volumes"
        script = volume_restore_script(saved, run_id_of(run_dir), base, RUN_CONTENT_HASHES)
        write_remote_files(cfg, base, {"restore.sh": (script.encode("utf-8"), 0o700)})
    return report


def volume_restore_script(volumes: dict[str, dict[str, Any]], run_id: str, base: str, hashes: dict[str, str]) -> str:
    """Write the restore of the Docker volumes as a shell script that lives beside the archives.

    A missing volume is created with the labels of the source, so Compose
    recognizes it as its own. Only an empty volume is filled.
    """
    names = sorted(volumes)
    lines = [
        "#!/bin/sh",
        "# RAVEN: Wiederherstellung der Docker-Volumes",
        f"# Quelle {socket.getfqdn()}, Lauf {run_id}",
        "#",
        "# Als root im Ordner dieses Skripts:",
        "#",
        "#   ZIEL=/tmp/probe sh restore.sh      alle nach /tmp/probe/<volume>/_data, ohne Docker",
        "#   ZIEL=docker sh restore.sh <name>   in das Docker-Volume, das bei Bedarf angelegt wird",
        "#",
        "# Besitzer (numerisch), Rechte, ACLs und Attribute kommen aus dem Archiv. Gefuellt wird nur",
        "# ein leeres Volume, das kein laufender Container benutzt. Datenbankserver und SQLite-",
        "# Dateien sind nicht enthalten: danach postgresql/, mariadb/ und sqlite/ einspielen.",
        "",
        "set -eu",
        'cd "$(dirname "$0")"',
        ': "${ZIEL:?ZIEL angeben, etwa ZIEL=/tmp/probe oder ZIEL=docker}"',
        "",
        *RESTORE_CHECK,
        "entpacken() {  # name pruefsumme ordner",
        '    [ -z "$(ls -A "$3")" ] || { echo "Nicht leer, wird nicht ersetzt: $3" >&2; exit 1; }',
        '    pruefen "./$1.tar.zst" "$2"',
        "    zstd -dc -- \"./$1.tar.zst\" | tar --acls --xattrs '--xattrs-include=*' --numeric-owner -p -xf - "
        '-C "$(dirname "$3")"',
        '    echo "ok $3"',
        "}",
        "",
        "wiederherstellen() {  # name pruefsumme [optionen fuer docker volume create]",
        '    name=$1 summe=$2; shift 2',
        '    if [ "$ZIEL" != docker ]; then',
        '        mkdir -p "$ZIEL/$name/_data"',
        '        entpacken "$name" "$summe" "$ZIEL/$name/_data"',
        "        return",
        "    fi",
        '    [ -z "$(docker ps -q --filter "volume=$name")" ] || { echo "Container mit $name zuerst anhalten" >&2; exit 1; }',
        '    docker volume inspect "$name" >/dev/null 2>&1 || docker volume create "$@" "$name" >/dev/null',
        '    ordner=$(docker volume inspect -f "{{.Mountpoint}}" "$name")',
        '    entpacken "$name" "$summe" "$ordner"',
        "}",
        "",
    ]
    for number, name in enumerate(names, start=1):
        entry = volumes[name]
        digest = hashes.get(f"{base}/{name}.tar.zst") or "-"
        create = [f"--label={key}={value}" for key, value in sorted((entry.get("labels") or {}).items())]
        create += [f"--opt={key}={value}" for key, value in sorted((entry.get("options") or {}).items())]
        if entry.get("containers"):
            lines.append(f"# genutzt von: {', '.join(entry['containers'])}")
        lines.extend(f"# dazu aus sqlite/: {path}" for path in entry.get("sqlite", []))
        call = " ".join(["wiederherstellen", shell_word(name), digest, *map(shell_word, create)])
        lines.append(f"volume_{number}() {{ {call}; }}")
    return "\n".join([*lines, "", *restore_selection(names, "volume")])


def find_previous_backup(cfg: dict[str, Any], remote_home: str) -> str | None:
    command = (
        f"find {shlex.quote(remote_home)} -mindepth 2 -maxdepth 2 -type f -name .backup-ok "
        "-printf '%h\\n' | sort | tail -n 1"
    )
    proc = ssh(cfg, command, capture=True, timeout=60)
    value = proc.stdout.strip()
    return value or None


def excluded_below(source: str, excluded_paths: list[str]) -> list[str]:
    """Return the excluded paths below one source, relative to that source."""
    base = Path(source)
    relative: list[str] = []
    for path in excluded_paths:
        candidate = Path(path)
        if candidate != base and base in candidate.parents:
            relative.append(candidate.relative_to(base).as_posix())
    return sorted(relative)


@contextmanager
def exclude_list(lines: list[str]) -> Iterator[str | None]:
    """Hold exact paths to leave out in a file; as arguments, many could outgrow the command line."""
    if not lines:
        yield None
        return
    handle, name = tempfile.mkstemp(prefix="raven-exclude-", suffix=".txt")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", errors="surrogateescape") as output:
            output.writelines(f"{line}\n" for line in lines)
        yield name
    finally:
        Path(name).unlink(missing_ok=True)


def stream_tar(
    cfg: dict[str, Any], source: str, destination: str, *, attempts: int, excluded: list[str],
    below: list[str], anywhere: list[str], replaced: list[str],
) -> int:
    """Pack one folder into a checked tar.zst on the target and return its size there.

    ``replaced`` are the absolute paths of files that another artefact of the
    run already holds in a better form, such as a dumped SQLite database.
    """
    parent = str(Path(source).parent)
    leaf = Path(source).name
    # GNU tar exits with 1 when a file changed or vanished while it was read.
    # The archive is complete and readable, and a live system such as a database
    # directory does that on every run, so retrying cannot help; only exit 2 and
    # above are real errors.
    exclude_args = tar_exclude_args(leaf, excluded, below, anywhere)
    # tar writes every member name to the index file while it packs, so the
    # portal can show the archive's contents without decompressing it. C.UTF-8
    # makes names come out the way the portal lists them.
    handle, index_file = tempfile.mkstemp(prefix="raven-archive-index-", suffix=".txt")
    os.close(handle)
    try:
        with exclude_list([f"{leaf}/{path}" for path in excluded_below(source, replaced)]) as list_file:
            exact_args = ["--anchored", "--no-wildcards", f"--exclude-from={list_file}"] if list_file else []
            stream_compressed(
                cfg,
                ["/usr/bin/env", "LC_ALL=C.UTF-8",
                 "/usr/bin/tar", "--acls", "--xattrs", "--numeric-owner", *exact_args, *exclude_args,
                 "-v", f"--index-file={index_file}", "-C", parent, "-cf", "-", leaf],
                destination,
                attempts=attempts,
                tolerated_exit_codes=frozenset({1}),
            )
        stored_bytes = remote_file_size(cfg, destination)
        upload_archive_index(cfg, index_file, destination, stored_bytes)
        return stored_bytes
    finally:
        Path(index_file).unlink(missing_ok=True)


def backup_filesystems(
    cfg: dict[str, Any], run_dir: str,
    excluded_paths: list[str] | None = None, replaced: list[str] | None = None,
) -> dict[str, Any]:
    backup = cfg["backup"]
    attempts = int(backup.get("rsync_attempts", 3))
    report: dict[str, Any] = {"sources": {}}
    patterns = configured_exclude_patterns(cfg)
    for item in configured_backup_paths(cfg):
        source = item["source_path"]
        name = item["target_name"]
        mode = item["mode"]
        if not Path(source).is_dir():
            raise RuntimeError(f"Backupquelle fehlt oder ist kein Ordner: {source}")
        logical_bytes = source_bytes(source)
        excluded = excluded_below(source, excluded_paths or [])
        for path in excluded:
            LOG.info("%s/%s ausgelassen: Datenverzeichnis ist durch den PostgreSQL-Dump gesichert", source, path)
        below, anywhere, applied = exclusions_for_source(source, patterns)
        if applied:
            LOG.info("%s: Ausschluesse der Policy: %s", source, ", ".join(applied))
        destination = f"{run_dir}/filesystem/{name}.tar.zst"
        LOG.info("Persistentes Tar.Zstd %s -> %s", source, destination)
        stored_bytes = stream_tar(
            cfg, source, destination, attempts=attempts, excluded=excluded, below=below, anywhere=anywhere,
            replaced=replaced or [],
        )
        report["sources"][source] = {
            "target_name": name,
            "mode": mode,
            "destination": destination,
            "logical_bytes": logical_bytes,
            "stored_bytes": stored_bytes,
            "persistent": True,
            "excluded": excluded,
            "exclude_patterns": applied,
        }
    return report


def write_remote_json(cfg: dict[str, Any], remote_file: str, payload: dict[str, Any]) -> None:
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n"
    if cfg.get("direct"):
        put_file(cfg, remote_file, serialized.encode("utf-8"))
        return
    temp = remote_file + ".partial"
    command = (
        f"umask 077; cat > {shlex.quote(temp)} && mv -f {shlex.quote(temp)} {shlex.quote(remote_file)}"
    )
    ssh(cfg, command, input_text=serialized, timeout=60)


def append_remote_log(cfg: dict[str, Any], remote_file: str, payload: dict[str, Any]) -> None:
    serialized = json.dumps(payload, sort_keys=True, ensure_ascii=False) + "\n"
    ssh(cfg, f"umask 077; cat >> {shlex.quote(remote_file)}", input_text=serialized, timeout=60)


def send_mail(
    cfg: dict[str, Any],
    subject: str,
    title: str,
    body: str,
    *,
    success: bool,
    report_rows: list[tuple[str, str]] | None = None,
) -> None:
    smtp = cfg["smtp"]
    recipients_raw = smtp.get("to", [])
    recipients = [recipients_raw] if isinstance(recipients_raw, str) else list(recipients_raw)
    recipients = [str(value).strip() for value in recipients if str(value).strip()]
    if not recipients:
        raise ValueError("smtp.to enthaelt keine Empfaengeradresse")
    message = EmailMessage()
    message["From"] = str(smtp["from_address"])
    message["To"] = ", ".join(recipients)
    message["Subject"] = subject
    message.set_content(f"{title}\n\n{body}\n")
    color = "#137333" if success else "#b3261e"
    escaped_body = html.escape(body).replace("\n", "<br>")
    rows_html = ""
    if report_rows:
        rows_html = "<table role=\"presentation\" style=\"width:100%;border-collapse:collapse;margin-top:20px;\">"
        for label, value in report_rows:
            rows_html += (
                "<tr>"
                f'<th style="text-align:left;padding:9px;border-bottom:1px solid #ddd;background:#f5f7f9;">{html.escape(label)}</th>'
                f'<td style="padding:9px;border-bottom:1px solid #ddd;">{html.escape(value)}</td>'
                "</tr>"
            )
        rows_html += "</table>"
    message.add_alternative(
        f"""<!doctype html><html lang="de"><body style="font-family:Arial,sans-serif;background:#f5f7f9;padding:24px;">
<div style="max-width:800px;margin:auto;background:#fff;border:1px solid #dfe3e7;border-radius:8px;overflow:hidden;">
<div style="background:{color};color:white;padding:20px 24px;"><h1 style="margin:0;font-size:22px;">{html.escape(title)}</h1></div>
<div style="padding:24px;line-height:1.5;">{escaped_body}{rows_html}</div></div></body></html>""",
        subtype="html",
    )
    with smtplib.SMTP(str(smtp["host"]), int(smtp["port"]), timeout=float(smtp.get("timeout_seconds", 20))) as client:
        client.ehlo()
        client.login(str(smtp["username"]), str(smtp["password"]))
        client.send_message(message, to_addrs=recipients)


def notifications_enabled(cfg: dict[str, Any], event: str) -> bool:
    notifications = cfg.get("notifications", {})
    if event == "success":
        return bool(notifications.get("mail_on_success", cfg["backup"].get("notify_on_success", False)))
    if event == "failure":
        return bool(notifications.get("mail_on_failure", True))
    if event == "skipped":
        return bool(notifications.get("mail_on_skipped", False))
    raise ValueError(f"unbekannter Benachrichtigungstyp: {event}")


def run_content_hashes(run_dir: str) -> dict[str, str]:
    """Return the checksum of every artefact of this run, keyed by its run path."""
    prefix = run_dir.rstrip("/") + "/"
    return {
        path[len(prefix):]: digest
        for path, digest in sorted(RUN_CONTENT_HASHES.items())
        if path.startswith(prefix)
    }


def run_content_fingerprint(run_dir: str) -> str | None:
    """Fold the artefact checksums into one value that identifies the content.

    Two runs with the same fingerprint hold byte-identical data, which is a far
    stronger statement than two runs that merely have the same size.
    """
    hashes = run_content_hashes(run_dir)
    if not hashes:
        return None
    digest = hashlib.sha256()
    for name, value in hashes.items():
        digest.update(f"{name}\0{value}\n".encode("utf-8"))
    return digest.hexdigest()


def notify_skipped(cfg: dict[str, Any], reason: str) -> None:
    """Report a refused backup by mail when the policy asks for it."""
    if not notifications_enabled(cfg, "skipped"):
        return
    try:
        send_mail(
            cfg,
            f"[Backup-UEBERSPRUNGEN] {socket.getfqdn()}",
            "Backup nicht faellig",
            f"Quelle: {socket.getfqdn()}\nZeit: {datetime.now(timezone.utc).isoformat()}\nGrund: {reason}",
            success=True,
            report_rows=[
                ("Status", "Uebersprungen"),
                ("Quelle", socket.getfqdn()),
                ("Backup-Policy", str(cfg["backup"].get("policy_name", "Legacy"))),
                ("Grund", reason),
            ],
        )
    except Exception:
        LOG.exception("Mail ueber den uebersprungenen Lauf konnte nicht gesendet werden")


def describe_skipped_postgres(skipped: list[dict[str, str]]) -> str:
    return "; ".join(f"{item['instance']}: {item['reason']}" for item in skipped)


def notify_degraded(
    cfg: dict[str, Any], run_id: str, skipped: list[dict[str, str]],
    mariadb_skipped: list[dict[str, str]] | None = None, sqlite_failed: list[dict[str, str]] | None = None,
    volumes_failed: list[dict[str, str]] | None = None,
) -> None:
    """Warn by mail that a finished backup left something out, naming each object and the cause."""
    servers = [("PostgreSQL", item) for item in skipped] + [("MariaDB", item) for item in mariadb_skipped or []]
    files = [("SQLite", item) for item in sqlite_failed or []]
    volumes = [("Docker-Volume", item) for item in volumes_failed or []]
    entries = servers + files + volumes
    if not entries or not notifications_enabled(cfg, "failure"):
        return
    explanations = []
    if servers:
        explanations.append(
            "Einzelne Datenbankserver waren nicht erreichbar oder wurden waehrend des Laufs entfernt; "
            "ihre Dumps sind nicht enthalten."
        )
    if files:
        explanations.append(
            "Einzelne SQLite-Datenbanken liessen sich nicht dumpen; enthalten ist nur ihre Rohkopie, "
            "die inkonsistent sein kann."
        )
    if volumes:
        explanations.append("Einzelne Docker-Volumes sind nicht enthalten.")
    engines = sorted({engine for engine, _item in servers}, reverse=True)
    title = "Backup mit Warnungen" if files or volumes else f"Backup ohne {' und '.join(engines)}-Instanzen"
    try:
        send_mail(
            cfg,
            f"[Backup-WARNUNG] {socket.getfqdn()} {run_id}",
            title,
            "Das Backup ist abgeschlossen. " + " ".join(explanations) + "\n"
            f"Quelle: {socket.getfqdn()}\nBackup-ID: {run_id}\n"
            + "\n".join(f"{engine} {item['instance']}: {item['reason']}" for engine, item in entries),
            success=False,
            report_rows=[("Status", "Mit Warnung abgeschlossen"), ("Backup-ID", run_id)]
            + [(f"{'Nur Rohkopie' if engine == 'SQLite' else 'Nicht gesichert'}: {engine} {item['instance']}",
                item["reason"]) for engine, item in entries],
        )
    except Exception:
        LOG.exception("Warnmail ueber ausgelassene Objekte konnte nicht gesendet werden")


def execute_backup(
    cfg: dict[str, Any], force_success_mail: bool, direct: bool = False, receiver: str = "",
) -> dict[str, Any]:
    """Back up this server the way the order allows, see ``direct_access``."""
    global CURRENT_RUN_ID
    started = datetime.now().astimezone()
    run_id = started.strftime("%Y%m%d%H%M%S") + f"{started.microsecond // 1000:03d}"
    CURRENT_RUN_ID = run_id
    RUN_CONTENT_HASHES.clear()
    RUN_FILE_SIZES.clear()
    by_ticket = (direct or bool(receiver)) and CURRENT_COMMAND_ID is not None

    def announce() -> None:
        post_command_state(cfg, CURRENT_COMMAND_ID, "running", run_id=run_id, message="Backup laeuft")

    if by_ticket:
        # The ticket is good for this one run, so the portal has to know its name before it is asked for one.
        announce()
    with (
        direct_access(
            cfg, command_endpoint(cfg, CURRENT_COMMAND_ID), run_id, f"{cfg['backup']['expected_remote_home']}/{run_id}", announce,
            direct=direct, receiver=receiver,
        ) if by_ticket else nullcontext()
    ):
        return perform_backup(cfg, run_id, started, force_success_mail)


def perform_backup(cfg: dict[str, Any], run_id: str, started: datetime, force_success_mail: bool) -> dict[str, Any]:
    global CURRENT_PHASE
    backup = cfg["backup"]
    CURRENT_PHASE = "preflight"
    preflight_result = preflight(cfg)
    remote_home = preflight_result["remote_home"]
    run_dir = f"{remote_home}/{run_id}"
    direct = cfg.get("direct")
    previous = None
    if not direct:
        ssh(cfg, f"umask 077; mkdir -p {shlex.quote(run_dir)}", timeout=60)
        previous = find_previous_backup(cfg, remote_home)
    LOG.info("Backup %s gestartet; vorheriger erfolgreicher Lauf: %s", run_id, previous or "keiner")
    post_status(
        cfg,
        "started",
        {
            "run_id": run_id,
            "command_id": CURRENT_COMMAND_ID,
            "started_at": started.isoformat(),
            "phase": "started",
            "previous": previous,
        },
    )

    CURRENT_PHASE = "mariadb"
    if preflight_result["mariadb_enabled"]:
        db_report = backup_databases(cfg, run_dir)
    else:
        db_report = {
            "database_count": 0,
            "estimated_bytes": 0,
            "compressed_bytes": 0,
            "schema_compressed_bytes": 0,
            "data_compressed_bytes": 0,
            "data_file_count": 0,
            "split_database_count": 0,
            "users_and_grants_bytes": 0,
            "users_and_grants_statements": 0,
            "databases": {},
            "databases_enabled": False,
            "users_enabled": False,
            "disabled": True,
        }
    mariadb, postgres = preflight_result["mariadb_instances"], preflight_result["postgresql_instances"]
    planned_directories = {item["data_directory"] for item in mariadb + postgres if item.get("data_directory")}
    backup_mariadb_instances(cfg, run_dir, mariadb, db_report)
    db_report["skipped_instances"] = preflight_result["mariadb_skipped"] + db_report["skipped_instances"]
    CURRENT_PHASE = "postgresql"
    pg_report = backup_postgresql(cfg, run_dir, postgres)
    pg_report["skipped_instances"] = preflight_result["postgresql_skipped"] + pg_report["skipped_instances"]
    CURRENT_PHASE = "databases"
    dump_returned_servers(cfg, run_dir, [
        (backup_mariadb_instances, mariadb, db_report), (backup_postgresql, postgres, pg_report),
    ])
    CURRENT_PHASE = "crontab"
    crontab_report = backup_crontab(cfg, run_dir)
    # Only what was dumped may be missing from the archives, and no folder that
    # also holds the old data of a server that came back on other storage.
    dumped = [item for item in postgres if item["name"] in pg_report["instances"]]
    dumped += [item for item in mariadb if item["name"] in db_report["instances"]]
    uncovered = sorted(planned_directories - {item.get("data_directory") for item in dumped})
    dumped = [
        item for item in dumped if item.get("data_directory") and not excluded_below(item["data_directory"], uncovered)
    ]
    data_directories = dumped_data_directories(cfg, [item for item in dumped if item in postgres])
    volume_plan = uncover_volumes(
        cfg, preflight_result["docker_volumes"], uncovered,
        data_directories + [item["data_directory"] for item in dumped if item in mariadb],
    )
    CURRENT_PHASE = "sqlite"
    sqlite_report = backup_sqlite(cfg, run_dir, sqlite_roots(cfg, data_directories, volume_plan))
    replaced = sqlite_live_files(sqlite_report)
    CURRENT_PHASE = "filesystem"
    fs_report = backup_filesystems(cfg, run_dir, data_directories, replaced)
    CURRENT_PHASE = "volumes"
    volume_report = backup_docker_volumes(cfg, run_dir, volume_plan, replaced)
    CURRENT_PHASE = "finalize"
    run_bytes = sum(RUN_FILE_SIZES.values()) if direct else int(
        ssh(cfg, f"du -sb -- {shlex.quote(run_dir)}", capture=True, timeout=1800).stdout.split()[0])
    finished = datetime.now().astimezone()
    classifications: dict[str, Any] = {}
    for source, source_report in fs_report["sources"].items():
        target_name = source_report["target_name"]
        classifications[f"filesystem_{target_name}"] = {
            "label": f"Dateisystem {source}",
            "kind": "filesystem",
            "mode": source_report["mode"],
            "persistent": source_report["persistent"],
            "logical_bytes": source_report["logical_bytes"],
            "stored_bytes": source_report["stored_bytes"],
            "destination": source_report["destination"],
        }
    classifications.update({
        "mariadb_users": {
            "label": "MariaDB Benutzer und Rechte",
            "kind": "mariadb-users",
            "enabled": db_report["users_enabled"],
            "compressed_bytes": db_report["users_and_grants_bytes"],
            "statement_count": db_report["users_and_grants_statements"],
        },
        "mariadb_schemas": {
            "label": "MariaDB Schemas",
            "kind": "mariadb-schema",
            "enabled": db_report["databases_enabled"],
            "compressed_bytes": db_report["schema_compressed_bytes"],
            "file_count": db_report["database_count"],
        },
        "mariadb_data": {
            "label": "MariaDB Daten",
            "kind": "mariadb-data",
            "enabled": db_report["databases_enabled"],
            "estimated_bytes": db_report["estimated_bytes"],
            "compressed_bytes": db_report["data_compressed_bytes"],
            "file_count": db_report["data_file_count"],
            "split_database_count": db_report["split_database_count"],
        },
        "postgresql_roles": {
            "label": "PostgreSQL Rollen und Rechte",
            "kind": "postgresql-roles",
            "enabled": pg_report["roles_enabled"],
            "compressed_bytes": pg_report["roles_bytes"],
            "instance_count": pg_report["instance_count"],
        },
        "postgresql_data": {
            "label": "PostgreSQL Datenbanken",
            "kind": "postgresql-data",
            "enabled": pg_report["databases_enabled"],
            "estimated_bytes": pg_report["estimated_bytes"],
            "compressed_bytes": pg_report["data_compressed_bytes"],
            "file_count": pg_report["database_count"],
        },
        "root_crontab": {
            "label": "Root-Crontab",
            "kind": "crontab",
            "enabled": crontab_report["enabled"],
            "compressed_bytes": crontab_report["compressed_bytes"],
            "entry_count": crontab_report["entry_count"],
        },
        "sqlite_data": {
            "label": "SQLite-Datenbanken",
            "kind": "sqlite-data",
            "enabled": sqlite_report["enabled"],
            "compressed_bytes": sqlite_report["compressed_bytes"],
            "file_count": sqlite_report["database_count"],
        },
        "docker_volumes": {
            "label": "Docker-Volumes",
            "kind": "docker-volumes",
            "enabled": volume_report["enabled"],
            "logical_bytes": volume_report["logical_bytes"],
            "stored_bytes": volume_report["stored_bytes"],
            "file_count": volume_report["volume_count"],
        },
    })
    report = {
        "status": "ok",
        "run_id": run_id,
        "source_hostname": socket.getfqdn(),
        "target_hostname": direct["target"] if direct else str(cfg["backup"]["expected_remote_hostname"]),
        "direct": bool(direct),
        "started_at": started.isoformat(),
        "finished_at": finished.isoformat(),
        "duration_seconds": round((finished - started).total_seconds(), 3),
        "logical_run_bytes": run_bytes,
        "protected_logical_bytes": sum(
            int(item["logical_bytes"]) for item in fs_report["sources"].values()
        ) + int(db_report["estimated_bytes"]) + int(pg_report["estimated_bytes"])
        + int(volume_report["logical_bytes"]),
        "previous_successful_backup": previous,
        "content_hashes": run_content_hashes(run_dir),
        "run_content_sha256": run_content_fingerprint(run_dir),
        "policy": {
            "id": backup.get("policy_id"),
            "name": backup.get("policy_name", "Legacy"),
            "paths": configured_backup_paths(cfg),
            "exclude_patterns": configured_exclude_patterns(cfg),
        },
        "mariadb": db_report,
        "postgresql": pg_report,
        "crontab": crontab_report,
        "sqlite": sqlite_report,
        "docker_volumes": volume_report,
        "filesystem": fs_report,
        "classifications": classifications,
    }
    if CURRENT_COMMAND_ID is not None:
        report["command_id"] = CURRENT_COMMAND_ID
    if direct:
        # The portal compares the target with this list and then writes the marker itself.
        report["files"] = {path.removeprefix(run_dir + "/"): size for path, size in RUN_FILE_SIZES.items()}
        attempts = int(backup.get("stream_attempts", 2))
        retry("Abschluss des Laufs", attempts, lambda: write_remote_json(cfg, f"{run_dir}/manifest.json", report))
        if waiting := seal_direct(cfg, run_id):
            LOG.warning("%s", waiting)
        del report["files"]
    else:
        write_remote_json(cfg, f"{run_dir}/manifest.json", report)
        append_remote_log(cfg, f"{run_dir}/backup.log", report)
        write_remote_json(cfg, f"{run_dir}/.backup-ok", report)
    record_successful_backup(cfg, report)
    # The list of databases can outgrow the portal's request limit; the manifest keeps it.
    post_status(cfg, "success", {**report, "sqlite": without_details(sqlite_report, "files")})
    LOG.info(
        "BACKUP OK: run=%s duration=%.3fs volume=%s",
        run_id,
        report["duration_seconds"],
        format_size(run_bytes),
    )

    notify_degraded(
        cfg, run_id, pg_report["skipped_instances"], db_report["skipped_instances"],
        sqlite_report["failed"], volume_report["failed"],
    )
    notify_success = notifications_enabled(cfg, "success") or force_success_mail
    if notify_success:
        users_size = classifications["mariadb_users"]["compressed_bytes"]
        schema_size = classifications["mariadb_schemas"]["compressed_bytes"]
        data_size = classifications["mariadb_data"]["compressed_bytes"]
        body = (
            f"Quelle: {report['source_hostname']}\nZiel: {report['target_hostname']}\n"
            f"Backup-ID: {run_id}\nDauer: {report['duration_seconds']} Sekunden\n"
            f"Persistentes Laufvolumen: {format_size(run_bytes)}\n"
            f"Geschuetztes logisches Volumen: {format_size(report['protected_logical_bytes'])}\n"
            f"Datenbanken: {db_report['database_count']}"
        )
        rows: list[tuple[str, str]] = [
            ("Status", "Erfolgreich"),
            ("Backup-ID", run_id),
            ("Quelle", report["source_hostname"]),
            ("Ziel", report["target_hostname"]),
            ("Dauer", f"{report['duration_seconds']:.3f} Sekunden"),
            ("Persistentes Laufvolumen", format_size(run_bytes)),
            ("Geschuetztes logisches Volumen", format_size(report["protected_logical_bytes"])),
            ("Backup-Policy", str(report["policy"]["name"])),
        ]
        for source, source_report in fs_report["sources"].items():
            rows.append(
                (
                    f"Dateisystem {source}",
                    f"{format_size(source_report['logical_bytes'])} logisch, "
                    f"{format_size(source_report['stored_bytes'])} gespeichert, Modus {source_report['mode']}",
                )
            )
        rows.extend([
            (
                "MariaDB Benutzer und Rechte",
                (f"{format_size(users_size)}, {db_report['users_and_grants_statements']} CREATE USER/GRANT-Anweisungen"
                 if db_report["users_enabled"] else "durch Policy deaktiviert"),
            ),
            ("MariaDB Schemas", (f"{format_size(schema_size)}, {db_report['database_count']} Dateien"
                                 if db_report["databases_enabled"] else "durch Policy deaktiviert")),
            (
                "MariaDB Daten",
                (f"{format_size(data_size)} komprimiert, {format_size(db_report['estimated_bytes'])} geschaetzt, "
                 f"{db_report['data_file_count']} Dateien" if db_report["databases_enabled"]
                 else "durch Policy deaktiviert"),
            ),
            ("Tabellen-Fallback", f"{db_report['split_database_count']} Datenbanken"),
            (
                "PostgreSQL",
                (f"{pg_report['database_count']} Datenbanken in {pg_report['instance_count']} Instanzen, "
                 f"{format_size(pg_report['compressed_bytes'])} komprimiert"
                 if pg_report["databases_enabled"] or pg_report["roles_enabled"] else "durch Policy deaktiviert"),
            ),
            (
                "Root-Crontab",
                (f"{crontab_report['entry_count']} Eintraege, {format_size(crontab_report['compressed_bytes'])} komprimiert"
                 if crontab_report["present"]
                 else "keine Crontab vorhanden" if crontab_report["available"]
                 else "crontab nicht installiert" if crontab_report["enabled"]
                 else "durch Policy deaktiviert"),
            ),
            (
                "SQLite",
                (f"{sqlite_report['database_count']} Datenbanken, {format_size(sqlite_report['compressed_bytes'])} "
                 "komprimiert" if sqlite_report["enabled"] else "durch Policy deaktiviert"),
            ),
            (
                "Docker-Volumes",
                (f"{volume_report['volume_count']} Volumes, {format_size(volume_report['stored_bytes'])} gespeichert"
                 if volume_report["enabled"] else "durch Policy deaktiviert"),
            ),
            ("Vorheriges Backup", previous or "keines"),
        ])
        if db_report.get("instances"):
            rows.append((
                "MariaDB in Containern",
                ", ".join(f"{item['label']} ({item['database_count']} Datenbanken)"
                          for item in db_report["instances"].values()),
            ))
        if db_report["skipped_instances"]:
            rows.append(("MariaDB nicht gesichert", describe_skipped_postgres(db_report["skipped_instances"])))
        if pg_report["skipped_instances"]:
            rows.append(("PostgreSQL nicht gesichert", describe_skipped_postgres(pg_report["skipped_instances"])))
        if sqlite_report["failed"]:
            rows.append(("SQLite nur als Rohkopie", describe_skipped_postgres(sqlite_report["failed"])))
        if volume_report["failed"]:
            rows.append(("Docker-Volumes nicht gesichert", describe_skipped_postgres(volume_report["failed"])))
        try:
            send_mail(
                cfg,
                f"[Backup-OK] {socket.getfqdn()} {run_id}",
                "Backup erfolgreich",
                body,
                success=True,
                report_rows=rows,
            )
        except Exception:
            LOG.exception("Erfolgsmail konnte nicht gesendet werden")
    return report


def warning_summary(report: dict[str, Any]) -> str:
    """Name what a finished run could not save as planned, for the run list of the portal."""
    parts = [
        f"{len(items)} {label}" for label, section, key in (
            ("PostgreSQL-Server nicht gesichert", "postgresql", "skipped_instances"),
            ("MariaDB-Server nicht gesichert", "mariadb", "skipped_instances"),
            ("SQLite-Datenbanken nur als Rohkopie", "sqlite", "failed"),
            ("Docker-Volumes nicht gesichert", "docker_volumes", "failed"),
        ) if (items := report.get(section, {}).get(key))
    ]
    return "; Warnung: " + ", ".join(parts) if parts else ""


# --- Application backups: a second track beside the backup of the whole server ---
# The portal hands over one application with its sources. It gets a run folder of its own below
# /home/app-backups/<application>, so neither the server's runs nor their schedule are touched.

APPLICATION_LOCK_ATTEMPTS = 20
APPLICATION_REPORT_ATTEMPTS = 6
APPLICATION_WAIT_SECONDS = 24 * 3600
APPLICATION_SLUG = re.compile(r"[a-z][a-z0-9_-]{1,39}")


def portal_refusal(exc: BaseException) -> str:
    """Return what the portal says about a refused request, else the error itself."""
    if isinstance(exc, urllib.error.HTTPError):
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("detail")
        except (OSError, ValueError, AttributeError):
            detail = None
        return str(detail or f"HTTP {exc.code}")
    return failure_reason(exc)


def application_endpoint(cfg: dict[str, Any], path: str = "") -> str:
    """Derive the address for applications from the one the agent polls; its configuration names no other."""
    status_cfg = cfg.get("status", {})
    poll = str(status_cfg.get("poll_endpoint", "")).strip()
    if not bool(status_cfg.get("enabled", False)) or "/" not in poll:
        raise RuntimeError("Applikations-Backups brauchen die Verbindung zum Portal; sie ist in [status] nicht eingerichtet")
    return poll.rsplit("/", 1)[0] + "/applications" + path


def report_application(
    cfg: dict[str, Any], order_id: int, payload: dict[str, Any], *, attempts: int = 1,
) -> bool | None:
    """Tell the portal how an application backup stands: True if taken, None if refused, False without an answer."""
    for attempt in range(1, attempts + 1):
        try:
            status_api_post(cfg, application_endpoint(cfg, f"/runs/{order_id}"), payload)
            return True
        except Exception as exc:
            LOG.warning(
                "Status des Applikations-Backups nicht gemeldet (Versuch %d/%d): %s", attempt, attempts, portal_refusal(exc),
            )
            if isinstance(exc, urllib.error.HTTPError) and exc.code < 500:
                return None
        if attempt < attempts:
            time.sleep(min(60, 5 * 2 ** (attempt - 1)))
    return False


def inspect_container(name: str) -> dict[str, Any]:
    proc = run(["/usr/bin/docker", "inspect", "--type", "container", name], capture=True, timeout=60)
    return json.loads(proc.stdout)[0]


def application_config(cfg: dict[str, Any], order: dict[str, Any]) -> dict[str, Any]:
    """Return a configuration that holds the sources of one application and nothing of the server's policy."""
    narrowed = copy.deepcopy(cfg)
    narrowed["backup_paths"] = [
        {"source_path": item["value"], "target_name": item["target_name"], "mode": "tar"}
        for item in order["sources"] if item["kind"] == "path"
    ]
    narrowed["backup"].update({
        "exclude_patterns": list(order.get("exclude_patterns", [])),
        "mariadb_enabled": True, "mariadb_databases_enabled": True, "mariadb_policy_databases_enabled": True,
        "mariadb_users_enabled": False, "mariadb_policy_users_enabled": False,
        "postgresql_databases_enabled": True, "postgresql_roles_enabled": True,
        "sqlite_enabled": True, "docker_volumes_enabled": True, "crontab_enabled": False,
    })
    return narrowed


def wanted_databases(order: dict[str, Any], kind: str, containers: list[str]) -> dict[str, list[str] | None]:
    """Map each database server of an application to its databases; None means all, "" is the host itself."""
    wanted: dict[str, list[str] | None] = {name: None for name in containers}
    for item in order["sources"]:
        if item["kind"] != kind:
            continue
        if item["value"] == "*":
            wanted[item["container"]] = None
        elif wanted.get(item["container"], []) is not None:
            wanted.setdefault(item["container"], []).append(item["value"])  # type: ignore[union-attr]
    return wanted


def application_mariadb(cfg: dict[str, Any], order: dict[str, Any], containers: list[str]) -> list[dict[str, Any]]:
    """Find the MariaDB/MySQL servers an application names and check that each holds its databases."""
    wanted = wanted_databases(order, "mariadb", containers)
    servers: list[dict[str, Any]] = []
    if "" in wanted:
        found = local_mariadb_server()
        if not found:
            raise RuntimeError("auf dem Server laeuft keine eigene MariaDB/MySQL")
        find_local_mariadb_tools(found)
        servers.append({"instance": None, "label": LOCAL_MARIADB["label"], "version": check_local_mariadb(), "only": wanted[""]})
    named = {name for name in wanted if name}
    if named:
        instances, skipped = docker_mariadb_instances(named)
        if skipped:
            raise RuntimeError("; ".join(f"MariaDB {item['instance']}: {item['reason']}" for item in skipped))
        for name in sorted(named - {item["container"] for item in instances} - set(containers)):
            raise RuntimeError(f"im Container {name} laeuft keine erreichbare MariaDB/MySQL")
        servers += [
            {"instance": item, "label": item["label"], "version": item.get("version"), "only": wanted[item["container"]]}
            for item in instances
        ]
    for server in servers:
        names, sizes = database_inventory(server["instance"])
        server["estimated_bytes"] = sum(sizes[name] for name in chosen_databases(names, server["only"], server["label"]))
    return servers


def application_postgres(cfg: dict[str, Any], order: dict[str, Any], containers: list[str]) -> list[dict[str, Any]]:
    """Find the PostgreSQL servers an application names and the databases each of them has to dump.

    A host or container can run several clusters. A database is dumped from
    every one that has it and must exist in at least one.
    """
    wanted = wanted_databases(order, "postgresql", containers)
    if not wanted:
        return []
    instances, skipped = postgres_instances(set(wanted))
    if skipped:
        raise RuntimeError("; ".join(f"PostgreSQL {item['instance']}: {item['reason']}" for item in skipped))
    servers: list[dict[str, Any]] = []
    for container, only in wanted.items():
        place = f"im Container {container}" if container else "auf dem Server"
        own = [item for item in instances if item.get("container", "") == container]
        if not own and container not in containers:
            raise RuntimeError(f"{place} laeuft kein erreichbares PostgreSQL")
        missing = set(only or [])
        for instance in own:
            names, sizes = postgres_database_inventory(instance)
            chosen = names if only is None else [name for name in names if name in only]
            missing -= set(chosen)
            if chosen:
                servers.append({
                    "instance": instance, "label": instance["label"], "version": instance.get("version"),
                    "only": only if only is None else chosen, "estimated_bytes": sum(sizes[name] for name in chosen),
                })
        if missing:
            raise RuntimeError(f"PostgreSQL-Datenbank fehlt {place}: {', '.join(sorted(missing))}")
    return servers


def application_volumes(
    cfg: dict[str, Any], order: dict[str, Any], mounted: list[str], data_directories: list[str],
) -> list[dict[str, Any]]:
    """Plan the volumes an application names and those its containers mount; each of them has to exist."""
    names = sorted({item["value"] for item in order["sources"] if item["kind"] == "volume"} | set(mounted))
    if not names:
        return []
    listed, unavailable = docker_volume_list()
    if unavailable:
        raise RuntimeError(f"Docker antwortet nicht: {unavailable}")
    known = {str(volume["Name"]): volume for volume in listed}
    missing = [name for name in names if name not in known]
    if missing:
        raise RuntimeError(f"Docker-Volume fehlt: {', '.join(missing)}")
    users = docker_volume_users()
    plan = []
    for name in names:
        entry = volume_entry(known[name], users)
        plan.append({**entry, **volume_state(cfg, entry, data_directories)})
    failed = [f"{item['name']}: {item['reason']}" for item in plan if item["status"] == "failed"]
    if failed:
        raise RuntimeError(f"Docker-Volume nicht lesbar: {'; '.join(failed)}")
    return plan


def unserved_database(name: str, details: dict[str, Any]) -> list[str]:
    """Make sure that a container without a dump really runs no database server; return what is worth a warning.

    Its image or its settings name a database. The search takes every failed
    call for "no server here", which is right for the server backup, but this
    container was asked for by name.
    """
    keys = {str(item).split("=", 1)[0] for item in (details.get("Config") or {}).get("Env") or []}
    if not keys & POSTGRES_DOCKER_ENV_KEYS and not any(key.startswith(MARIADB_DOCKER_ENV_PREFIXES) for key in keys):
        return []
    if not (details.get("State") or {}).get("Running"):
        return [f"{name}: Container laeuft nicht; eine Datenbank darin ist nur als Rohkopie ihres Volumes enthalten"]
    probe = run(
        ["/usr/bin/docker", "exec", name, "sh", "-c",
         "grep -hxE 'mariadbd|mysqld|postgres' /proc/[0-9]*/comm 2>/dev/null; echo geprueft"],
        capture=True, timeout=60, check=False,
    )
    lines = probe.stdout.split()
    if probe.returncode in {126, 127}:
        return [f"{name}: ohne Shell nicht pruefbar, ob eine Datenbank darin laeuft"]
    if "geprueft" not in lines:
        raise RuntimeError(f"Container {name} antwortet nicht; ob eine Datenbank darin laeuft, ist unklar")
    if len(lines) > 1:
        raise RuntimeError(f"im Container {name} laeuft {lines[0]}, laesst sich aber nicht dumpen")
    return []


def plan_application(cfg: dict[str, Any], order: dict[str, Any]) -> dict[str, Any]:
    """Check every source and the target before anything is written.

    Unlike the server backup, which saves what it finds, an application names
    its parts. One that is missing fails the run: a backup that lacks the
    database nobody would notice is worse than none.
    """
    if not order["sources"]:
        raise RuntimeError("die Applikation hat keine Quelle")
    require_programs(["ssh", "zstd", "du", "tar"])
    configured_exclude_patterns(cfg)
    warnings: list[str] = []
    for item in configured_backup_paths(cfg):
        source = item["source_path"]
        if os.path.islink(source):
            raise RuntimeError(f"{source} ist ein Link auf {os.path.realpath(source)}; bitte den echten Ordner eintragen")
        if not os.path.isdir(source):
            raise RuntimeError(f"Ordner fehlt: {source}")
    containers: dict[str, dict[str, Any]] = {}
    mounted: list[str] = []
    known = docker_containers() if any(item["kind"] == "container" or item["container"] for item in order["sources"]) else {}
    if known is None:
        raise RuntimeError("Docker antwortet nicht")
    for item in order["sources"]:
        name = item["value"] if item["kind"] == "container" else item["container"]
        if name and name not in known:
            raise RuntimeError(f"Docker-Container fehlt: {name}")
        if item["kind"] != "container":
            continue
        containers[name] = inspect_container(name)
        for mount in containers[name].get("Mounts") or []:
            source = str(mount.get("Source") or "")
            if mount.get("Type") == "volume":
                mounted.append(str(mount["Name"]))
            elif mount.get("Type") == "bind" and not any(
                source == path["source_path"] or source.startswith(path["source_path"] + "/")
                for path in configured_backup_paths(cfg)
            ):
                warnings.append(f"{name}: eingehaengter Ordner {source} gehoert nicht zu den Quellen")
    mariadb = application_mariadb(cfg, order, list(containers))
    postgres = application_postgres(cfg, order, list(containers))
    served = {item["instance"].get("container") for item in mariadb + postgres if item["instance"]}
    for name, details in containers.items():
        if name not in served:
            warnings += unserved_database(name, details)
    # Raw database files may only be left out where the dumps cover the whole server.
    whole_mariadb = [item["instance"] for item in mariadb if item["only"] is None and item["instance"]]
    data_directories = dumped_data_directories(cfg, [item["instance"] for item in postgres if item["only"] is None])
    volumes = application_volumes(
        cfg, order, mounted, data_directories + mariadb_data_directories(cfg, whole_mariadb),
    )
    estimated = sum(item["estimated_bytes"] for item in mariadb + postgres)
    estimated += sum(int(item["logical_bytes"]) for item in volumes)
    for item in configured_backup_paths(cfg):
        estimated += source_bytes(item["source_path"])
        estimated -= sum(
            folder_bytes(f"{item['source_path']}/{path}") for path in excluded_below(item["source_path"], data_directories)
        )
    plan = {
        "mariadb": mariadb, "postgresql": postgres, "volumes": volumes, "containers": containers,
        "data_directories": data_directories, "warnings": warnings, "estimated_bytes": estimated,
    }
    check_source(cfg)
    if cfg.get("direct") and direct_ready(cfg, estimated):
        return plan
    target = str(order["target"])
    check_connection(cfg)
    probe = ssh(
        cfg, f"cd -- {shlex.quote(target)} && test -w . && pwd -P && df -PB1 . | tail -n 1", capture=True, timeout=60,
    ).stdout.splitlines()
    if len(probe) < 2 or probe[0].strip() != target:
        raise RuntimeError(f"Zielordner {target} ist auf dem Backup-Server nicht nutzbar")
    check_free_space(cfg, int(probe[1].split()[3]), estimated)
    return plan


# Straight to a storage target


@contextmanager
def direct_access(
    cfg: dict[str, Any], endpoint: str, run_id: str, run_dir: str, announce: Callable[[], Any],
    *, direct: bool, receiver: str,
) -> Iterator[None]:
    """Ask the portal for a ticket and use it for this run.

    The first choice is the storage target, if the order names one, then the
    backup server. The login with a shell this host may still have there comes
    last, and not at all if ``receiver`` is "only". The key is made here for
    this run alone and its private half never leaves this host. The portal
    withdraws it when the run is over. ``announce`` tells it once more that
    this run is under way: it gives no ticket to one it has not heard of.
    """
    folder = tempfile.mkdtemp(prefix="raven-ticket-", dir="/run" if os.access("/run", os.W_OK) else None)
    cfg["way"] = {
        "folder": folder, "endpoint": endpoint, "run_id": run_id, "run_dir": run_dir, "announce": announce,
        "shell": receiver != "only",
        "places": ["target"] * direct + ["raven"] * bool(receiver),
    }
    try:
        next_ticket(cfg)
        yield
    finally:
        leave_direct(cfg)
        cfg.pop("way", None)
        shutil.rmtree(folder, ignore_errors=True)


def next_ticket(cfg: dict[str, Any]) -> None:
    """Get a ticket for the next place that gives one; raise if none does and there is no other way."""
    way = cfg["way"]
    reason = ""
    while way["places"]:
        place = way["places"].pop(0)
        name = "RAVEN-Server" if place == "raven" else "Speicherziel"
        # A portal that is just being restarted gets some time: without this there may be no backup at all. That it
        # still allows the shell says nothing, the key may have gone since it handed out the order.
        attempts = TICKET_ATTEMPTS if place == "raven" else 1
        for attempt in range(1, attempts + 1):
            try:
                if attempt > 1:
                    way["announce"]()
                cfg["direct"] = get_ticket(cfg, place)
                return
            except Exception as exc:
                reason = f"{name}: {portal_refusal(exc)}"
                # 409 is what it says to a run it has not heard of, which the next attempt tells it.
                final = isinstance(exc, urllib.error.HTTPError) and exc.code < 500 and exc.code != 409
            LOG.warning("Kein Zugangsticket (Versuch %d/%d), %s", attempt, attempts, reason)
            if final:
                break
            if attempt < attempts:
                time.sleep(min(60, 5 * 2 ** (attempt - 1)))
    if not way["shell"]:
        raise RuntimeError(f"Kein Weg zum Backup-Server: er nimmt nur mit Zugangsticket an, und es gab keines ({reason})")
    LOG.warning("Das Backup geht ueber den Backup-Server, mit dem dauerhaften Schluessel")


def get_ticket(cfg: dict[str, Any], place: str) -> dict[str, Any]:
    way = cfg["way"]
    # Each place has files of its own, so that no connection to the one before is taken for it.
    folder = f"{way['folder']}/{place}"
    if not os.path.exists(f"{folder}/key"):
        os.mkdir(folder, 0o700)
        run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", f"{folder}/key"], timeout=60)
    request = {"run_id": way["run_id"], "public_key": Path(f"{folder}/key.pub").read_text(encoding="ascii").strip()}
    if place == "raven":
        request["place"] = place
    ticket = status_api_post(cfg, f"{way['endpoint']}/ticket", request, timeout=DIRECT_PORTAL_SECONDS)
    Path(f"{folder}/known_hosts").write_text(str(ticket["host_keys"]).strip() + "\n", encoding="utf-8")
    return {
        "folder": folder, "host": str(ticket["host"]), "port": int(ticket["port"]), "user": str(ticket["user"]),
        "target": str(ticket["target"]), "run_dir": way["run_dir"], "endpoint": way["endpoint"], "home": place == "raven",
    }


def leave_direct(cfg: dict[str, Any]) -> None:
    """Close the connection that stays open between two files."""
    direct = cfg.pop("direct", None)
    if direct:
        subprocess.run(
            ["/usr/bin/ssh", "-F", "none", "-o", f"ControlPath={direct['folder']}/ssh", "-O", "exit", direct["host"]],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=False,
        )


def direct_ready(cfg: dict[str, Any], estimated_bytes: int) -> bool:
    """See whether the place of the ticket takes the run, and try the next one if not; nothing is written yet."""
    attempt = 0
    while direct := cfg.get("direct"):
        try:
            attempt += 1
            told = ssh(cfg, "space", capture=True, timeout=120).stdout.split()
            if len(told) != 2 or told[0] != "space" or not told[1].isdigit():
                raise RuntimeError("unverstaendliche Antwort")
            available = int(told[1])
            if not direct["home"] and available < estimated_bytes + DIRECT_RESERVE_BYTES:
                raise RuntimeError(
                    f"nur {format_size(available)} frei, {format_size(estimated_bytes + DIRECT_RESERVE_BYTES)} "
                    "sind im schlechtesten Fall noetig")
        except Exception as exc:
            LOG.warning("%s nicht nutzbar (Versuch %d): %s", direct["target"], attempt, failure_reason(exc))
            if direct["home"]:
                if attempt < TICKET_ATTEMPTS:
                    time.sleep(min(60, 5 * 2 ** (attempt - 1)))
                    continue
                if not cfg["way"]["shell"]:
                    raise RuntimeError(f"Der Backup-Server nimmt das Backup nicht an: {failure_reason(exc)}") from exc
            leave_direct(cfg)
            next_ticket(cfg)
            attempt = 0
            continue
        if direct["home"]:
            # The last place there is: if the run does not fit in here, it fits nowhere.
            check_free_space(cfg, available, estimated_bytes)
        LOG.info("Backup geht mit Zugangsticket an %s", direct["target"])
        return True
    return False


def seal_direct(cfg: dict[str, Any], run_id: str) -> str:
    """Have the portal compare what arrived and sign it off; return what is still open.

    If the portal stays silent the backup is written all the same. It signs it
    off by itself as soon as it is back.
    """
    problem = ""
    for attempt in range(1, DIRECT_SEAL_ATTEMPTS + 1):
        try:
            status_api_post(cfg, f"{cfg['direct']['endpoint']}/seal", {"run_id": run_id}, timeout=DIRECT_PORTAL_SECONDS)
            return ""
        except urllib.error.HTTPError as exc:
            problem = portal_refusal(exc)
            if exc.code < 500:
                raise RuntimeError(problem) from exc
        except Exception as exc:
            problem = portal_refusal(exc)
        LOG.warning("Abschluss am Speicherziel (Versuch %d/%d): %s", attempt, DIRECT_SEAL_ATTEMPTS, problem)
        if attempt < DIRECT_SEAL_ATTEMPTS:
            time.sleep(min(60, 5 * 2 ** (attempt - 1)))
    return f"RAVEN hat das Backup am Ziel noch nicht bestaetigt ({problem}) und holt das nach"


def store_containers(cfg: dict[str, Any], run_dir: str, containers: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Store how each container was created; image, ports, environment and mounts are needed to build it again."""
    stored: dict[str, Any] = {}
    for name, details in containers.items():
        destination = f"{run_dir}/containers/{name}.json.zst"
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", prefix="raven-container-") as handle:
            json.dump(details, handle, ensure_ascii=False, indent=2)
            handle.flush()
            stream_compressed(
                cfg, ["/usr/bin/cat", "--", handle.name], destination,
                attempts=int(cfg["backup"].get("stream_attempts", 2)),
            )
        stored[name] = {"image": (details.get("Config") or {}).get("Image"), "image_id": details.get("Image")}
    return stored


def execute_application_backup(cfg: dict[str, Any], order: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Store one application below its own folder; ``.backup-ok`` is written last and makes the run count."""
    global CURRENT_PHASE
    order_id = int(order["id"])
    started = datetime.now().astimezone()
    run_dir = f"{order['target']}/{run_id}"
    attempts = int(cfg["backup"].get("stream_attempts", 2))

    def phase(name: str) -> None:
        global CURRENT_PHASE
        CURRENT_PHASE = name
        report_application(cfg, order_id, {"status": "running", "run_id": run_id, "phase": name})

    CURRENT_PHASE = "preflight"
    plan = plan_application(cfg, order)
    LOG.info("Applikation %s: Quellen geprueft, geschaetzt %s", order["application"]["slug"], format_size(plan["estimated_bytes"]))
    for warning in plan["warnings"]:
        LOG.warning("%s", warning)
    warnings = list(plan["warnings"])
    if not cfg.get("direct"):
        # A ticket that came to nothing may have left the folder.
        ssh(cfg, f"umask 077; mkdir -p -- {shlex.quote(run_dir)}", timeout=60)
    try:
        mariadb: dict[str, Any] = {}
        postgresql: dict[str, Any] = {}
        containers: dict[str, Any] = {}
        if plan["mariadb"]:
            phase("mariadb")
            for server in plan["mariadb"]:
                own = copy.deepcopy(cfg)
                # Users belong to a whole server; the grants of a single database cannot be told apart.
                own["backup"]["mariadb_users_enabled"] = server["only"] is None
                own["backup"]["mariadb_policy_users_enabled"] = server["only"] is None
                part = backup_databases(own, run_dir, server["instance"], server["only"])
                mariadb[server["label"]] = {"version": server["version"], **part}
        if plan["postgresql"]:
            phase("postgresql")
            for server in plan["postgresql"]:
                postgresql[server["label"]] = dump_postgres_instance(cfg, run_dir, server["instance"], server["only"])
        if plan["containers"]:
            phase("container")
            containers = store_containers(cfg, run_dir, plan["containers"])
        sqlite: dict[str, Any] = {"database_count": 0, "compressed_bytes": 0, "files": {}, "failed": []}
        filesystem: dict[str, Any] = {"sources": {}}
        volumes: dict[str, Any] = {"volume_count": 0, "stored_bytes": 0, "volumes": {}, "failed": []}
        if configured_backup_paths(cfg) or plan["volumes"]:
            phase("sqlite")
            sqlite = backup_sqlite(cfg, run_dir, sqlite_roots(cfg, plan["data_directories"], plan["volumes"]))
            replaced = sqlite_live_files(sqlite)
            warnings += [f"SQLite {item['instance']} nur als Rohkopie: {item['reason']}" for item in sqlite["failed"]]
            phase("filesystem")
            filesystem = backup_filesystems(cfg, run_dir, plan["data_directories"], replaced)
            phase("volumes")
            volumes = backup_docker_volumes(cfg, run_dir, plan["volumes"], replaced)
            if volumes["failed"]:
                raise RuntimeError("; ".join(f"Docker-Volume {item['instance']}: {item['reason']}" for item in volumes["failed"]))
        phase("finalize")
        direct = cfg.get("direct")
        run_bytes = sum(RUN_FILE_SIZES.values()) if direct else int(
            ssh(cfg, f"du -sb -- {shlex.quote(run_dir)}", capture=True, timeout=1800).stdout.split()[0])
        finished = datetime.now().astimezone()
        report = {
            "status": "ok",
            "type": "application",
            "application": order["application"],
            "policy": order["policy"],
            "order_id": order_id,
            "run_id": run_id,
            "source_hostname": socket.getfqdn(),
            "target_hostname": direct["target"] if direct else str(cfg["backup"]["expected_remote_hostname"]),
            "direct": bool(direct),
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "duration_seconds": round((finished - started).total_seconds(), 3),
            "logical_run_bytes": run_bytes,
            "sources": order["sources"],
            "exclude_patterns": configured_exclude_patterns(cfg),
            "content_hashes": run_content_hashes(run_dir),
            "run_content_sha256": run_content_fingerprint(run_dir),
            "mariadb": mariadb,
            "postgresql": postgresql,
            "containers": containers,
            "filesystem": filesystem,
            "sqlite": sqlite,
            "docker_volumes": volumes,
            "warnings": warnings,
        }
        if direct:
            # The portal compares the target with this list and then writes the marker itself.
            report["files"] = {path.removeprefix(run_dir + "/"): size for path, size in RUN_FILE_SIZES.items()}
        retry("Abschluss des Laufs", attempts, lambda: write_remote_json(cfg, f"{run_dir}/manifest.json", report))
        if not direct:
            retry("Abschluss des Laufs", attempts, lambda: write_remote_json(cfg, f"{run_dir}/.backup-ok", report))
        elif waiting := seal_direct(cfg, run_id):
            LOG.warning("%s", waiting)
            warnings.append(waiting)
        return report
    except BaseException:
        if cfg.get("direct"):
            # The portal takes the ticket back and clears away what is left.
            raise
        # Half a run is of no use and would only take space until the portal clears it away.
        try:
            ssh(cfg, f"rm -rf -- {shlex.quote(run_dir)}", timeout=600)
        except Exception as exc:
            LOG.warning("Unvollstaendiger Lauf %s nicht entfernt, das Portal raeumt ihn weg: %s", run_dir, exc)
        raise


def application_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Shorten the report for the portal; lists that grow with the data stay in the manifest on the target."""
    return {
        "mariadb": {label: list(part["databases"]) for label, part in report["mariadb"].items()},
        "postgresql": {label: list(part["databases"]) for label, part in report["postgresql"].items()},
        "filesystem": {
            source: {key: part[key] for key in ("logical_bytes", "stored_bytes", "exclude_patterns")}
            for source, part in report["filesystem"]["sources"].items()
        },
        "docker_volumes": {
            name: {"status": part["status"], "reason": part["reason"], "stored_bytes": part.get("stored_bytes")}
            for name, part in report["docker_volumes"]["volumes"].items()
        },
        "containers": report["containers"],
        "sqlite_databases": report["sqlite"]["database_count"],
        "warnings": report["warnings"][:50],
        "direct": report["direct"],
        "run_content_sha256": report["run_content_sha256"],
    }


def application_contents(report: dict[str, Any]) -> str:
    counts = [
        (sum(len(part["databases"]) for key in ("mariadb", "postgresql") for part in report[key].values()), "Datenbank(en)"),
        (len(report["filesystem"]["sources"]), "Ordner"),
        (report["docker_volumes"]["volume_count"], "Volume(s)"),
        (len(report["containers"]), "Container"),
    ]
    return ", ".join(f"{count} {label}" for count, label in counts if count)


def mail_application(
    cfg: dict[str, Any], order: dict[str, Any], run_id: str, report: dict[str, Any] | None, error: str,
) -> None:
    """Send the mail the application policy asks for; a finished run with warnings counts as a failure to report."""
    warnings = (report or {}).get("warnings", [])
    troubled = report is None or bool(warnings)
    wanted = (troubled and order.get("mail_on_failure")) or (report is not None and order.get("mail_on_success"))
    if not wanted:
        return
    name = str(order["application"]["name"])
    rows = [
        ("Applikation", name), ("Quelle", socket.getfqdn()), ("Backup-Policy", str(order["policy"]["name"])),
        ("Backup-ID", run_id),
    ]
    if report is None:
        tag, title = "FEHLER", "Applikations-Backup fehlgeschlagen"
        rows += [("Phase", CURRENT_PHASE), ("Fehler", error)]
    else:
        tag, title = ("WARNUNG", "Applikations-Backup mit Warnungen") if warnings else ("OK", "Applikations-Backup erfolgreich")
        rows += [
            ("Inhalt", application_contents(report)), ("Volumen", format_size(int(report["logical_run_bytes"]))),
            ("Dauer", f"{report['duration_seconds']:.1f} Sekunden"), *(("Warnung", item) for item in warnings[:20]),
        ]
    try:
        send_mail(
            cfg, f"[App-Backup-{tag}] {name} auf {socket.getfqdn()}", title,
            "\n".join(f"{label}: {value}" for label, value in rows), success=not troubled, report_rows=rows,
        )
    except Exception:
        LOG.exception("Mail zum Applikations-Backup konnte nicht gesendet werden")


def run_application(cfg: dict[str, Any], order: dict[str, Any]) -> int:
    """Carry out one order of the portal and report its outcome; the caller holds the run lock.

    Nothing here ends up as a backup of the server: neither its state, nor its
    mails, nor its interval.
    """
    global CURRENT_PHASE, CURRENT_RUN_ID
    started = datetime.now().astimezone()
    run_id = started.strftime("%Y%m%d%H%M%S") + f"{started.microsecond // 1000:03d}"
    CURRENT_RUN_ID, CURRENT_PHASE = run_id, "start"
    RUN_CONTENT_HASHES.clear()
    RUN_FILE_SIZES.clear()
    report: dict[str, Any] | None = None
    message = ""
    order_id = int(order["id"])
    label = f"{order['application']['name']} ({order['application']['slug']})"
    LOG.info("Applikations-Backup %s gestartet: Lauf %s, Auftrag %s", label, run_id, order_id)

    def announce(attempts: int = 1) -> bool | None:
        return report_application(cfg, order_id, {"status": "running", "run_id": run_id, "phase": "start"}, attempts=attempts)

    if announce(attempts=2) is None:
        LOG.error("Das Portal kennt den Auftrag %s nicht mehr; es wird nichts gesichert", order_id)
        return 2
    try:
        own = application_config(cfg, order)
        with (
            direct_access(
                own, application_endpoint(cfg, f"/runs/{order_id}"), run_id, f"{order['target']}/{run_id}", announce,
                direct=bool(order.get("direct")), receiver=str(order.get("receiver") or ""),
            ) if order.get("direct") or order.get("receiver") else nullcontext()
        ):
            report = execute_application_backup(own, order, run_id)
        message = f"{application_contents(report)}, {format_size(int(report['logical_run_bytes']))}"
        if report["warnings"]:
            message += "; Warnung: " + "; ".join(report["warnings"][:3])
        LOG.info("APPLIKATIONS-BACKUP OK: %s run=%s %s", label, run_id, message)
    except Exception as exc:
        message = failure_reason(exc)
        if bool(cfg.get("logging", {}).get("include_traceback", True)):
            LOG.exception("APPLIKATIONS-BACKUP FEHLGESCHLAGEN: %s: %s", label, exc)
        else:
            LOG.error("APPLIKATIONS-BACKUP FEHLGESCHLAGEN: %s: %s", label, exc)
    log_text, truncated = PORTAL_LOG_HANDLER.snapshot() if PORTAL_LOG_HANDLER else ("", False)
    finished = datetime.now().astimezone()
    payload = {
        "status": "success" if report else "failure", "run_id": run_id, "phase": "fertig" if report else CURRENT_PHASE,
        "message": message[:2000], "duration_seconds": round((finished - started).total_seconds(), 3),
        "log_text": log_text, "truncated": truncated, "report": application_summary(report) if report else {},
    }
    if report:
        payload["size_bytes"] = int(report["logical_run_bytes"])
    report_application(cfg, order_id, payload, attempts=APPLICATION_REPORT_ATTEMPTS)
    mail_application(cfg, order, run_id, report, message)
    return 0 if report else 2


def list_applications(cfg: dict[str, Any]) -> int:
    """Print the applications of this server, for a call by a person or another agent."""
    try:
        listed = status_api_post(cfg, application_endpoint(cfg), {})["applications"]
    except Exception as exc:
        print(f"Applikationen nicht abgerufen: {portal_refusal(exc)}", file=sys.stderr)
        return 2
    if not listed:
        print("Diesem Server ist im Portal keine Applikation zugeordnet.")
    for item in listed:
        print(f"{item['slug']}\t{item['name']}\t{item['schedule']}\tletztes Backup: {item.get('last_success_at') or 'keines'}")
    return 0


def check_backup_server(cfg: dict[str, Any]) -> str:
    """See whether SSH answers at the backup server, without signing in.

    Access comes with an order. A login without one is refused, and a few of
    those may get this host banned there.
    """
    expected = check_ssh_alias(cfg)
    place = f"{expected['hostname']}:{expected['port']}"
    with socket.create_connection((expected["hostname"], int(expected["port"])), timeout=20) as connection:
        if not connection.recv(64).startswith(b"SSH-"):
            raise RuntimeError(f"an {place} antwortet kein SSH-Dienst")
    return f"{place} ist erreichbar; Anmeldung und freier Platz zeigen sich erst mit einem Auftrag"


def check_only(cfg: dict[str, Any]) -> int:
    """Tell a person on this server whether a backup could start: 0 if so, else 2.

    No backup is at stake, so neither the portal nor anybody by mail hears of
    the outcome. Every check runs, for all problems to show at once.
    """
    with_portal = bool(cfg.get("status", {}).get("enabled", False))
    found: dict[str, Any] = {}

    def portal() -> str:
        # Reads only. A heartbeat would cover up the last report of a backup.
        status_api_post(cfg, application_endpoint(cfg), {})
        return "erreichbar, Token gueltig"

    def own_login() -> str:
        available_bytes = check_connection(cfg)[3]
        check_free_space(cfg, available_bytes, int(found.get("estimated_upper_bound", 0)))
        return f"Anmeldung klappt, {format_size(available_bytes)} frei"

    def source() -> str:
        found.update(inspect_source(cfg))
        return (
            f"{found['source']}, hoechstens {format_size(found['estimated_upper_bound'])}; "
            f"MariaDB: {found['mariadb_text']}; PostgreSQL: {found['postgresql_text']}"
        )

    checks: list[tuple[str, Callable[[], str]]] = [("Dieser Server", source)]
    checks += [("Portal", portal), ("Backup-Server", lambda: check_backup_server(cfg))] if with_portal else [
        ("Backup-Server", own_login)]
    failed = False
    for name, check in checks:
        try:
            print(f"OK      {name}: {check()}", flush=True)
        except Exception as exc:
            failed = True
            LOG.debug("Pruefung %s", name, exc_info=True)
            print(f"FEHLER  {name}: {portal_refusal(exc)}", flush=True)
    for item in found.get("mariadb_skipped", []) + found.get("postgresql_skipped", []):
        print(f"ACHTUNG {item['instance']} wuerde nicht gesichert: {item['reason']}", flush=True)
    if failed:
        print("So kann kein vollstaendiges Backup starten.", flush=True)
        return 2
    if cfg["backup"].get("policy_id") == 0:
        print("Im Portal ist fuer diesen Server noch keine Sicherung angelegt.", flush=True)
    else:
        print("Ein Backup kann starten, sofort mit --force.", flush=True)
    return 0


def acquire_lock_patiently(cfg: dict[str, Any]) -> Any | None:
    """Take the run lock for somebody who called the agent, or return None while a backup runs."""
    for attempt in range(APPLICATION_LOCK_ATTEMPTS):
        # The minute poll holds the lock for a moment; a backup holds it for long.
        handle = acquire_local_lock(cfg)
        if handle is not None:
            return handle
        if attempt + 1 < APPLICATION_LOCK_ATTEMPTS:
            time.sleep(1)
    return None


def follow_order(cfg: dict[str, Any], endpoint: str, order_id: int, wait: bool) -> int:
    """Return how an order in the queue ends: 0 or 2, and 3 if nobody waits for it."""
    if not wait:
        return 3
    deadline = time.monotonic() + APPLICATION_WAIT_SECONDS
    while time.monotonic() < deadline:
        time.sleep(10)
        try:
            state = status_api_post(cfg, endpoint, {})["run"]
        except Exception as exc:
            if isinstance(exc, urllib.error.HTTPError) and exc.code < 500:
                raise
            continue
        if state["finished"]:
            print(f"Auftrag {order_id}: {state['status']}, {state.get('message') or ''}", flush=True)
            return 0 if state["status"] in {"success", "satisfied"} else 2
    print(f"Auftrag {order_id} ist nach 24 Stunden noch nicht fertig.", file=sys.stderr)
    return 3


def order_server_backup(cfg: dict[str, Any], force: bool, wait: bool) -> tuple[dict[str, Any] | None, Any, int]:
    """Get an order from the portal because somebody called the agent on the server itself.

    Only an order brings access to the backup server. Returns it together with
    the run lock if it can start at once. Otherwise it waits at the portal for
    a free poll, and the last value is the exit code: 2 after a failure, 3 if
    it waits, 0 if ``wait`` saw it through.
    """
    handle = acquire_lock_patiently(cfg)
    try:
        answer = status_api_post(
            cfg, f"{str(cfg['status'].get('command_endpoint', '')).rstrip('/')}/trigger",
            {"force": force, "claim": handle is not None, "features": AGENT_FEATURES})
        if answer.get("action") == "backup":
            return answer, handle, 0
        order_id = int(answer["run"]["id"])
        reason = (
            "auf diesem Server laeuft gerade ein anderes Backup" if handle is None
            else "im Portal laeuft gerade ein Cleanup fuer seine Policy"
        )
        if handle is not None:
            # The poll that takes the order needs it.
            handle.close()
        print(f"Auftrag {order_id} ist eingereiht: {reason}. Er startet danach von selbst.", flush=True)
        return None, None, follow_order(cfg, f"{command_endpoint(cfg, order_id)}/query", order_id, wait)
    except Exception as exc:
        if handle is not None:
            handle.close()
        print(f"Backup nicht gestartet: {portal_refusal(exc)}", file=sys.stderr)
        return None, None, 2


def start_application(cfg: dict[str, Any], slug: str, wait: bool) -> int:
    """Back up one application because somebody called the agent on the server itself.

    It starts at once if nothing else runs here. Otherwise the order waits at
    the portal, and the minute poll takes it once the server backup is done.
    Returns 0 after a finished backup, 2 after a failure and 3 if it waits.
    """
    try:
        if not APPLICATION_SLUG.fullmatch(slug):
            raise RuntimeError(f"ungueltiger Kurzname: {slug!r}")
        trigger = application_endpoint(cfg, "/trigger")
        handle = acquire_lock_patiently(cfg)
        try:
            answer = status_api_post(cfg, trigger, {"application": slug, "claim": handle is not None, "features": AGENT_FEATURES})
            if isinstance(answer.get("application_run"), dict):
                return run_application(cfg, answer["application_run"])
        finally:
            if handle is not None:
                handle.close()
        order_id = int(answer["run"]["id"])
        reason = (
            "das Backup des Servers hat Vorrang" if answer.get("server_backup_waiting")
            else "auf diesem Server laeuft gerade ein anderes Backup"
        )
        print(f"Auftrag {order_id} fuer {slug} ist eingereiht: {reason}. Er startet danach von selbst.", flush=True)
        return follow_order(cfg, application_endpoint(cfg, f"/runs/{order_id}/query"), order_id, wait)
    except Exception as exc:
        print(f"Applikations-Backup {slug} nicht gestartet: {portal_refusal(exc)}", file=sys.stderr)
        return 2


def main() -> int:
    global CURRENT_COMMAND_ID, ATTEMPT_STARTED_AT
    args = parse_args()
    cfg: dict[str, Any] | None = None
    attempted = False
    final_report: dict[str, Any] | None = None
    final_error: BaseException | None = None
    try:
        cfg = load_config(args.config)
        setup_logging(cfg)
        if args.test_email:
            send_mail(
                cfg,
                f"[Backup-Test] {socket.getfqdn()}",
                "Backup-Mailtest erfolgreich",
                f"Quelle: {socket.getfqdn()}\nZeit: {datetime.now(timezone.utc).isoformat()}",
                success=True,
            )
            LOG.info("Testmail versendet")
            return 0
        if args.preflight_only:
            return check_only(cfg)
        if args.check_status:
            if not post_status(
                cfg,
                "heartbeat",
                {"time": datetime.now(timezone.utc).isoformat(), "hostname": socket.getfqdn()},
            ):
                raise RuntimeError("Status-Heartbeat zum Backup-Portal fehlgeschlagen")
            LOG.info("Status-Heartbeat erfolgreich")
            return 0
        if args.list_applications:
            return list_applications(cfg)
        if args.application:
            return start_application(cfg, args.application.strip().lower(), args.wait)
        result: dict[str, Any] | None = None
        if not args.poll:
            due, reason = backup_due(cfg, None)
            if not due and not args.force:
                LOG.info("Backup uebersprungen: %s; mit --force laesst es sich trotzdem starten", reason)
                notify_skipped(cfg, reason)
                return 0
            if bool(cfg.get("status", {}).get("enabled", False)):
                result, lock_handle, code = order_server_backup(cfg, args.force, args.wait)
                if result is None:
                    return code
        if result is None:
            lock_handle = acquire_local_lock(cfg)
            if lock_handle is None:
                LOG.info("Backup-Agent ist bereits aktiv; dieser Aufruf wird uebersprungen")
                return 0 if args.poll else 3
            if args.poll:
                try:
                    result = poll_portal(cfg, args.config)
                except Exception as exc:
                    LOG.error("Portal-Polling fehlgeschlagen: %s", exc)
                    return 2
        if result is not None:
            portal_schedule = result.get("schedule") if isinstance(result.get("schedule"), dict) else None
            if result.get("action") != "backup":
                if isinstance(result.get("application_run"), dict):
                    return run_application(cfg, result["application_run"])
                return 0
            command = result
            CURRENT_COMMAND_ID = int(command["command_id"])
            forced = args.force or bool(command.get("force"))
            due, reason = backup_due(cfg, portal_schedule)
            if not due and not forced:
                LOG.info("Backup-Auftrag %s abgelehnt: %s", CURRENT_COMMAND_ID, reason)
                post_command_state(cfg, CURRENT_COMMAND_ID, "skipped", message=f"Intervall nicht abgelaufen: {reason}")
                notify_skipped(cfg, reason)
                return 0
            apply_command_policy(cfg, command)
            LOG.info(
                "Zentralen Backup-Auftrag %s uebernommen (Grund: %s, Policy: %s, %s)",
                CURRENT_COMMAND_ID,
                command.get("reason", "unbekannt"),
                cfg["backup"].get("policy_name", "Legacy"),
                "erzwungen" if forced and not due else reason,
            )
            post_command_state(
                cfg,
                CURRENT_COMMAND_ID,
                "running",
                message=f"Agent hat Auftrag mit Policy {cfg['backup'].get('policy_name', 'Legacy')} uebernommen",
            )
            attempted = True
            ATTEMPT_STARTED_AT = datetime.now(timezone.utc).isoformat()
            report = execute_backup(
                cfg, args.notify_success, bool(command.get("direct")), str(command.get("receiver") or ""))
            final_report = report
            post_command_state(
                cfg,
                CURRENT_COMMAND_ID,
                "success",
                run_id=str(report["run_id"]),
                message=f"Backup erfolgreich, Volumen {format_size(int(report['logical_run_bytes']))}"
                + warning_summary(report),
            )
            return 0
        # Without a portal there is nobody to order anything, and the agent signs in with its own key.
        attempted = True
        ATTEMPT_STARTED_AT = datetime.now(timezone.utc).isoformat()
        final_report = execute_backup(cfg, args.notify_success)
        return 0
    except Exception as exc:
        final_error = exc
        if not logging.getLogger().handlers:
            setup_logging(cfg)
        include_traceback = bool((cfg or {}).get("logging", {}).get("include_traceback", True))
        if include_traceback:
            LOG.exception("BACKUP FEHLGESCHLAGEN: %s", exc)
        else:
            LOG.error("BACKUP FEHLGESCHLAGEN: %s", exc)
        if cfg is not None and notifications_enabled(cfg, "failure"):
            body = (
                f"Quelle: {socket.getfqdn()}\nZeit: {datetime.now(timezone.utc).isoformat()}\n"
                f"Phase: {CURRENT_PHASE}\nFehler: {type(exc).__name__}: {exc}\n\nTraceback:\n{traceback.format_exc()}"
            )
            try:
                send_mail(
                    cfg,
                    f"[Backup-FEHLER] {socket.getfqdn()}",
                    "Backup fehlgeschlagen",
                    body,
                    success=False,
                    report_rows=[
                        ("Status", "Fehlgeschlagen"),
                        ("Quelle", socket.getfqdn()),
                        ("Phase", CURRENT_PHASE),
                        ("Fehlerklasse", type(exc).__name__),
                        ("Fehler", str(exc)),
                    ],
                )
            except Exception:
                LOG.exception("Fehlermail konnte nicht gesendet werden")
        if cfg is not None:
            if CURRENT_COMMAND_ID is not None:
                post_command_state(
                    cfg,
                    CURRENT_COMMAND_ID,
                    "failure",
                    run_id=CURRENT_RUN_ID,
                    message=f"{type(exc).__name__}: {exc}",
                )
            post_status(
                cfg,
                "failure",
                {
                    "run_id": CURRENT_RUN_ID,
                    "command_id": CURRENT_COMMAND_ID,
                    "phase": CURRENT_PHASE,
                    "time": datetime.now(timezone.utc).isoformat(),
                    "error_type": type(exc).__name__,
                    "error": str(exc),
                },
            )
        return 2
    finally:
        if cfg is not None and attempted:
            upload_agent_log(cfg, "failure" if final_error else "success", final_report, final_error)


if __name__ == "__main__":
    raise SystemExit(main())
