"""Access tickets for this host: source servers write here through the receiver as well, and need no shell.

Every server has an account of its own here. ``target_side.py`` and the receiver
run as that account, so they can do to other accounts what it can: nothing.
What is done as root below never follows a path the account could have bent.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import pwd
import re
import secrets
import stat
import subprocess
import threading
import time
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Collection, Iterator

import tickets
from core import HOME_ROOT, LOG, application_settings, change_authorized_keys, db, now_iso
from storage import StorageError
from storage_rclone import SftpAdapter


NAME = "RAVEN-Server"
# Where a server stands on its way from a login with a shell to tickets alone.
SHELL, TRYING, ONLY = "shell", "trying", "only"
AGENT_FEATURE = "receiver"
HOST_KEY = Path("/etc/ssh/ssh_host_ed25519_key.pub")
TIMEOUT = 60
CRONTABS, AT_JOBS = Path("/var/spool/cron/crontabs"), Path("/var/spool/cron/atjobs")
SKELETON = Path("/etc/skel")
TRIAL = "raven-test-"
# One at a time decides whether a server has a shell.
SWITCH_LOCK = threading.Lock()
# Two changes of one file at once would lose the first.
KEYS_LOCKS: dict[str, threading.Lock] = defaultdict(threading.Lock)


@contextmanager
def held(lock: threading.Lock, seconds: float = 2 * TIMEOUT) -> Iterator[None]:
    """Hold a lock, but do not wait for it for good: an account can make its own orders take long."""
    if not lock.acquire(timeout=seconds):
        raise StorageError("Der Zugang dieses Servers wird gerade geändert, bitte gleich noch einmal versuchen")
    try:
        yield
    finally:
        lock.release()


def ask(username: str, action: str, **order: Any) -> None:
    """Have the account of a server carry out an order of ``target_side``."""
    account = pwd.getpwnam(username)
    identity: dict[str, Any] = {}
    if os.geteuid() == 0:
        if account.pw_uid == 0:
            raise StorageError(f"{username} ist kein eigenes Konto")
        identity = {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": []}
    try:
        with held(KEYS_LOCKS[username]):
            told = subprocess.run(
                ["/usr/bin/python3", "-I", "-c", tickets.TARGET_SIDE.read_text(encoding="utf-8")],
                input=json.dumps({"action": action, "folder": str(HOME_ROOT / username), **order}),
                capture_output=True, text=True, timeout=TIMEOUT, cwd="/", check=False,
                env={"HOME": account.pw_dir, "PATH": "/usr/local/bin:/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, **identity,
            )
    except PermissionError as exc:
        raise StorageError("Der Dienst darf nicht in das Konto des Servers wechseln; raven.service ist veraltet") from exc
    except subprocess.TimeoutExpired as exc:
        raise StorageError("Der RAVEN-Server hat das Zugangsticket nicht rechtzeitig bearbeitet") from exc
    tickets.understood(told.stdout)


def grant(username: str, ticket: str, expires: datetime, root: Path, run_id: str, key: str) -> None:
    """Let a key write into one run folder below ``root``, which belongs to the account."""
    ask(username, "grant", ticket=ticket, root=str(root), run=run_id, room=None, durable=True, expires=int(expires.timestamp()),
        marker=tickets.MARKER, public_key=tickets.public_key(key), receiver=tickets.RECEIVER.read_text(encoding="utf-8"))


def withdraw(username: str, ids: Collection[str], root: Path, runs: Collection[str] = (), trials: str = "") -> None:
    """Take tickets back. Folders that begin with ``trials`` go with all they hold."""
    ask(username, "withdraw", tickets=sorted(ids), root=str(root), runs=sorted(runs), trials=trials)


def access(username: str) -> dict[str, Any]:
    """Return what an agent needs besides its key to reach this host."""
    settings = application_settings()
    host, port = str(settings["fqdn"]), int(settings["backup_ssh_port"])
    key = HOST_KEY.read_text(encoding="utf-8").split()
    return {"host": host, "port": port, "user": username, "host_keys": f"[{host}]:{port} {key[0]} {key[1]}"}


class Folder:
    """The folder of a run, opened by descriptor, as far as ``tickets.manifest_of`` needs it."""

    def __init__(self, descriptor: int) -> None:
        self.descriptor = descriptor

    def read_file(self, path: str) -> str:
        """Return a small file. Until the run is taken over, a pipe may lie there as well, or something endless."""
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=self.descriptor)
        with os.fdopen(handle, encoding="utf-8", errors="replace") as opened:
            details = os.fstat(opened.fileno())
            if not stat.S_ISREG(details.st_mode) or details.st_size > tickets.MANIFEST_LIMIT:
                raise StorageError(f"{path} ist keine gewöhnliche Datei")
            return opened.read(tickets.MANIFEST_LIMIT)

    def came_by_ticket(self) -> bool:
        """Tell whether RAVEN signed this run off; a marker of the account itself proves nothing."""
        try:
            return os.stat(tickets.MARKER, dir_fd=self.descriptor, follow_symlinks=False).st_uid == os.geteuid() and \
                json.loads(self.read_file(tickets.MARKER)).get("direct") is True
        except (OSError, StorageError, ValueError, AttributeError, RecursionError):
            return False

    def sign_off(self, text: str, finished: str) -> None:
        """Write the marker, as old as the backup; it appears complete or not at all."""
        temporary = f"{tickets.MARKER}{tickets.PARTIAL}"
        try:
            os.unlink(temporary, dir_fd=self.descriptor)
        except FileNotFoundError:
            pass
        handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=self.descriptor)
        with os.fdopen(handle, "w", encoding="utf-8") as opened:
            opened.write(text)
            opened.flush()
            moment = datetime.fromisoformat(finished).timestamp()
            os.utime(opened.fileno(), (moment, moment))
            os.fsync(opened.fileno())
        os.rename(temporary, tickets.MARKER, src_dir_fd=self.descriptor, dst_dir_fd=self.descriptor)
        os.fsync(self.descriptor)


# The permanent keys


# What a ticket looks like in authorized_keys2; ``target_side`` writes it.
TICKET_LINE = re.compile(
    r'restrict,expiry-time="[0-9]{14}Z",command="python3 -I (?P<receiver>[A-Za-z0-9._/-]+) (?P<call>[0-9a-f]{32})" '
    r"(?P<key>ssh-ed25519 [A-Za-z0-9+/]{68}) raven-ticket:(?P<ticket>[0-9a-f]{32})")
TICKET_FILE = "authorized_keys2"
KEY_FILES = ("authorized_keys", TICKET_FILE)


def markers(client_id: int) -> set[str]:
    return {f"raven-client:{client_id}", f"pulseone-client:{client_id}"}


def own(line: str, client_id: int) -> bool:
    """Tell whether a line calls itself the permanent key RAVEN entered for the server."""
    return bool(markers(client_id) & set(line.split()))


def open_tickets(client_id: int) -> dict[str, str]:
    """Return the tickets of a server that may be in its account now, with the fingerprints of their keys."""
    with db() as connection:
        return {row["id"]: row["fingerprint"] for row in connection.execute(
            "SELECT id,fingerprint FROM storage_tickets WHERE client_id=? AND target_id IS NULL AND closed_at IS NULL",
            (client_id,))}


def foreign(line: str, name: str, username: str, permanent: int | None, known: dict[str, str]) -> bool:
    """Tell whether somebody else entered this key.

    The account could write into these files itself as long as it had a shell,
    so a comment proves nothing: a ticket has to be one that was handed out.
    ``permanent`` is the client whose permanent key belongs here, if it does.
    """
    if not line.strip() or line.lstrip().startswith("#"):
        return False
    if permanent is not None and name != TICKET_FILE and own(line, permanent):
        return False
    ticket = TICKET_LINE.fullmatch(line) if name == TICKET_FILE else None
    return not (
        ticket and ticket["call"] == ticket["ticket"] and known.get(ticket["ticket"]) == tickets.fingerprint(ticket["key"])
        and os.path.realpath(ticket["receiver"]) == os.path.realpath(HOME_ROOT / username / ".raven" / "receive"))


def key_lines(username: str, name: str) -> list[str]:
    found: list[str] = []
    change_authorized_keys(pwd.getpwnam(username), lambda lines: found.extend(lines), name)
    return found


def describe(line: str) -> dict[str, str]:
    """Return the fingerprint and the comment of a key, without the key."""
    words = line.split()
    for position, word in enumerate(words[:-1]):
        if word.startswith(("ssh-", "ecdsa-", "sk-")):
            try:
                digest = hashlib.sha256(base64.b64decode(words[position + 1], validate=True)).digest()
            except (ValueError, binascii.Error):
                continue
            return {"type": word, "fingerprint": "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("="),
                    "comment": " ".join(words[position + 2:])}
    return {"type": "", "fingerprint": "unlesbar", "comment": line[:60]}


def permanent_client(client: Any) -> int | None:
    return None if client["receiver"] == ONLY else int(client["id"])


def foreign_keys(client: Any) -> list[dict[str, str]]:
    username, known = client["username"], open_tickets(client["id"])
    return [describe(line) for name in KEY_FILES for line in key_lines(username, name)
            if foreign(line, name, username, permanent_client(client), known)]


def remove_foreign_keys(client: Any, fingerprints: Collection[str]) -> list[str]:
    """Take out the named keys RAVEN did not enter and return their lines."""
    username, removed = client["username"], []
    with held(KEYS_LOCKS[username], 10):
        known = open_tickets(client["id"])
        for name in KEY_FILES:
            def without(lines: list[str], name: str = name) -> list[str]:
                gone = [line for line in lines if foreign(line, name, username, permanent_client(client), known)
                        and describe(line)["fingerprint"] in fingerprints]
                removed.extend(gone)
                return [line for line in lines if line not in gone]

            change_authorized_keys(pwd.getpwnam(username), without, name)
    return removed


def traces(username: str) -> list[str]:
    """Name what an account can leave behind that runs commands without any key."""
    account = pwd.getpwnam(username)
    home = Path(account.pw_dir)
    # Every sign-in starts the systemd of the account, with the units it finds there.
    found = [str(path) for path in (
        CRONTABS / username, home / ".ssh" / "rc", home / ".ssh" / "environment", home / ".config" / "systemd",
        home / ".config" / "environment.d", home / ".local" / "share" / "systemd",
    ) if os.path.lexists(path)]
    try:
        found += [str(path) for path in sorted(AT_JOBS.iterdir()) if path.lstat().st_uid == account.pw_uid]
    except OSError:
        pass
    startup = home / ".bashrc"
    # bash reads it for every command that comes over SSH, the receiver included.
    if account.pw_shell.endswith("/bash") and os.path.lexists(startup) and content(startup) != content(SKELETON / ".bashrc"):
        found.append(str(startup))
    return found


def content(path: Path) -> bytes | None:
    """Return what is in a small ordinary file, None for anything else."""
    try:
        handle = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    with os.fdopen(handle, "rb") as opened:
        details = os.fstat(opened.fileno())
        return opened.read() if stat.S_ISREG(details.st_mode) and details.st_size < 100_000 else None


def shell_key(username: str, client_id: int) -> str:
    """Return the line with the permanent key of a server, or ''."""
    return next((line for line in reversed(key_lines(username, KEY_FILES[0])) if own(line, client_id)), "")


def close_shell(username: str, client_id: int) -> None:
    """Take the permanent key out and end what is still open with it. Doing it twice does no harm."""
    account = pwd.getpwnam(username)
    with held(KEYS_LOCKS[username]):
        # Until it is ended, something the account runs could put the key back behind this.
        for _attempt in range(5):
            for name in KEY_FILES:
                change_authorized_keys(account, lambda lines: [line for line in lines if not own(line, client_id)], name)
            if os.geteuid() == 0 and account.pw_uid >= 1000:
                # An open connection would keep its shell for as long as it lasts.
                end_processes(account.pw_uid)
            if not any(own(line, client_id) for name in KEY_FILES for line in key_lines(username, name)):
                LOG.info("%s kommt nur noch ueber den Empfaenger", username)
                return
    raise StorageError("Der dauerhafte Schlüssel kommt immer wieder zurück")


# The kernel signals all processes of the account in one go, so nothing escapes by starting others meanwhile. Only as
# the account itself: for root, -1 would mean every process of this host.
END_ALL = "import os,sys; uid=int(sys.argv[1]); assert uid>=1000; os.setresuid(uid,uid,uid); os.kill(-1,9)"


def end_processes(uid: int) -> None:
    for _attempt in range(20):
        # The account may be quick enough to end this one first; then the next one gets it.
        subprocess.run(["/usr/bin/python3", "-I", "-c", END_ALL, str(uid)], capture_output=True, timeout=30, cwd="/", check=False)
        time.sleep(0.1)
        if not running(uid):
            return
    raise StorageError("Offene Verbindungen des Kontos ließen sich nicht beenden")


def running(uid: int) -> bool:
    for name in os.listdir("/proc"):
        if name.isdigit():
            try:
                status = Path("/proc", name, "status").read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if re.search(rf"^Uid:\s+{uid}\s", status, re.M) and not re.search(r"^State:\s+[ZX]", status, re.M):
                return True
    return False


def enter_shell_key(client: Any, line: str) -> None:
    """Let a server sign in with a key of its own again, in place of the one RAVEN knew.

    One that came by ticket alone goes back to trying: the first connection and
    the first backup happen before there is an order, and only an order brings
    a ticket.
    """
    username = client["username"]
    # Nothing has changed yet if this takes too long, so the server can simply be set up again.
    with held(SWITCH_LOCK, 10), held(KEYS_LOCKS[username], 10):
        with db() as connection:
            connection.execute(
                "UPDATE clients SET receiver=?,receiver_since=? WHERE id=? AND receiver<>?",
                (TRYING, now_iso(), client["id"], SHELL))
        put_shell_key(username, client["id"], line)


def open_shell(username: str, client_id: int, line: str) -> None:
    """Put the permanent key of a server back."""
    with held(KEYS_LOCKS[username]):
        put_shell_key(username, client_id, line)


def put_shell_key(username: str, client_id: int, line: str) -> None:
    change_authorized_keys(
        pwd.getpwnam(username), lambda lines: [*(item for item in lines if not own(item, client_id)), line])


def check(username: str) -> None:
    """Sign in with a real ticket: this proves that the SSH server of this host takes it."""
    run = f"{TRIAL}{secrets.token_hex(8)}"
    root = HOME_ROOT / username
    private, public = tickets.key_pair()
    data = tickets.probe_data()
    ticket, expires = tickets.fresh(hours=0.25)
    way = access(username)
    try:
        grant(username, ticket, expires, root, run, public)
        with SftpAdapter({"host": way["host"], "port": str(way["port"]), "username": way["user"], "path": str(root),
                          "login": "key", "private_key": private}, pin=way["host_keys"]) as agent:
            told = agent.shell("put probe/data.zst", stdin=data, timeout=TIMEOUT).split()
            if told != ["stored", hashlib.sha256(data).hexdigest(), str(len(data))]:
                raise StorageError("Der Empfänger auf dem RAVEN-Server hat nicht richtig geantwortet")
            if tickets.allowed(agent, "id"):
                raise StorageError("Ein Zugangsticket erlaubt auf dem RAVEN-Server mehr, als es darf")
    finally:
        # Also what an interrupted trial left behind.
        withdraw(username, [ticket], root, trials=TRIAL)


def expected(client: Any, features: Any) -> str:
    """Tell an agent how it has to come to this host; '' is the login it always had."""
    knows = isinstance(features, list) and AGENT_FEATURE in features
    return str(client["receiver"]) if knows and client["receiver"] != SHELL else ""

