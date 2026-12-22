"""Tables of contents of backed-up tar archives, built once and kept on disk.

Listing a tar archive means reading and decompressing all of it: a 6 GB
``etc.tar.zst`` takes minutes on the backup disk, far longer than a request may
wait. So the list is built by a background thread at low CPU and I/O priority,
stored compressed below the portal's state directory and read from there on
every later visit, also after a restart. The page asks the browser to come back
while the list is being built.

A stored list is keyed by the archive's path, inode, size and modification
time, so a rewritten archive never shows the list of its predecessor. Lists not
read for a while and lists beyond the size cap are removed again.

Newer agents write the list while they pack and store it beside the archive as
``<archive>.index.zst``. Its first line names the archive's size; when that
matches, the explorer reads the small list instead of the archive.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from core import DB_PATH, LOG, now_iso


INDEX_DIR = DB_PATH.parent / "archive-index"
INDEX_VERSION = 1
MAX_MEMBERS = 50_000
BUILD_TIMEOUT_SECONDS = 3 * 3600
MAX_WAITING_BUILDS = 4
FAILURE_HOLD_SECONDS = 120
MEMORY_ITEMS = 4
KEEP_DAYS = 45
MAX_INDEX_FILES = 2000
NICE = "/usr/bin/nice"
IONICE = "/usr/bin/ionice"
ZSTD = "/usr/bin/zstd"
DELIVERED_SUFFIX = ".index.zst"
DELIVERED_TIMEOUT_SECONDS = 60
# Names exactly as the agent's tar wrote them while packing.
TAR_ENVIRONMENT = {**os.environ, "LC_ALL": "C.UTF-8"}

# One disk, one CPU: only one archive is read at a time, the others wait.
BUILD_SLOT = threading.BoundedSemaphore(1)
STATE_LOCK = threading.Lock()
MEMORY: OrderedDict[str, tuple[list[str], bool]] = OrderedDict()
BUILDS: dict[str, "Build"] = {}


@dataclass
class Build:
    path: str
    size: int
    queued_at: float = field(default_factory=time.time)
    started_at: float | None = None
    failed_at: float | None = None
    error: str = ""
    thread: threading.Thread | None = None


@dataclass
class IndexState:
    """What the explorer can show for an archive right now."""

    state: str  # ready, building, waiting, failed, busy
    members: list[str] = field(default_factory=list)
    truncated: bool = False
    since: float | None = None
    error: str = ""


def index_key(path: Path, info: os.stat_result) -> str:
    raw = f"{path}\0{info.st_dev}\0{info.st_ino}\0{info.st_size}\0{info.st_mtime_ns}"
    return hashlib.sha256(raw.encode("utf-8", "surrogateescape")).hexdigest()


def index_file(key: str) -> Path:
    return INDEX_DIR / f"{key}.json.gz"


def list_command(path: Path, source: str) -> list[str]:
    lowered = path.name.lower()
    if lowered.endswith((".tar.zst", ".tzst")):
        command = ["/usr/bin/tar", "--zstd", "-tf", source]
    elif lowered.endswith((".tar.gz", ".tgz")):
        command = ["/usr/bin/tar", "-tzf", source]
    else:
        command = ["/usr/bin/tar", "-tf", source]
    # Opening an archive must not slow down a running backup or the portal.
    if os.path.exists(IONICE):
        command[:0] = [IONICE, "-c2", "-n7"]
    if os.path.exists(NICE):
        command[:0] = [NICE, "-n", "10"]
    return command


def normalized_member(value: str) -> str | None:
    value = value.rstrip("\r\n")
    is_directory = value.endswith("/")
    while value.startswith("./"):
        value = value[2:]
    if not value or "\x00" in value or any(ord(char) < 32 for char in value):
        return None
    member = PurePosixPath(value)
    if member.is_absolute() or ".." in member.parts:
        return None
    normalized = member.as_posix()
    return normalized + "/" if is_directory and normalized != "." else normalized


def remember(key: str, members: list[str], truncated: bool) -> None:
    with STATE_LOCK:
        MEMORY[key] = (members, truncated)
        MEMORY.move_to_end(key)
        while len(MEMORY) > MEMORY_ITEMS:
            MEMORY.popitem(last=False)


def load_stored(key: str, path: Path) -> tuple[list[str], bool] | None:
    stored = index_file(key)
    try:
        with gzip.open(stored, "rt", encoding="utf-8", errors="surrogateescape") as handle:
            payload = json.load(handle)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, EOFError) as exc:
        LOG.warning("Gespeichertes Archiv-Inhaltsverzeichnis %s ist unlesbar und wird neu erstellt: %s", stored, exc)
        stored.unlink(missing_ok=True)
        return None
    if payload.get("version") != INDEX_VERSION or payload.get("path") != str(path):
        stored.unlink(missing_ok=True)
        return None
    try:
        os.utime(stored)  # marks the list as used for the cleanup
    except OSError:
        pass
    return list(payload.get("members") or []), bool(payload.get("truncated"))


def store(key: str, path: Path, info: os.stat_result, members: list[str], truncated: bool, seconds: float) -> None:
    INDEX_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = {
        "version": INDEX_VERSION, "path": str(path), "size": info.st_size, "built_at": now_iso(),
        "seconds": round(seconds, 1), "truncated": truncated, "members": members,
    }
    temporary = INDEX_DIR / f".{key}.{os.getpid()}.{threading.get_ident()}.tmp"
    try:
        with gzip.open(temporary, "wt", encoding="utf-8", errors="surrogateescape", compresslevel=6) as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
        os.chmod(temporary, 0o600)
        os.replace(temporary, index_file(key))
    finally:
        temporary.unlink(missing_ok=True)


def prune(now: float | None = None) -> None:
    """Drop lists nobody opened for KEEP_DAYS, and the oldest beyond the cap."""
    now = now or time.time()
    try:
        entries = []
        for entry in INDEX_DIR.iterdir():
            if not entry.name.endswith(".json.gz"):
                continue
            try:
                entries.append((entry.stat().st_mtime, entry))
            except FileNotFoundError:
                continue
    except FileNotFoundError:
        return
    entries.sort()
    for position, (modified, entry) in enumerate(entries):
        if now - modified > KEEP_DAYS * 86400 or len(entries) - position > MAX_INDEX_FILES:
            entry.unlink(missing_ok=True)


def read_members(path: Path, archive_fd: int) -> tuple[list[str], bool]:
    # A file, not a pipe: nobody reads the messages before the listing ends, and
    # tar would wait for that as soon as the pipe is full.
    messages = tempfile.TemporaryFile()
    process = subprocess.Popen(
        list_command(path, f"/proc/self/fd/{archive_fd}"),
        stdout=subprocess.PIPE,
        stderr=messages,
        text=True,
        errors="surrogateescape",
        bufsize=1,
        pass_fds=(archive_fd,),
        env=TAR_ENVIRONMENT,
    )
    timed_out = threading.Event()
    timer = threading.Timer(BUILD_TIMEOUT_SECONDS, lambda: (timed_out.set(), process.kill()))
    timer.daemon = True
    timer.start()
    try:
        members: list[str] = []
        truncated = False
        assert process.stdout is not None
        for line in process.stdout:
            member = normalized_member(line)
            if member is not None:
                members.append(member)
            if len(members) >= MAX_MEMBERS:
                truncated = True
                process.terminate()
                break
        return_code = process.wait()
        if timed_out.is_set():
            hours = BUILD_TIMEOUT_SECONDS // 3600
            raise RuntimeError(f"Das Lesen des Archivs hat das Zeitlimit von {hours} Stunden überschritten")
        if return_code != 0 and not truncated:
            messages.seek(max(0, messages.seek(0, os.SEEK_END) - 1000))
            LOG.warning("Archivliste fehlgeschlagen: %s: %s", path, messages.read().decode("utf-8", "replace"))
            raise RuntimeError("Das Archiv konnte nicht gelesen werden")
        return members, truncated
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
            process.wait()
        messages.close()


def read_delivered(path: Path, index_fd: int, info: os.stat_result) -> tuple[list[str], bool] | None:
    """Read the list the agent stored beside the archive; None when it does not fit."""
    # Through stdin: zstd skips a /proc/self/fd path because it is a symlink.
    process = subprocess.Popen(
        [ZSTD, "-dcq"],
        stdin=index_fd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="surrogateescape",
        bufsize=1,
    )
    timer = threading.Timer(DELIVERED_TIMEOUT_SECONDS, process.kill)
    timer.daemon = True
    timer.start()
    try:
        assert process.stdout is not None
        try:
            header = json.loads(process.stdout.readline())
        except ValueError:
            header = None
        if (
            not isinstance(header, dict)
            or header.get("raven_archive_index") != 1
            or header.get("archive_bytes") != info.st_size
        ):
            LOG.warning("Mitgeliefertes Inhaltsverzeichnis ist unlesbar oder passt nicht zu %s und wird ignoriert", path)
            return None
        members: list[str] = []
        truncated = False
        for line in process.stdout:
            member = normalized_member(line)
            if member is not None:
                members.append(member)
            if len(members) >= MAX_MEMBERS:
                truncated = True
                break
        if not truncated and process.wait() != 0:
            LOG.warning("Mitgeliefertes Inhaltsverzeichnis von %s ist unvollständig und wird ignoriert", path)
            return None
        return members, truncated
    finally:
        timer.cancel()
        if process.poll() is None:
            process.kill()
            process.wait()


def build(key: str, path: Path, archive_fd: int, info: os.stat_result) -> None:
    job = BUILDS[key]
    try:
        with BUILD_SLOT:
            job.started_at = time.time()
            members, truncated = read_members(path, archive_fd)
            seconds = time.time() - job.started_at
            store(key, path, info, members, truncated, seconds)
            remember(key, members, truncated)
            LOG.info("Archiv-Inhaltsverzeichnis %s erstellt: %s Pfade in %.0f s", path, len(members), seconds)
        with STATE_LOCK:
            BUILDS.pop(key, None)
        prune()
    except Exception as exc:  # the thread must leave a message, whatever happened
        LOG.exception("Archiv-Inhaltsverzeichnis %s konnte nicht erstellt werden", path)
        with STATE_LOCK:
            job.failed_at = time.time()
            job.error = str(exc) if isinstance(exc, RuntimeError) else "Interner Fehler beim Lesen des Archivs"
    finally:
        os.close(archive_fd)


def lookup(path: Path, archive_fd: int, info: os.stat_result, delivered_fd: int | None = None) -> IndexState:
    """Return the stored list, or start building it and say how far it is.

    ``delivered_fd`` is the list the agent stored beside the archive, if any.
    Both descriptors stay owned by the caller; a build works on its own copy.
    """
    key = index_key(path, info)
    with STATE_LOCK:
        cached = MEMORY.get(key)
        if cached:
            MEMORY.move_to_end(key)
            return IndexState("ready", cached[0], cached[1])
    stored = load_stored(key, path)
    if stored:
        remember(key, *stored)
        return IndexState("ready", stored[0], stored[1])
    if delivered_fd is not None:
        try:
            delivered = read_delivered(path, delivered_fd, info)
        except OSError as exc:
            LOG.warning("Mitgeliefertes Inhaltsverzeichnis von %s ist unlesbar: %s", path, exc)
            delivered = None
        if delivered:
            remember(key, *delivered)
            return IndexState("ready", delivered[0], delivered[1])
    with STATE_LOCK:
        job = BUILDS.get(key)
        if job and job.failed_at is not None:
            if time.time() - job.failed_at < FAILURE_HOLD_SECONDS:
                return IndexState("failed", since=job.failed_at, error=job.error)
            BUILDS.pop(key, None)
            job = None
        if job:
            if job.started_at is None:
                return IndexState("waiting", since=job.queued_at)
            return IndexState("building", since=job.started_at)
        if sum(1 for other in BUILDS.values() if other.failed_at is None) >= MAX_WAITING_BUILDS:
            return IndexState("busy")
        job = Build(path=str(path), size=info.st_size)
        BUILDS[key] = job
        own_fd = os.dup(archive_fd)
        job.thread = threading.Thread(
            target=build, args=(key, path, own_fd, info), name="archive-index", daemon=True
        )
        try:
            job.thread.start()
        except Exception:
            BUILDS.pop(key, None)
            os.close(own_fd)
            raise
        return IndexState("waiting", since=job.queued_at)


def wait_for_builds(timeout: float = 10) -> None:
    """Let running builds finish; for tests and an orderly shutdown."""
    with STATE_LOCK:
        threads = [job.thread for job in BUILDS.values() if job.thread]
    for thread in threads:
        thread.join(timeout)


def reset() -> None:
    wait_for_builds()
    with STATE_LOCK:
        MEMORY.clear()
        BUILDS.clear()
    shutil.rmtree(INDEX_DIR, ignore_errors=True)
