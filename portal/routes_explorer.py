"""The read-only explorer for backed-up files and archives."""

from __future__ import annotations

import mimetypes
import os
import sqlite3
import stat as statlib
import subprocess
import time
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Generator
from urllib.parse import quote

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse

import application_inventory
import archive_index
from core import HOME_ROOT, LOG, db, format_size
from auth import audit, require_user
from rendering import render
from storage import StorageError
from storage_adapters import connect


router = APIRouter()


ARCHIVE_SUFFIXES = (".tar.zst", ".tzst", ".tar.gz", ".tgz", ".tar")
EXPLORER_PAGE_SIZE = 200
EXPLORER_STAT_CHUNK = 256
EXPLORER_SORT_KEYS = ("name", "type", "size", "modified", "created")


def explorer_client(client_id: int) -> sqlite3.Row:
    with db() as connection:
        client = connection.execute("SELECT * FROM clients WHERE id=?", (client_id,)).fetchone()
    if not client:
        raise HTTPException(404, "Server nicht gefunden")
    return client


def client_home(client: sqlite3.Row) -> Path:
    try:
        root = HOME_ROOT.resolve(strict=True)
        home = Path(client["home_path"]).resolve(strict=True)
        home.relative_to(root)
    except (FileNotFoundError, RuntimeError, ValueError) as exc:
        raise HTTPException(404, "Backup-Home ist nicht verfügbar") from exc
    if home.name != client["username"]:
        raise HTTPException(409, "Backup-Home stimmt nicht mit dem Zielkonto überein")
    return home


def safe_explorer_path(client: sqlite3.Row, raw_path: str, *, regular_file: bool = False) -> tuple[Path, str]:
    if "\x00" in raw_path or any(ord(char) < 32 for char in raw_path):
        raise HTTPException(400, "Ungültiger Pfad")
    relative = PurePosixPath(raw_path or ".")
    if relative.is_absolute() or ".." in relative.parts:
        raise HTTPException(400, "Ungültiger relativer Pfad")
    parts = [part for part in relative.parts if part not in {"", "."}]
    normalized = "/".join(parts)
    home = client_home(client)
    lexical = home.joinpath(*parts)
    try:
        if lexical.is_symlink():
            raise HTTPException(403, "Symbolische Links werden im Explorer nicht geöffnet")
        resolved = lexical.resolve(strict=True)
        resolved.relative_to(home)
    except FileNotFoundError as exc:
        raise HTTPException(404, "Backup-Pfad nicht gefunden") from exc
    except ValueError as exc:
        raise HTTPException(403, "Pfad liegt außerhalb des Backup-Homes") from exc
    if regular_file and not resolved.is_file():
        raise HTTPException(400, "Pfad ist keine reguläre Datei")
    return resolved, normalized


def is_archive(path: Path) -> bool:
    return path.name.lower().endswith(ARCHIVE_SUFFIXES)


def secure_open_regular(client: sqlite3.Row, relative: str) -> tuple[int, os.stat_result]:
    parts = [part for part in PurePosixPath(relative).parts if part not in {"", "."}]
    if not parts or ".." in parts:
        raise HTTPException(400, "Ungültiger Dateipfad")
    directory_fd = os.open(client_home(client), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            next_fd = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=directory_fd,
            )
            os.close(directory_fd)
            directory_fd = next_fd
        # Without O_NONBLOCK a pipe put in place of the file would hold the request forever.
        file_fd = os.open(
            parts[-1], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory_fd
        )
        info = os.fstat(file_fd)
        if not statlib.S_ISREG(info.st_mode):
            os.close(file_fd)
            raise HTTPException(400, "Pfad ist keine reguläre Datei")
        return file_fd, info
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise HTTPException(404, "Backup-Datei nicht gefunden") from exc
    except OSError as exc:
        raise HTTPException(403, "Backup-Datei kann nicht sicher geöffnet werden") from exc
    finally:
        os.close(directory_fd)


def secure_open_directory(client: sqlite3.Row, relative: str) -> int:
    parts = [part for part in PurePosixPath(relative or ".").parts if part not in {"", "."}]
    if ".." in parts:
        raise HTTPException(400, "Ungültiger Verzeichnispfad")
    directory_fd = os.open(client_home(client), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        for part in parts:
            next_fd = os.open(
                part,
                os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW,
                dir_fd=directory_fd,
            )
            os.close(directory_fd)
            directory_fd = next_fd
        result_fd = directory_fd
        directory_fd = -1
        return result_fd
    except (FileNotFoundError, NotADirectoryError) as exc:
        raise HTTPException(404, "Backup-Verzeichnis nicht gefunden") from exc
    except OSError as exc:
        raise HTTPException(403, "Backup-Verzeichnis kann nicht sicher geöffnet werden") from exc
    finally:
        if directory_fd >= 0:
            os.close(directory_fd)


def archive_extract_command(path: Path, member: str, source: str | None = None) -> list[str]:
    lowered = path.name.lower()
    source = source or str(path)
    if lowered.endswith((".tar.zst", ".tzst")):
        return ["/usr/bin/tar", "--zstd", "-xOf", source, "--", member]
    if lowered.endswith((".tar.gz", ".tgz")):
        return ["/usr/bin/tar", "-xzOf", source, "--", member]
    return ["/usr/bin/tar", "-xOf", source, "--", member]


normalized_archive_member = archive_index.normalized_member


def open_delivered_index(client: sqlite3.Row, relative: str) -> int | None:
    """Open the list the agent stored beside an archive, if there is one."""
    try:
        index_fd, _info = secure_open_regular(client, relative + archive_index.DELIVERED_SUFFIX)
    except HTTPException:
        return None
    return index_fd


def archive_lookup(
    client: sqlite3.Row, relative: str, path: Path, archive_fd: int, archive_info: os.stat_result
) -> archive_index.IndexState:
    delivered_fd = open_delivered_index(client, relative)
    try:
        return archive_index.lookup(path, archive_fd, archive_info, delivered_fd)
    finally:
        if delivered_fd is not None:
            os.close(delivered_fd)


def archive_members(
    client: sqlite3.Row, relative: str, path: Path, archive_fd: int, archive_info: os.stat_result
) -> tuple[list[str], bool]:
    """Return the table of contents, or refuse while it is being built."""
    index = archive_lookup(client, relative, path, archive_fd, archive_info)
    if index.state == "ready":
        return index.members, index.truncated
    if index.state == "failed":
        raise HTTPException(422, index.error or "Archiv konnte nicht gelesen werden")
    if index.state == "busy":
        raise HTTPException(429, "Zu viele Archive werden gerade gelesen")
    raise HTTPException(409, "Das Inhaltsverzeichnis des Archivs wird noch erstellt")


def validated_archive_prefix(raw_prefix: str) -> str:
    if "\x00" in raw_prefix or any(ord(char) < 32 for char in raw_prefix):
        raise HTTPException(400, "Ungültiger Archivpfad")
    prefix = PurePosixPath(raw_prefix or ".")
    if prefix.is_absolute() or ".." in prefix.parts:
        raise HTTPException(400, "Ungültiger Archivpfad")
    return "/".join(part for part in prefix.parts if part not in {"", "."}).rstrip("/")


def explorer_breadcrumbs(client: sqlite3.Row, relative: str) -> list[dict[str, str]]:
    crumbs = [{"name": client["slug"], "path": ""}]
    current: list[str] = []
    for part in PurePosixPath(relative or ".").parts:
        if part in {"", "."}:
            continue
        current.append(part)
        crumbs.append({"name": part, "path": "/".join(current)})
    return crumbs


@router.get("/explorer", response_class=HTMLResponse)
def explorer_index(request: Request):
    require_user(request, admin=True)
    with db() as connection:
        clients = connection.execute("SELECT * FROM clients ORDER BY slug").fetchall()
    return render(request, "explorer_index.html", {"clients": clients})


def birth_times(directory_fd: int, names: list[str]) -> dict[str, int]:
    """Read statx birth times, which os.stat does not expose on Linux.

    The paths are anchored at the already validated directory descriptor so the
    lookup cannot leave the backup home, and stat never follows a symlink.
    """
    result: dict[str, int] = {}
    for offset in range(0, len(names), EXPLORER_STAT_CHUNK):
        chunk = names[offset:offset + EXPLORER_STAT_CHUNK]
        arguments = [f"/proc/self/fd/{directory_fd}/{name}" for name in chunk]
        try:
            process = subprocess.run(
                ["/usr/bin/stat", "--printf", "%W\\n", "--", *arguments],
                capture_output=True,
                text=True,
                timeout=30,
                pass_fds=(directory_fd,),
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return result
        lines = process.stdout.splitlines()
        if len(lines) != len(chunk):
            continue  # an entry vanished; the rest can no longer be told apart
        for name, line in zip(chunk, lines):
            try:
                created = int(line.strip())
            except ValueError:
                continue
            if created > 0:
                result[name] = created
    return result


def explorer_sort_key(sort: str) -> Any:
    """Return the sort key for a listing; the default groups directories first."""
    if sort == "size":
        return lambda item: (item[1].st_size, item[0].casefold())
    if sort == "modified":
        return lambda item: (item[1].st_mtime, item[0].casefold())
    if sort == "created":
        return lambda item: (item[2] or item[1].st_mtime, item[0].casefold())
    if sort == "type":
        return lambda item: (not statlib.S_ISDIR(item[1].st_mode), Path(item[0]).suffix.casefold(), item[0].casefold())
    return lambda item: (not statlib.S_ISDIR(item[1].st_mode), item[0].casefold())


@router.get("/clients/{client_id}/explorer", response_class=HTMLResponse)
def explorer_directory(
    request: Request,
    client_id: int,
    path: str = "",
    page: int = 1,
    sort: str = "name",
    direction: str = "asc",
):
    require_user(request, admin=True)
    client = explorer_client(client_id)
    directory, relative = safe_explorer_path(client, path)
    if not directory.is_dir():
        raise HTTPException(400, "Pfad ist kein Verzeichnis")
    page = max(1, page)
    sort = sort if sort in EXPLORER_SORT_KEYS else "name"
    direction = direction if direction in {"asc", "desc"} else "asc"
    entries: list[dict[str, Any]] = []
    directory_fd = secure_open_directory(client, relative)
    try:
        listing: list[tuple[str, os.stat_result]] = []
        for name in os.listdir(directory_fd):
            if not relative and name.startswith("."):
                continue
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
            except OSError:
                continue
            listing.append((name, info))
        created_times = birth_times(directory_fd, [name for name, _info in listing])
    except OSError as exc:
        raise HTTPException(403, "Verzeichnis kann nicht gelesen werden") from exc
    finally:
        os.close(directory_fd)
    children = [(name, info, created_times.get(name, 0)) for name, info in listing]
    children.sort(key=explorer_sort_key(sort), reverse=direction == "desc")
    total = len(children)
    start = (page - 1) * EXPLORER_PAGE_SIZE
    for name, info, created in children[start:start + EXPLORER_PAGE_SIZE]:
        is_link = statlib.S_ISLNK(info.st_mode)
        is_dir = statlib.S_ISDIR(info.st_mode)
        is_file = statlib.S_ISREG(info.st_mode)
        kind = "Ordner" if is_dir else "Symlink" if is_link else "Archiv" if is_file and is_archive(Path(name)) else "Datei"
        shown = name.encode("utf-8", "surrogateescape").decode("utf-8", "replace")
        if shown != name:
            is_dir = is_file = False  # no link can carry a name that is no UTF-8
            name = shown
        entry_relative = "/".join(filter(None, (relative, name)))
        entries.append({
            "name": name,
            "path": entry_relative,
            "is_dir": is_dir,
            "is_file": is_file,
            "kind": kind,
            "is_archive": is_file and is_archive(Path(name)),
            "size": format_size(info.st_size) if is_file else "–",
            "modified": datetime.fromtimestamp(info.st_mtime).astimezone().strftime("%Y-%m-%d %H:%M:%S"),
            "created": datetime.fromtimestamp(created).astimezone().strftime("%Y-%m-%d %H:%M:%S") if created else "–",
        })
    return render(request, "explorer_directory.html", {
        "client": dict(client),
        "relative": relative,
        "breadcrumbs": explorer_breadcrumbs(client, relative),
        "entries": entries,
        "page": page,
        "pages": max(1, (total + EXPLORER_PAGE_SIZE - 1) // EXPLORER_PAGE_SIZE),
        "total": total,
        "sort": sort,
        "direction": direction,
        "elsewhere": stored_elsewhere(client) if not relative else [],
    })


def stored_elsewhere(client: sqlite3.Row) -> list[dict[str, Any]]:
    """Return the backups of a server that lie at the storage targets."""
    with db() as connection:
        return application_inventory.inventory(
            connection, "b.kind='server' AND b.slug=? AND b.target_id IS NOT NULL AND b.state IN ('stored','incomplete')",
            client["username"])


def files_elsewhere(client: sqlite3.Row, backup_id: int) -> tuple[dict[str, Any], sqlite3.Row, str, dict[str, int]]:
    """Ask a target for the files of one backup; return it, its target, its folder and the files with their sizes."""
    backup = next((item for item in stored_elsewhere(client) if item["id"] == backup_id), None)
    if not backup:
        raise HTTPException(404, "Backup nicht gefunden")
    target = application_inventory.load_target(backup["target_id"])
    folder = application_inventory.place(application_inventory.SERVER, backup["slug"], backup["run_id"])
    try:
        with connect(target) as storage:
            return backup, target, folder, storage.list_files(folder)
    except StorageError as exc:
        raise HTTPException(502, f"{target['name']} antwortet nicht: {exc}") from exc


@router.get("/clients/{client_id}/explorer/stored/{backup_id}", response_class=HTMLResponse)
def explorer_stored(request: Request, client_id: int, backup_id: int):
    """List one backup at a storage target without bringing it here."""
    require_user(request, admin=True)
    client = explorer_client(client_id)
    backup, _target, _folder, files = files_elsewhere(client, backup_id)
    return render(request, "explorer_stored.html", {
        "client": dict(client), "backup": backup, "files": sorted(files.items()), "total": sum(files.values())})


@router.get("/clients/{client_id}/explorer/stored/{backup_id}/download")
def explorer_stored_download(request: Request, client_id: int, backup_id: int, path: str):
    """Hand one file through from a storage target; only a file the target listed can be asked for."""
    user = require_user(request, admin=True)
    client = explorer_client(client_id)
    backup, target, folder, files = files_elsewhere(client, backup_id)
    if path not in files:
        raise HTTPException(404, "Datei nicht gefunden")

    def chunks() -> Generator[bytes, None, None]:
        with connect(target) as storage:
            yield from storage.stream_file(f"{folder}/{path}")

    name = PurePosixPath(path).name
    audit(request, "backup.download", client["slug"], f"{target['name']}: {backup['run_id']}/{path}", user_id=user["id"])
    return ClosingResponse(
        chunks(), media_type=mimetypes.guess_type(name)[0] or "application/octet-stream",
        headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(name, safe='')}",
                 "Content-Length": str(files[path])},
    )


@router.get("/clients/{client_id}/explorer/download")
def explorer_download(request: Request, client_id: int, path: str):
    user = require_user(request, admin=True)
    client = explorer_client(client_id)
    file_path, relative = safe_explorer_path(client, path, regular_file=True)
    file_fd, info = secure_open_regular(client, relative)
    try:
        audit(request, "backup.download", client["slug"], relative, user_id=user["id"])
        media_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        disposition = f"attachment; filename*=UTF-8''{quote(file_path.name, safe='')}"
        return DescriptorResponse(
            file_fd,
            stream_open_file(file_fd, info.st_size),
            media_type=media_type,
            headers={"Content-Disposition": disposition, "Content-Length": str(info.st_size)},
        )
    except Exception:
        os.close(file_fd)
        raise


@router.get("/clients/{client_id}/explorer/archive", response_class=HTMLResponse)
def explorer_archive(request: Request, client_id: int, path: str, prefix: str = "", page: int = 1):
    require_user(request, admin=True)
    client = explorer_client(client_id)
    archive_path, relative = safe_explorer_path(client, path, regular_file=True)
    if not is_archive(archive_path):
        raise HTTPException(400, "Datei ist kein unterstütztes Tar-Archiv")
    prefix = validated_archive_prefix(prefix)
    archive_parent_path = PurePosixPath(relative).parent
    archive_parent = "" if archive_parent_path == PurePosixPath(".") else archive_parent_path.as_posix()
    archive_fd, archive_info = secure_open_regular(client, relative)
    try:
        index = archive_lookup(client, relative, archive_path, archive_fd, archive_info)
    finally:
        os.close(archive_fd)
    archive_crumbs = [{"name": archive_path.name, "prefix": ""}]
    current: list[str] = []
    for part in PurePosixPath(prefix or ".").parts:
        if part in {"", "."}:
            continue
        current.append(part)
        archive_crumbs.append({"name": part, "prefix": "/".join(current)})
    context: dict[str, Any] = {
        "client": dict(client),
        "archive_path": relative,
        "archive_name": archive_path.name,
        "archive_size": format_size(archive_info.st_size),
        "prefix": prefix,
        "archive_parent": archive_parent,
        "breadcrumbs": explorer_breadcrumbs(client, archive_parent),
        "archive_breadcrumbs": archive_crumbs,
        "index": index,
    }
    if index.state != "ready":
        # About 50 MB/s is what the backup disk delivers while decompressing.
        minutes = max(1, round(archive_info.st_size / 50_000_000 / 60))
        context.update({
            "estimate": f"etwa {minutes} Minute{'' if minutes == 1 else 'n'}",
            "elapsed": max(0, int(time.time() - index.since)) if index.since else 0,
        })
        status_code = {"failed": 422, "busy": 429}.get(index.state, 202)
        return render(request, "explorer_archive.html", context, status_code=status_code)
    members, truncated = index.members, index.truncated
    base = prefix + "/" if prefix else ""
    children: dict[str, dict[str, Any]] = {}
    for member in members:
        if not member.startswith(base):
            continue
        remainder = member[len(base):]
        if not remainder:
            continue
        name, separator, _tail = remainder.partition("/")
        if not name:
            continue
        is_dir = bool(separator) or member.endswith("/")
        existing = children.get(name)
        if existing and existing["is_dir"]:
            continue
        children[name] = {
            "name": name,
            "is_dir": is_dir,
            "prefix": "/".join(filter(None, (prefix, name))),
            "member": member.rstrip("/"),
        }
    page = max(1, page)
    sorted_children = sorted(children.values(), key=lambda item: (not item["is_dir"], item["name"].casefold()))
    total = len(sorted_children)
    start = (page - 1) * EXPLORER_PAGE_SIZE
    context.update({
        "entries": sorted_children[start:start + EXPLORER_PAGE_SIZE],
        "page": page,
        "pages": max(1, (total + EXPLORER_PAGE_SIZE - 1) // EXPLORER_PAGE_SIZE),
        "total": total,
        "truncated": truncated,
        "member_count": len(members),
        "max_members": archive_index.MAX_MEMBERS,
    })
    return render(request, "explorer_archive.html", context)


def archive_member_is_downloadable(
    client: sqlite3.Row, relative: str, path: Path, requested: str, archive_fd: int, archive_info: os.stat_result
) -> bool:
    member = normalized_archive_member(requested)
    if member is None or member.endswith("/"):
        return False
    members, truncated = archive_members(client, relative, path, archive_fd, archive_info)
    if truncated and member not in members:
        raise HTTPException(413, "Archiv ist zu groß für eine sichere Einzeldownload-Prüfung")
    return member in members


def stream_archive_member(path: Path, member: str, archive_fd: int):
    source = f"/proc/self/fd/{archive_fd}"
    process = subprocess.Popen(
        archive_extract_command(path, member, source),
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        pass_fds=(archive_fd,),
    )
    try:
        assert process.stdout is not None
        while chunk := process.stdout.read(1024 * 1024):
            yield chunk
        return_code = process.wait()
        if return_code != 0:
            LOG.warning("Archivdatei konnte nicht vollständig gestreamt werden: %s:%s", path, member)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def stream_open_file(file_fd: int, length: int):
    """Read up to the announced length; a file still being written may be longer by now."""
    while length > 0 and (chunk := os.read(file_fd, min(length, 1024 * 1024))):
        length -= len(chunk)
        yield chunk


def close_fd(file_fd: int) -> None:
    try:
        os.close(file_fd)
    except OSError:
        pass


class ClosingResponse(StreamingResponse):
    """Stream what a generator yields and end it however the transfer ends.

    A background task does not run when the client leaves or reading fails, so
    every aborted download would keep its file, and possibly a process, open.
    """

    def __init__(self, chunks: Generator[bytes, None, None], **kwargs: Any) -> None:
        super().__init__(chunks, **kwargs)
        self.chunks = chunks

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.chunks.close()


class DescriptorResponse(ClosingResponse):
    """Stream from an open descriptor and close it as well."""

    def __init__(self, descriptor: int, chunks: Generator[bytes, None, None], **kwargs: Any) -> None:
        super().__init__(chunks, **kwargs)
        self.descriptor = descriptor

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            close_fd(self.descriptor)


@router.get("/clients/{client_id}/explorer/archive/download")
def explorer_archive_download(request: Request, client_id: int, path: str, member: str):
    user = require_user(request, admin=True)
    client = explorer_client(client_id)
    archive_path, relative = safe_explorer_path(client, path, regular_file=True)
    if not is_archive(archive_path):
        raise HTTPException(400, "Datei ist kein unterstütztes Tar-Archiv")
    archive_fd, archive_info = secure_open_regular(client, relative)
    normalized_member = normalized_archive_member(member)
    try:
        if normalized_member is None or not archive_member_is_downloadable(
            client, relative, archive_path, normalized_member, archive_fd, archive_info
        ):
            raise HTTPException(404, "Datei ist nicht im Archiv vorhanden")
    except Exception:
        os.close(archive_fd)
        raise
    try:
        audit(request, "backup.archive_download", client["slug"], f"{relative}:{normalized_member}", user_id=user["id"])
        filename = PurePosixPath(normalized_member).name or "backup-file"
        media_type = mimetypes.guess_type(filename)[0] or "application/octet-stream"
        disposition = f"attachment; filename*=UTF-8''{quote(filename, safe='')}"
        return DescriptorResponse(
            archive_fd,
            stream_archive_member(archive_path, normalized_member, archive_fd),
            media_type=media_type,
            headers={"Content-Disposition": disposition},
        )
    except Exception:
        os.close(archive_fd)
        raise
