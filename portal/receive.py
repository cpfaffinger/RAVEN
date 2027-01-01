#!/usr/bin/env python3
"""Take one backup run at a storage target. RAVEN puts this file there and ties it to a key that is good for one run.

    command="python3 -I <folder>/.raven/receive <ticket>"

The source server holds the key, so nothing it sends is trusted: it can write
and drop files of its own run and ask for the free space, nothing else. It
cannot read or list anything, and it cannot finish the run; that is up to RAVEN.
Needs nothing but Python 3 and zstd, and runs on hosts RAVEN does not manage.
"""

import contextlib
import fcntl
import hashlib
import json
import os
import re
import select
import shlex
import stat
import subprocess
import sys
import time

CHUNK = 1024 * 1024
# While data comes in, the ticket and the room are looked at again this often.
LOOK_SECONDS = 5
LOOK_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 200_000
TICKET = re.compile(r"[0-9a-f]{32}")
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
MARKER = ".backup-ok"
PARTIAL = ".partial"


class Refused(Exception):
    pass


def load_ticket(base, ticket):
    """Return what a ticket allows. Its file is the second lock: SSH looks at the key only when somebody signs in."""
    if not TICKET.fullmatch(ticket):
        raise Refused("kein gültiges Ticket")
    try:
        with open(os.path.join(base, "tickets", ticket), encoding="utf-8") as handle:
            content = json.load(handle)
    except (OSError, ValueError):
        raise Refused("das Ticket gilt nicht mehr") from None
    if time.time() >= content["expires"]:
        raise Refused("das Ticket ist abgelaufen")
    return content


def parts_of(path):
    parts = path.split("/")
    if len(path) > 3000 or any(
        not part or part in (".", "..") or len(part.encode("utf-8", "surrogateescape")) > 240 or
        any(ord(letter) < 32 or ord(letter) == 127 for letter in part) for part in parts
    ):
        raise Refused("unzulässiger Pfad")
    if parts[0] == MARKER or parts[-1] == MARKER or parts[-1].endswith(PARTIAL):
        raise Refused("dieser Name ist RAVEN vorbehalten")
    return parts


def enter(descriptor, name, create):
    """Open a folder below an open one; a link is an error, wherever it leads."""
    if create:
        try:
            os.mkdir(name, 0o700, dir_fd=descriptor)
        except FileExistsError:
            pass
    return os.open(name, DIRECTORY, dir_fd=descriptor)


def descend(descriptor, names, create=False):
    """Walk down from an open folder and close every one on the way."""
    current = os.dup(descriptor)
    for name in names:
        try:
            following = enter(current, name, create)
        finally:
            os.close(current)
        current = following
    return current


def partial_prefix(name):
    """Return how the files of a transfer begin; each has one of its own, so that a late one cannot disturb the next."""
    return ".raven-%s-" % hashlib.sha256(name.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def drop_partials(folder, name):
    for entry in os.listdir(folder):
        if entry.startswith(partial_prefix(name)) and entry.endswith(PARTIAL):
            drop(folder, entry)


def folder_use(descriptor):
    """Return the bytes and the number of entries below a folder."""
    total = count = 0
    with os.scandir(descriptor) as entries:
        for entry in list(entries):
            count += 1
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISDIR(info.st_mode):
                below = enter(descriptor, entry.name, False)
                try:
                    size, entries_below = folder_use(below)
                    total, count = total + size, count + entries_below
                finally:
                    os.close(below)
            else:
                total += info.st_size
    return total, count


def room(run, ticket):
    """Return how much still fits: the disk, and what was left of the quota when the ticket was made."""
    disk = os.fstatvfs(run)
    free = disk.f_bavail * disk.f_frsize
    used, entries = folder_use(run)
    if entries > MAX_ENTRIES:
        raise Refused("zu viele Dateien in einem Lauf")
    return free if ticket.get("room") is None else min(free, ticket["room"] - used)


def put(run, ticket, path, expected, still_valid, finishing):
    names = parts_of(path)
    limit = room(run, ticket)
    folder = descend(run, names[:-1], create=True)
    temporary = partial_prefix(names[-1]) + os.urandom(8).hex() + PARTIAL
    try:
        drop_partials(folder, names[-1])
        target = os.open(
            temporary, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o700 if names[-1].endswith(".sh") else 0o600, dir_fd=folder)
        try:
            digest, size = hashlib.sha256(), 0
            looked, looked_size = time.monotonic(), 0
            while True:
                if time.monotonic() - looked >= LOOK_SECONDS or size - looked_size >= LOOK_BYTES:
                    still_valid()
                    if not os.fstat(target).st_nlink:
                        raise Refused("die Datei wurde inzwischen entfernt")
                    limit = size + room(run, ticket)
                    looked, looked_size = time.monotonic(), size
                if not select.select([0], [], [], LOOK_SECONDS)[0]:
                    continue
                chunk = os.read(0, CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise Refused("am Ziel ist nicht genug Platz")
                digest.update(chunk)
                view = memoryview(chunk)
                while view:
                    view = view[os.write(target, view):]
            if expected is not None and size != expected:
                raise Refused("%d von %d Bytes angekommen" % (size, expected))
            if names[-1].endswith(".zst"):
                os.lseek(target, 0, os.SEEK_SET)
                # Every frame carries a checksum, so a damaged or cut transfer fails here and not at the restore.
                if subprocess.run(["zstd", "-tq"], stdin=target, stdout=subprocess.DEVNULL, check=False).returncode:
                    raise Refused("die Datei ist unvollständig oder beschädigt")
            elif expected is None:
                raise Refused("ohne Größe nur für .zst-Dateien")
            if ticket.get("durable"):
                # Not at every target: a busy one takes seconds for each file, and a copy by rsync does not wait either.
                os.fsync(target)
            with finishing():
                still_valid()
                # Several files at once may each have fitted in by itself.
                if room(run, ticket) < 0:
                    raise Refused("am Ziel ist nicht genug Platz")
                os.rename(temporary, names[-1], src_dir_fd=folder, dst_dir_fd=folder)
        except BaseException:
            try:
                os.unlink(temporary, dir_fd=folder)
            except OSError:
                pass
            raise
        finally:
            os.close(target)
    finally:
        os.close(folder)
    print("stored %s %d" % (digest.hexdigest(), size))


def drop(folder, name):
    """Delete a file or a folder with all it holds, without following a link."""
    try:
        info = os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode):
        os.unlink(name, dir_fd=folder)
        return
    below = enter(folder, name, False)
    try:
        for entry in os.listdir(below):
            drop(below, entry)
    finally:
        os.close(below)
    os.rmdir(name, dir_fd=folder)


def remove(run, path):
    names = parts_of(path)
    try:
        folder = descend(run, names[:-1])
    except FileNotFoundError:
        return
    try:
        drop(folder, names[-1])
        drop_partials(folder, names[-1])
    finally:
        os.close(folder)


@contextlib.contextmanager
def locked(base):
    """Keep RAVEN from taking the ticket back between the last look at it and the file getting its name."""
    with open(os.path.join(base, "lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def main():
    os.umask(0o077)
    base = os.path.dirname(os.path.abspath(__file__))
    ticket_id = sys.argv[1] if len(sys.argv) == 2 else ""
    ticket = load_ticket(base, ticket_id)
    try:
        words = shlex.split(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
    except ValueError:
        words = []
    # At the RAVEN server the backups of applications lie next to the home and not in it.
    root = os.open(ticket.get("root") or os.path.dirname(base), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        run = descend(root, ticket["run"].split("/"))
    finally:
        os.close(root)
    try:
        # RAVEN's word that the run is complete; nothing about it changes any more.
        if MARKER in os.listdir(run):
            raise Refused("der Lauf ist abgeschlossen")
        if len(words) in (2, 3) and words[0] == "put" and all(re.fullmatch("[0-9]{1,15}", word) for word in words[2:]):
            put(run, ticket, words[1], int(words[2]) if words[2:] else None,
                lambda: load_ticket(base, ticket_id), lambda: locked(base))
        elif len(words) == 2 and words[0] == "remove":
            remove(run, words[1])
            print("removed")
        elif words == ["space"]:
            print("space %d" % max(0, room(run, ticket)))
        else:
            raise Refused("dieser Auftrag ist nicht erlaubt")
    finally:
        os.close(run)


if __name__ == "__main__":
    try:
        main()
    except Refused as exc:
        sys.exit("raven: %s" % exc)
    except OSError as exc:
        # The path in the message would tell about the target, so only the reason goes back.
        sys.exit("raven: %s" % (exc.strerror or "Fehler am Ziel"))
