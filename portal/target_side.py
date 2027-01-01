"""What RAVEN does at a storage target with its own login: hand out tickets and take them back.

The text of this file runs there as ``python3 -I -c``, with the order as JSON on
its standard input and the answer as JSON on its standard output. It needs
nothing but Python 3 and never touches ``authorized_keys``: whatever goes wrong
here, the login of RAVEN keeps working.
"""

import fcntl
import json
import os
import re
import shutil
import stat
import sys
import time

COMMENT = re.compile(r" raven-ticket:([0-9a-f]{32})$")
EXPIRY = re.compile(r'expiry-time="([0-9]{14})Z"')


class Problem(Exception):
    pass


def private_folder(path):
    """Create a folder only this account can enter, or make sure the one that is there is such a folder."""
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise Problem("%s ist kein eigener Ordner" % path)
    if info.st_mode & 0o077:
        os.chmod(path, 0o700)


def replace(path, content, mode):
    temporary = "%s.raven-%d" % (path, os.getpid())
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", errors="surrogateescape") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.rename(temporary, path)
    except BaseException:
        os.unlink(temporary)
        raise


def read(path):
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as handle:
            return handle.read()
    except FileNotFoundError:
        return ""


def change_keys(withdrawn, added=""):
    """Take out keys of withdrawn and expired tickets and add one; every other line stays as it is."""
    private = os.path.expanduser("~/.ssh")
    path = os.path.join(private, "authorized_keys2")
    if os.path.islink(path) or (os.path.exists(path) and not os.path.isfile(path)):
        raise Problem("~/.ssh/authorized_keys2 ist keine normale Datei")
    before = read(path)
    now = time.strftime("%Y%m%d%H%M%S", time.gmtime())
    lines = []
    for line in before.splitlines():
        ticket, expiry = COMMENT.search(line), EXPIRY.search(line)
        if ticket and (ticket.group(1) in withdrawn or (expiry and expiry.group(1) < now)):
            continue
        lines.append(line)
    if added:
        lines.append(added)
    after = "".join(line + "\n" for line in lines)
    if after != before:
        if not os.path.isdir(private):
            os.mkdir(private, 0o700)
        replace(path, after, 0o600)


def grant(order, base):
    if os.geteuid() == 0:
        raise Problem("RAVEN meldet sich dort als root an; dafür ist zuerst ein eigenes Konto nur für Backups nötig")
    if not shutil.which("zstd"):
        raise Problem("zstd ist dort nicht installiert")
    receiver = os.path.join(base, "receive")
    if os.path.islink(receiver) or read(receiver) != order["receiver"]:
        replace(receiver, order["receiver"], 0o700)
    private_folder(os.path.join(base, "tickets"))
    run = os.path.dirname(base)
    for name in order["run"].split("/"):
        run = os.path.join(run, name)
        private_folder(run)
    if os.path.lexists(os.path.join(run, order["marker"])):
        raise Problem("dieser Lauf ist dort bereits abgeschlossen")
    replace(os.path.join(base, "tickets", order["ticket"]), json.dumps(
        {"run": order["run"], "expires": order["expires"], "room": order["room"]}), 0o600)
    change_keys((), 'restrict,expiry-time="%s",command="python3 -I %s %s" %s raven-ticket:%s' % (
        time.strftime("%Y%m%d%H%M%SZ", time.gmtime(order["expires"])), receiver, order["ticket"],
        order["public_key"], order["ticket"]))


def withdraw(order, base):
    for ticket in order["tickets"]:
        try:
            # First: this also stops within seconds what is being sent over a connection that is already open.
            os.unlink(os.path.join(base, "tickets", ticket))
        except FileNotFoundError:
            pass
    change_keys(order["tickets"])
    for run in order["runs"]:
        for folder, _below, _files in os.walk(os.path.join(os.path.dirname(base), run), topdown=False):
            try:
                # Only succeeds if nothing arrived in it.
                os.rmdir(folder)
            except OSError:
                pass


def main():
    os.umask(0o077)
    order = json.load(sys.stdin)
    folder = os.path.abspath(order["folder"])
    if order["action"] == "grant":
        os.makedirs(folder, 0o700, exist_ok=True)
        private_folder(os.path.join(folder, ".raven"))
    base = os.path.join(os.path.realpath(folder), ".raven")
    if not re.match(r"^[A-Za-z0-9._/-]+$", base):
        raise Problem("der Ordner liegt dort unter einem Pfad mit Sonderzeichen")
    if not os.path.isdir(base):
        return
    with open(os.path.join(base, "lock"), "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        {"grant": grant, "withdraw": withdraw}[order["action"]](order, base)


if __name__ == "__main__":
    try:
        main()
        print(json.dumps({"ok": True}))
    except (Problem, OSError) as exc:
        print(json.dumps({"ok": False, "problem": str(exc)}))
