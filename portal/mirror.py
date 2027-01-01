#!/usr/bin/env python3
"""The commands that copy the backups of servers from this host to a storage target with a shell.

The portal keeps the connections and the schedule; this module turns them into
commands. It is free of database and web dependencies, so what a command does
can be tested on its own.
"""

from __future__ import annotations

import os
import re
import shlex
import stat
from collections.abc import Collection, Iterable
from pathlib import Path
from typing import Any


# What a transfer does is up to RAVEN. The previous run at the target has to survive until the new one is
# complete, and --inplace would write into the hard links that seed the new run from the old one.
RSYNC_OPTIONS = ["-a", "--stats", "--delete-after", "--delay-updates"]

KEEP = {
    "latest": "nur den neuesten Stand",
    "same": "wie am Hauptziel",
    "days": "eigene Frist",
}
RUN_NAME_PATTERN = re.compile(r"^[0-9]{8,20}$")
# The portal creates lower case names only, but imports every Linux account.
ACCOUNT_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
# The agent names its runs down to the millisecond; shorter dates are older layouts.
AGENT_RUN_PATTERN = re.compile(r"^[0-9]{17}$")
# Sync-mode sources live outside the run directories and always hold the
# newest state, so they belong to every copy of a host.
SYNC_DIRECTORY = "current"
SEED_PREFIX = ".raven-seed-"
MARKER = ".backup-ok"

HOST_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}[A-Za-z0-9]$")
ABSOLUTE_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9._/-]{0,200}$")


def ssh_transport(key_path: str, known_hosts_path: str, port: int) -> list[str]:
    """Return the ssh command rsync should use for the connection to a target."""
    return [
        "/usr/bin/ssh",
        "-p", str(int(port)),
        "-i", key_path,
        "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={known_hosts_path}",
        "-o", "ConnectTimeout=20",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=10",
    ]


ACCOUNT_PREFIX_PATTERN = re.compile(r"^[a-z_][a-z0-9_-]{0,15}$")

MAX_INTERVAL_HOURS = 720
INTERVAL_UNITS = ("hours", "days")


def interval_from_unit(value: Any, unit: str) -> int:
    """Turn the operator's number and unit into hours."""
    if unit not in INTERVAL_UNITS:
        raise ValueError("Einheit des Intervalls ist unbekannt")
    amount = int(value)
    hours = amount * 24 if unit == "days" else amount
    if not 1 <= hours <= MAX_INTERVAL_HOURS:
        limit = MAX_INTERVAL_HOURS // 24 if unit == "days" else MAX_INTERVAL_HOURS
        raise ValueError(
            f"Intervall muss zwischen 1 und {limit} {'Tagen' if unit == 'days' else 'Stunden'} liegen"
        )
    return hours


def interval_fields(hours: int) -> tuple[int, str]:
    """Return the number and unit that show an interval most naturally."""
    hours = int(hours)
    if hours >= 24 and hours % 24 == 0:
        return hours // 24, "days"
    return hours, "hours"


def describe_interval(hours: int) -> str:
    amount, unit = interval_fields(hours)
    if unit == "days":
        return "täglich" if amount == 1 else f"alle {amount} Tage"
    return "stündlich" if amount == 1 else f"alle {amount} Stunden"


def is_home(path: Path) -> bool:
    """Tell a home from a file; one that refuses to be opened, such as a dead mount, is there all the same."""
    try:
        return path.is_dir()
    except OSError:
        return True


def account_homes(home_root: Path, account_prefix: str) -> list[Path]:
    """Return the home of every backup account, sorted by name."""
    if not ACCOUNT_PREFIX_PATTERN.fullmatch(account_prefix):
        raise ValueError("Benutzerpraefix ist fuer die Auswahl der Ordner ungueltig")
    return [
        home for home in sorted(home_root.iterdir())
        if home.name.startswith(account_prefix) and ACCOUNT_NAME_PATTERN.fullmatch(home.name) and is_home(home)
    ]


def home_runs(home: Path) -> dict[str, float | None]:
    """Return every run of a home with the time it was finished, or None for one that is not.

    The account of the server owns the folder, so no link in it is followed.
    """
    runs: dict[str, float | None] = {}
    for entry in os.scandir(home):
        if not RUN_NAME_PATTERN.fullmatch(entry.name) or not entry.is_dir(follow_symlinks=False):
            continue
        try:
            marker = os.stat(os.path.join(entry.path, MARKER), follow_symlinks=False)
        except FileNotFoundError:
            runs[entry.name] = None
        else:
            runs[entry.name] = marker.st_mtime if stat.S_ISREG(marker.st_mode) else None
    return runs


def checked_run(account: str, run: str) -> tuple[str, str]:
    """Refuse a name that could lead a command somewhere else."""
    if not ACCOUNT_NAME_PATTERN.fullmatch(account) or not RUN_NAME_PATTERN.fullmatch(run):
        raise ValueError(f"{account}/{run} ist kein gueltiger Laufordner")
    return account, run


def checked_path(remote_path: str) -> str:
    """Return the folder of a target without a slash at its end."""
    if not ABSOLUTE_PATH_PATTERN.fullmatch(remote_path) or ".." in remote_path.split("/"):
        raise ValueError("Zielpfad ist nicht sicher genug")
    return remote_path.rstrip("/") or "/"


def copy_filters(
    selection: dict[str, list[str]], keep_others: Collection[str] = (), former: dict[str, set[str]] | None = None,
) -> list[str]:
    """Restrict a transfer to some runs of some accounts.

    The other runs of these accounts are hidden from the sender only, so they
    go from the target once the new ones are there. For the accounts in
    ``keep_others`` they stay, and the retention of the copy decides. The runs in
    ``former`` came there when it was the main place and were never here, so
    they stay as well. Every other entry
    at the target is left alone: it belongs to another policy, to the
    applications or to nobody RAVEN knows.
    """
    rules: list[str] = []
    for account, runs in sorted(selection.items()):
        if not runs:
            raise ValueError(f"Fuer {account} ist kein Lauf ausgewaehlt")
        # What vanishes here after it was chosen must not take its copy with it: this host may just be cleaning up.
        rules.append(f"P /{account}/")
        staying = {*runs, *(former or {}).get(account, ())}
        rules.extend("P /{}/{}/".format(*checked_run(account, run)) for run in sorted(staying))
        rules.append(f"+ /{account}/")
        rules.extend("+ /{}/{}/".format(*checked_run(account, run)) for run in sorted(runs))
        rules.extend([
            f"+ /{account}/{SYNC_DIRECTORY}/",
            f"R /{account}/{SEED_PREFIX}*",
            f"{'-' if account in keep_others else 'H'} /{account}/*",
        ])
    return [f"--filter={rule}" for rule in (*rules, "- /*")]


def seed_command(remote_path: str, selection: dict[str, list[str]]) -> str:
    """Return a remote command that prepares every new run from the newest one there.

    That one is hard linked under the name of the new run, so rsync only
    transfers files that changed and the copy costs no space. Its marker is
    removed, so an interrupted transfer never leaves a run that looks complete.
    Every line of output names what happened to one run, see parse_seed_output.
    """
    lines = [
        f"cd {shlex.quote(checked_path(remote_path))} || exit 0",
        "seed() {",
        '  [ -d "$1" ] || return 0',
        '  if [ -e "$1/$2" ]; then echo "present $1: $2"; return 0; fi',
        "  previous=$(find \"$1\" -mindepth 1 -maxdepth 1 -type d -regextype posix-extended "
        "-regex '.*/[0-9]{8,20}' -printf '%f\\n' | sort | tail -n 1)",
        '  [ -n "$previous" ] || return 0',
        f'  seed="$1/{SEED_PREFIX}$2"',
        '  rm -rf -- "$seed"',
        '  cp -al -- "$1/$previous" "$seed" && rm -f -- "$seed/.backup-ok" && mv -- "$seed" "$1/$2" '
        '&& echo "seeded $1: $previous -> $2"',
        "}",
    ]
    for account, runs in sorted(selection.items()):
        lines.extend("seed {} {}".format(*map(shlex.quote, checked_run(account, run))) for run in sorted(runs))
    return "\n".join(lines)


def parse_seed_output(output: str) -> tuple[list[str], list[str]]:
    """Split the seed output into seeded runs and runs the target already held.

    A run that is already there is no failure: an earlier copy or one
    made by hand brought it, and rsync only compares it.
    """
    seeded: list[str] = []
    present: list[str] = []
    for line in output.splitlines():
        kind, _, detail = line.strip().partition(" ")
        if kind == "seeded" and detail:
            seeded.append(detail)
        elif kind == "present" and detail:
            present.append(detail)
    return seeded, present


def runs_command(remote_path: str, account_prefix: str) -> str:
    """Return a remote command that lists the runs of every account, and the markers with their time."""
    if not ACCOUNT_PREFIX_PATTERN.fullmatch(account_prefix):
        raise ValueError("Benutzerpraefix ist fuer die Auswahl der Ordner ungueltig")
    # Only the accounts are entered: the folder may hold others this login cannot read, such as lost+found.
    return (
        f"cd {shlex.quote(checked_path(remote_path))} || exit 1\n"
        f"set -- ./{account_prefix}*\n"
        'if [ ! -e "$1" ]; then echo end; exit 0; fi\n'
        "find \"$@\" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*' -printf 'run %p\\n' && "
        f"find \"$@\" -mindepth 2 -maxdepth 2 -type f -name {MARKER} -printf 'done %h %T@\\n' && echo end"
    )


def parse_runs(output: str) -> dict[tuple[str, str], float | None]:
    """Return the runs of a target with the time each was finished; None for one that is not.

    Without its last line the answer is cut short, and what it does not name is not gone.
    """
    lines = output.splitlines()
    if not lines or lines[-1].strip() != "end":
        raise ValueError("Die Liste der Stände am Ziel ist unvollständig")
    runs: dict[tuple[str, str], float | None] = {}
    for line in lines[:-1]:
        kind, _, rest = line.partition(" ")
        folder, _, finished = rest.partition(" ")
        account, _, run = folder.removeprefix("./").partition("/")
        if not ACCOUNT_NAME_PATTERN.fullmatch(account) or not RUN_NAME_PATTERN.fullmatch(run):
            continue
        if kind == "run":
            runs.setdefault((account, run), None)
        elif kind == "done" and re.fullmatch(r"[0-9]+(\.[0-9]+)?", finished):
            runs[(account, run)] = float(finished)
    return runs


def remove_runs_command(remote_path: str, runs: Iterable[tuple[str, str]]) -> str:
    """Return a remote command that removes exactly these runs and names each one that is gone."""
    lines = [f"cd {shlex.quote(checked_path(remote_path))} || exit 1"]
    for account, run in runs:
        folder = shlex.quote("/".join(checked_run(account, run)))
        # Without its marker first, an interrupted removal would leave a run that looks complete.
        lines.append(f"rm -f -- {folder}/{MARKER} && rm -rf -- {folder} && echo {folder}")
    return "\n".join(lines)


def remove_account_command(remote_path: str, account: str) -> str:
    """Return a remote command that removes everything a target holds of one account."""
    if not ACCOUNT_NAME_PATTERN.fullmatch(account):
        raise ValueError(f"Kontoname {account} ist ungueltig")
    return f"cd {shlex.quote(checked_path(remote_path))} && rm -rf -- {shlex.quote(account)}"


def remote_destination(username: str, host: str, remote_path: str) -> str:
    return f"{username}@{host}:{remote_path.rstrip('/')}/"


def rsync_command(
    *,
    source_path: str,
    username: str,
    host: str,
    remote_path: str,
    key_path: str,
    known_hosts_path: str,
    port: int,
    selection: dict[str, list[str]],
    keep_others: Collection[str] = (),
    former: dict[str, set[str]] | None = None,
    bandwidth_mbytes: int | None = None,
) -> list[str]:
    """Build the command that copies the selected runs to one target."""
    return [
        "/usr/bin/rsync",
        *RSYNC_OPTIONS,
        *([f"--bwlimit={int(bandwidth_mbytes)}M"] if bandwidth_mbytes else []),
        *copy_filters(selection, keep_others, former),
        "-e", shlex.join(ssh_transport(key_path, known_hosts_path, port)),
        source_path.rstrip("/") + "/",
        remote_destination(username, host, checked_path(remote_path)),
    ]


def ssh_command(
    *, username: str, host: str, remote_command: str, key_path: str, known_hosts_path: str, port: int
) -> list[str]:
    return [*ssh_transport(key_path, known_hosts_path, port), f"{username}@{host}", remote_command]


def disk_usage_command(remote_path: str) -> str:
    """Return a remote command that reports total and free bytes of the target."""
    return f"df -P -B1 -- {shlex.quote(remote_path)}"


def parse_disk_usage(output: str) -> tuple[int, int]:
    """Return total and available bytes from ``df -P -B1`` output."""
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and parts[1].isdigit() and parts[3].isdigit():
            return int(parts[1]), int(parts[3])
    raise ValueError("df lieferte keine auswertbare Zeile")


def used_space_command(remote_path: str) -> str:
    """Return a remote command that reports the bytes RAVEN occupies at a target.

    ``du`` counts every hard linked file once, so seeded runs show up with the
    space they really take. A target that does not
    exist yet holds nothing.
    """
    base = shlex.quote(checked_path(remote_path))
    return f"if [ -d {base} ]; then du -s -B1 -- {base}; else echo 0; fi"


def parse_used_space(output: str) -> int:
    """Return the byte count of ``du -s -B1`` output."""
    for line in reversed(output.strip().splitlines()):
        first = line.split(maxsplit=1)[0] if line.strip() else ""
        if first.isdigit():
            return int(first)
    raise ValueError("du lieferte keine auswertbare Zeile")


MAX_QUOTA_GB = 1_000_000
GIB = 1024**3


def quota_from_gb(value: Any) -> int | None:
    """Turn the operator's quota in GB into bytes; empty or 0 means no quota."""
    text = str(value if value is not None else "").strip().replace(",", ".")
    if not text:
        return None
    try:
        amount = float(text)
    except ValueError as exc:
        raise ValueError("Speicherkontingent muss eine Zahl in GB sein") from exc
    if amount == 0:
        return None
    if not 1 <= amount <= MAX_QUOTA_GB:
        raise ValueError(f"Speicherkontingent muss zwischen 1 und {MAX_QUOTA_GB} GB liegen")
    return int(amount * GIB)


def quota_in_gb(quota_bytes: int | None) -> str:
    """Show a stored quota the way the operator entered it."""
    if not quota_bytes:
        return ""
    amount = int(quota_bytes) / GIB
    return f"{amount:.0f}" if amount == int(amount) else f"{amount:.2f}".rstrip("0").rstrip(".")


def effective_space(
    total: int | None, free: int | None, used: int | None, quota: int | None
) -> tuple[int | None, int | None]:
    """Return the total and free bytes RAVEN may count on at a target.

    Some providers expose the whole storage of the host to a virtual machine
    while the contract grants only a part of it. With a quota the usable space
    is what is left of the quota after our own copy, and never more than the
    filesystem really has free.
    """
    if not quota:
        return total, free
    if used is None:
        return quota, None
    remaining = max(0, int(quota) - int(used))
    return int(quota), remaining if free is None else min(int(free), remaining)


def parse_transferred_bytes(output: str) -> int | None:
    """Return the transferred byte count rsync reports with --stats.

    Literal data is what actually crossed the line. The transferred file size
    also counts files rsync only patched against an existing copy.
    """
    match = re.search(r"Literal data:\s*([\d.,]+)\s*bytes", output)
    if not match:
        match = re.search(r"Total transferred file size:\s*([\d.,]+)\s*bytes", output)
    if not match:
        match = re.search(r"sent\s+([\d.,]+)\s+bytes", output)
    if not match:
        return None
    try:
        return int(match.group(1).replace(".", "").replace(",", ""))
    except ValueError:
        return None


def parse_file_counts(output: str) -> tuple[int | None, int | None]:
    """Return how many entries rsync created and deleted according to --stats."""
    counts: list[int | None] = []
    for label in ("created", "deleted"):
        match = re.search(rf"Number of {label} files:\s*([\d.,]+)", output)
        counts.append(int(match.group(1).replace(".", "").replace(",", "")) if match else None)
    return counts[0], counts[1]


def normalized_private_key(raw: str) -> str:
    """Return an OpenSSH private key, rejecting anything that is not one."""
    key = raw.replace("\r\n", "\n").strip()
    if not key.startswith("-----BEGIN ") or "PRIVATE KEY-----" not in key.split("\n", 1)[0]:
        raise ValueError("Es wird ein privater OpenSSH-Schluessel im PEM-Format erwartet")
    if not key.rstrip().endswith("-----"):
        raise ValueError("Der private Schluessel ist unvollstaendig")
    if len(key) > 16384:
        raise ValueError("Der private Schluessel ist zu gross")
    return key + "\n"


def normalized_host_key(raw: str, host: str, port: int) -> str:
    """Return the known_hosts lines for the target, restricted to its address."""
    lines: list[str] = []
    expected = f"[{host}]:{int(port)}" if int(port) != 22 else host
    for line in raw.replace("\r\n", "\n").split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            raise ValueError("Hostschluessel-Eintrag ist unvollstaendig")
        if parts[0] != expected:
            parts[0] = expected
        lines.append(" ".join(parts[:3]))
    if not lines:
        raise ValueError("Es wurde kein Hostschluessel gefunden")
    return "\n".join(lines) + "\n"
