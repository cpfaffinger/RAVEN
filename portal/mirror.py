#!/usr/bin/env python3
"""Replication of the backup store to remote mirror servers.

A mirror either holds only the newest complete run of every host or the whole
store with every run directory.

The portal keeps the credentials and the schedule; this module owns everything
that turns those settings into commands. It is deliberately free of database
and web dependencies so the command construction can be tested on its own.

The rsync options are operator supplied, so they pass an allowlist first. rsync
can execute arbitrary programs through options such as ``-e`` or
``--rsync-path``; only flags that describe *what* is transferred are accepted,
never ones that describe *how* the remote side is reached.
"""

from __future__ import annotations

import re
import shlex
from collections.abc import Iterable
from pathlib import Path
from typing import Any


DEFAULT_RSYNC_OPTIONS = "-a --delete --stats"

# Keeps run directories that the source has already rotated away, so the mirror
# can hold a longer history than the target server itself. Pair it with a
# retention on the mirror, otherwise the copy grows without a bound.
HISTORY_RSYNC_OPTIONS = "-a --delete --stats --filter='P backup_*/[0-9]*'"
MAX_RSYNC_OPTIONS = 40

# Short flags that only affect the transfer itself.
SAFE_SHORT_FLAGS = set("avzhHAXPS")

SAFE_LONG_FLAGS = {
    "--archive", "--verbose", "--compress", "--human-readable", "--hard-links",
    "--acls", "--xattrs", "--partial", "--progress", "--stats", "--itemize-changes",
    "--delete", "--delete-before", "--delete-during", "--delete-delay", "--delete-after",
    "--delete-excluded", "--prune-empty-dirs", "--numeric-ids", "--sparse", "--inplace",
    "--whole-file", "--no-whole-file", "--checksum", "--one-file-system", "--quiet",
    "--ignore-existing", "--size-only", "--omit-dir-times", "--links", "--perms",
    "--times", "--group", "--owner", "--devices", "--specials", "--recursive",
}

# Filter rules that only decide which files take part. "merge" and "dir-merge"
# would read a rule file from disk, so they stay out.
SAFE_FILTER_RULE = re.compile(
    r"^--filter=(P|protect|H|hide|S|show|R|risk|\+|include|-|exclude) [^\s`$;&|<>()]{1,200}$"
)

SAFE_VALUE_FLAGS = (
    re.compile(r"^--bwlimit=\d{1,9}[KMG]?$"),
    re.compile(r"^--compress-level=\d$"),
    re.compile(r"^--timeout=\d{1,6}$"),
    re.compile(r"^--contimeout=\d{1,6}$"),
    re.compile(r"^--max-delete=\d{1,9}$"),
    re.compile(r"^--exclude=[^\s`$;&|<>()]{1,200}$"),
    re.compile(r"^--include=[^\s`$;&|<>()]{1,200}$"),
    re.compile(r"^--partial-dir=[A-Za-z0-9._/-]{1,100}$"),
)

# Options that hand rsync a command to run or a path to reach the peer.
FORBIDDEN_FLAGS = {
    "-e", "--rsh", "--rsync-path", "-M", "--remote-option", "--files-from",
    "--daemon", "--config", "--log-file", "--log-file-format", "--out-format",
    "--password-file", "--copy-dest", "--link-dest", "--compare-dest", "--temp-dir",
}

# "latest" keeps only the newest complete run of every host on the mirror,
# "full" replicates the whole store with every run directory.
STRATEGIES = {
    "latest": "Nur den neuesten Stand je Host",
    "full": "Gesamten Bestand mit allen Ständen",
}
DEFAULT_STRATEGY = "latest"

# The latest strategy sets the timing of deletions itself: the previous run on
# the mirror has to survive until the new one is complete. --inplace would
# also write into the hard links that seed the new run from the old one.
LATEST_DROPPED_FLAGS = {
    "--delete", "--delete-before", "--delete-during", "--delete-delay", "--delete-after", "--inplace",
}
LATEST_RSYNC_FLAGS = ["--delete-after", "--delay-updates"]
RUN_NAME_PATTERN = re.compile(r"^[0-9]{8,20}$")
# The portal creates lower case names only, but imports every Linux account.
ACCOUNT_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}$")
# The agent names its runs down to the millisecond; shorter dates are older layouts.
AGENT_RUN_PATTERN = re.compile(r"^[0-9]{17}$")
# Sync-mode sources live outside the run directories and always hold the
# newest state, so they belong to the latest stand of a host.
SYNC_DIRECTORY = "current"
SEED_PREFIX = ".raven-seed-"

HOST_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}[A-Za-z0-9]$")
USERNAME_PATTERN = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
ABSOLUTE_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9._/-]{0,200}$")
RUN_DIRECTORY_PATTERN = r".*/backup_[^/]+/[0-9]{8,20}"


def validated_rsync_options(raw: str) -> list[str]:
    """Return the operator's rsync options, rejecting anything that could run code."""
    try:
        tokens = shlex.split(raw.strip())
    except ValueError as exc:
        raise ValueError(f"rsync-Optionen sind nicht lesbar: {exc}") from exc
    if len(tokens) > MAX_RSYNC_OPTIONS:
        raise ValueError(f"Hoechstens {MAX_RSYNC_OPTIONS} rsync-Optionen sind erlaubt")
    for token in tokens:
        base = token.split("=", 1)[0]
        if token in FORBIDDEN_FLAGS or base in FORBIDDEN_FLAGS:
            raise ValueError(f"Option {token} ist nicht erlaubt, weil sie fremde Befehle ausfuehren kann")
        if not token.startswith("-"):
            raise ValueError(f"{token} ist keine Option; Quelle und Ziel setzt RAVEN selbst")
        if token in SAFE_LONG_FLAGS:
            continue
        if any(pattern.fullmatch(token) for pattern in SAFE_VALUE_FLAGS):
            continue
        if SAFE_FILTER_RULE.fullmatch(token):
            continue
        if not token.startswith("--") and len(token) > 1 and set(token[1:]) <= SAFE_SHORT_FLAGS:
            continue
        raise ValueError(f"Option {token} steht nicht auf der Freigabeliste")
    return tokens


def ssh_transport(key_path: str, known_hosts_path: str, port: int) -> list[str]:
    """Return the ssh command rsync should use for the mirror connection."""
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


def scope_filters(account_prefix: str) -> list[str]:
    """Restrict the transfer to the target accounts of the backup system.

    The home root also holds directories that have nothing to do with RAVEN.
    Both rules are anchored to the transfer root and carry no ``**``, so they
    decide only which top level entries take part and leave every rule about
    the content inside an account to the operator.
    """
    if not ACCOUNT_PREFIX_PATTERN.fullmatch(account_prefix):
        raise ValueError("Benutzerpraefix ist fuer die Auswahl der Ordner ungueltig")
    return [f"--filter=+ /{account_prefix}*/", "--filter=- /*"]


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


def newest_complete_run(home: Path, marker: str = ".backup-ok") -> str | None:
    """Name the newest run the agent finished; run names are timestamps, so it sorts last."""
    return max((
        run.name for run in home.iterdir()
        if RUN_NAME_PATTERN.fullmatch(run.name) and run.is_dir() and (run / marker).is_file()
    ), default=None)


def holds_backups(home: Path) -> bool:
    """Tell whether a home offers anything a mirror should follow.

    A new account only has hidden files, and its first run creates its folder
    and current/ hours before it is complete. If it fails, the cleanup leaves
    current/ alone behind. Everything else counts: older layouts never wrote a
    marker.
    """
    others = {
        entry.name for entry in home.iterdir()
        if not entry.name.startswith(".") and not AGENT_RUN_PATTERN.fullmatch(entry.name)
    }
    return bool(others - {SYNC_DIRECTORY, "lost+found"}) or newest_complete_run(home) is not None


def kept_filters(accounts: Iterable[str]) -> list[str]:
    """Leave the copy of these accounts on the mirror as it is.

    The exclude rule alone would do, but --delete-excluded takes its effect on
    the mirror away; the protect rule holds even then.
    """
    rules: list[str] = []
    for account in accounts:
        if not ACCOUNT_NAME_PATTERN.fullmatch(account):
            raise ValueError(f"Kontoname {account} ist ungueltig")
        rules.extend([f"--filter=P /{account}/", f"--filter=- /{account}/"])
    return rules


def latest_runs(home_root: Path, account_prefix: str, marker: str = ".backup-ok") -> dict[str, str | None]:
    """Return the newest complete run directory of every backup account.

    A run counts only once the agent wrote its marker; an account without any
    complete run, or whose home cannot be read, maps to None, so the mirror
    keeps whatever it already holds for it.
    """
    selection: dict[str, str | None] = {}
    for account in account_homes(home_root, account_prefix):
        try:
            selection[account.name] = newest_complete_run(account, marker)
        except OSError:
            selection[account.name] = None
    return selection


def latest_filters(selection: dict[str, str | None]) -> list[str]:
    """Restrict the transfer to the newest run of every account.

    Older runs are hidden from the sender only; the explicit risk rule makes
    sure no protect rule of the operator keeps them, so --delete removes them
    from the mirror. An account without a complete run is excluded on both
    sides and stays on the mirror as it is.
    """
    rules: list[str] = []
    for account, run in sorted(selection.items()):
        if not ACCOUNT_NAME_PATTERN.fullmatch(account):
            raise ValueError(f"Kontoname {account} ist ungueltig")
        if run is None:
            rules.extend(kept_filters([account]))
            continue
        if not RUN_NAME_PATTERN.fullmatch(run):
            raise ValueError(f"Laufname {run} ist ungueltig")
        rules.extend([
            f"--filter=+ /{account}/",
            f"--filter=+ /{account}/{run}/",
            f"--filter=+ /{account}/{SYNC_DIRECTORY}/",
            f"--filter=H /{account}/*",
            f"--filter=R /{account}/*",
        ])
    return rules


def latest_options(options: list[str]) -> list[str]:
    """Replace the operator's deletion timing with the one the latest strategy needs."""
    return [option for option in options if option not in LATEST_DROPPED_FLAGS] + LATEST_RSYNC_FLAGS


def seed_command(remote_path: str, selection: dict[str, str | None]) -> str:
    """Return a remote command that prepares every new run from the previous one.

    The newest run already on the mirror is hard linked under the name of the
    new run, so rsync only transfers files that changed and the copy costs no
    space. Its marker is removed, so an interrupted transfer never leaves a run
    that looks complete. Every line of output names what happened to one
    account, see parse_seed_output.
    """
    if not ABSOLUTE_PATH_PATTERN.fullmatch(remote_path):
        raise ValueError("Zielpfad ist nicht sicher genug")
    lines = [
        f"cd {shlex.quote(remote_path.rstrip('/'))} || exit 0",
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
    for account, run in sorted(selection.items()):
        if run is None:
            continue
        if not ACCOUNT_NAME_PATTERN.fullmatch(account) or not RUN_NAME_PATTERN.fullmatch(run):
            raise ValueError(f"{account}/{run} ist kein gueltiger Laufordner")
        lines.append(f"seed {shlex.quote(account)} {shlex.quote(run)}")
    return "\n".join(lines)


def parse_seed_output(output: str) -> tuple[list[str], list[str]]:
    """Split the seed output into seeded runs and runs the mirror already held.

    A run that is already there is no failure: an earlier replication or a
    copy made by hand brought it, and rsync only compares it.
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


def remote_destination(username: str, host: str, remote_path: str) -> str:
    return f"{username}@{host}:{remote_path.rstrip('/')}/"


def rsync_command(
    *,
    source_path: str,
    username: str,
    host: str,
    remote_path: str,
    options: list[str],
    key_path: str,
    known_hosts_path: str,
    port: int,
    account_prefix: str,
    selection: dict[str, str | None] | None = None,
    kept: Iterable[str] = (),
) -> list[str]:
    """Build the replication command for one mirror target.

    The scope rules come after the operator's options so their own rules keep
    precedence for anything inside an account. A selection of latest runs comes
    first instead: its rules only decide the two top levels, so the operator's
    rules still apply to everything inside a run. The accounts in kept stay on
    the mirror as they are; a selection names its own by mapping them to None.
    """
    selected = kept_filters(kept)
    if selection is not None:
        options = latest_options(options)
        selected = latest_filters(selection)
    return [
        "/usr/bin/rsync",
        *selected,
        *options,
        *scope_filters(account_prefix),
        "-e", shlex.join(ssh_transport(key_path, known_hosts_path, port)),
        source_path.rstrip("/") + "/",
        remote_destination(username, host, remote_path),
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
    """Return a remote command that reports the bytes the mirror copy occupies.

    ``du`` counts every hard linked file once, so the seeded runs of the latest
    strategy show up with the space they really take. A target that does not
    exist yet holds nothing.
    """
    if not ABSOLUTE_PATH_PATTERN.fullmatch(remote_path):
        raise ValueError("Zielpfad ist nicht sicher genug")
    base = shlex.quote(remote_path.rstrip("/") or "/")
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


def foreign_entries_command(remote_path: str, account_prefix: str) -> str:
    """Return a remote command listing entries that are not backup accounts."""
    if not ACCOUNT_PREFIX_PATTERN.fullmatch(account_prefix):
        raise ValueError("Benutzerpraefix ist ungueltig")
    if not ABSOLUTE_PATH_PATTERN.fullmatch(remote_path):
        raise ValueError("Zielpfad ist nicht sicher genug")
    base = shlex.quote(remote_path.rstrip("/"))
    return (
        f"find {base} -mindepth 1 -maxdepth 1 "
        f"! -name {shlex.quote(account_prefix + '*')} -printf '%f\n' 2>/dev/null | head -50"
    )


def retention_command(remote_path: str, retention_days: int, kept: Iterable[str] = ()) -> str:
    """Return a remote command that removes run directories beyond the retention.

    Only directories that look exactly like a backup run of one target account
    are considered, so nothing else on the mirror can be touched. The accounts
    in kept have no backup on this host any more and are passed over.
    """
    if retention_days < 1:
        raise ValueError("Aufbewahrung muss mindestens einen Tag betragen")
    if not ABSOLUTE_PATH_PATTERN.fullmatch(remote_path):
        raise ValueError("Zielpfad ist fuer die Bereinigung nicht sicher genug")
    base = remote_path.rstrip("/")
    passed_over = ""
    for account in kept:
        if not ACCOUNT_NAME_PATTERN.fullmatch(account):
            raise ValueError(f"Kontoname {account} ist ungueltig")
        passed_over += f"! -path {shlex.quote(f'{base}/{account}/*')} "
    return (
        f"find {shlex.quote(base)} -mindepth 2 -maxdepth 2 -type d -regextype posix-extended "
        f"-regex {shlex.quote(RUN_DIRECTORY_PATTERN)} {passed_over}-mtime +{int(retention_days)} "
        "-print -exec rm -rf -- {} +"
    )


def validated_target(
    *, host: str, username: str, remote_path: str, ssh_port: Any, interval_hours: Any,
    retention_days: Any, rsync_options: str, strategy: str = DEFAULT_STRATEGY, quota_gb: Any = "",
) -> dict[str, Any]:
    """Validate every operator supplied field of a mirror target."""
    host = host.strip().lower()
    username = username.strip()
    remote_path = remote_path.strip().rstrip("/") or "/"
    if not HOST_PATTERN.fullmatch(host):
        raise ValueError("Hostname ist ungueltig")
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("Benutzername ist ungueltig")
    if not ABSOLUTE_PATH_PATTERN.fullmatch(remote_path) or remote_path == "/":
        raise ValueError("Zielpfad muss ein absoluter Pfad unterhalb von / sein")
    port = int(ssh_port)
    if not 1 <= port <= 65535:
        raise ValueError("SSH-Port ist ungueltig")
    interval = int(interval_hours)
    if not 1 <= interval <= MAX_INTERVAL_HOURS:
        raise ValueError(
            f"Replikationsintervall muss zwischen 1 und {MAX_INTERVAL_HOURS} Stunden liegen"
        )
    retention = int(retention_days)
    if not 0 <= retention <= 3650:
        raise ValueError("Aufbewahrung muss zwischen 0 und 3650 Tagen liegen")
    if strategy not in STRATEGIES:
        raise ValueError("Replikationsstrategie ist unbekannt")
    return {
        "strategy": strategy,
        "host": host,
        "username": username,
        "remote_path": remote_path,
        "ssh_port": port,
        "interval_hours": interval,
        "retention_days": retention,
        "rsync_options": " ".join(validated_rsync_options(rsync_options or DEFAULT_RSYNC_OPTIONS)),
        "quota_bytes": quota_from_gb(quota_gb),
    }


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
