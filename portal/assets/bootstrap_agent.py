import base64
import json
import os
import pathlib
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request


def fail(message):
    raise SystemExit(f"Onboarding fehlgeschlagen: {message}")


def command_exists(command):
    return subprocess.run(
        ["/bin/sh", "-c", f"command -v {command} >/dev/null 2>&1"],
        check=False,
    ).returncode == 0


MARIADB_SERVER_PROGRAMS = ("/usr/sbin/mariadbd", "/usr/sbin/mysqld", "/usr/libexec/mysqld")


def local_mariadb_server():
    """Name the program of a MariaDB/MySQL server installed on the host itself, or None.

    Servers in containers do not count: they are dumped with their own programs.
    """
    return next((program for program in MARIADB_SERVER_PROGRAMS if pathlib.Path(program).exists()), None)


def mariadb_client_present():
    return (command_exists("mariadb") or command_exists("mysql")) and (
        command_exists("mariadb-dump") or command_exists("mysqldump")
    )


def os_release():
    values = {}
    path = pathlib.Path("/etc/os-release")
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" not in line or line.startswith("#"):
                continue
            key, value = line.split("=", 1)
            values[key] = value.strip().strip('"').strip("'")
    return values


def ensure_backup_dependencies():
    release = os_release()
    distro_id = release.get("ID", "").lower()
    distro_like = release.get("ID_LIKE", "").lower().split()
    if distro_id not in {"debian", "ubuntu"} and "debian" not in distro_like:
        fail(f"nicht unterstützte Distribution: {release.get('PRETTY_NAME', distro_id or 'unbekannt')}; erwartet Debian/Ubuntu")

    packages_by_command = {
        "python3": "python3",
        "ssh": "openssh-client",
        "ssh-keygen": "openssh-client",
        "bash": "bash",
        "rsync": "rsync",
        "zstd": "zstd",
        "tar": "tar",
        "du": "coreutils",
        "crontab": "cron",
        "flock": "util-linux",
    }
    missing_packages = {
        package for command, package in packages_by_command.items() if not command_exists(command)
    }
    if not pathlib.Path("/etc/ssl/certs/ca-certificates.crt").is_file():
        missing_packages.add("ca-certificates")
    system_python = pathlib.Path("/usr/bin/python3")
    if not system_python.is_file():
        missing_packages.update({"python3", "python3-tomli"})
        toml_available = False
    else:
        toml_available = subprocess.run(
            [str(system_python), "-c", "import tomllib"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode == 0
    if system_python.is_file() and not toml_available:
        missing_packages.add("python3-tomli")
    # Only a host that runs MariaDB itself needs its client, and then the one of
    # the sources the server came from. mariadb-client pulls no server; no
    # repository is added. Next to a MySQL server it would replace MySQL's
    # client, so it is left to the operator there.
    mariadb_server = local_mariadb_server()
    mariadb_client_package = mariadb_server == "/usr/sbin/mariadbd" and not mariadb_client_present()

    if missing_packages:
        if not pathlib.Path("/usr/bin/apt-get").is_file():
            fail("apt-get fehlt auf der Debian/Ubuntu-Quelle")
        package_list = sorted(missing_packages)
        print("Installiere fehlende Backup-Abhängigkeiten: " + ", ".join(package_list), flush=True)
        environment = os.environ.copy()
        environment["DEBIAN_FRONTEND"] = "noninteractive"
        environment["APT_LISTCHANGES_FRONTEND"] = "none"
        try:
            subprocess.run(
                ["/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=180", "-q", "update"],
                env=environment,
                check=True,
            )
            subprocess.run(
                ["/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=180", "-y", "--no-install-recommends", "install", *package_list],
                env=environment,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            fail(f"Paketinstallation fehlgeschlagen (apt-get Status {exc.returncode})")
    if mariadb_client_package:
        print("Lokale MariaDB ohne Client gefunden; installiere nur mariadb-client", flush=True)
        environment = os.environ.copy()
        environment["DEBIAN_FRONTEND"] = "noninteractive"
        environment["APT_LISTCHANGES_FRONTEND"] = "none"
        try:
            if not missing_packages:
                subprocess.run(
                    ["/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=180", "-q", "update"],
                    env=environment,
                    check=True,
                )
            # --no-remove: rather fail than let apt take anything away for it.
            subprocess.run(
                ["/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=180", "-y", "--no-install-recommends", "--no-remove",
                 "install", "mariadb-client"],
                env=environment,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            fail(f"Installation von mariadb-client fehlgeschlagen (apt-get Status {exc.returncode})")
    if mariadb_server and not mariadb_client_present():
        fail(f"lokaler MariaDB/MySQL-Server ({mariadb_server}) ohne mariadb/mysql und mariadb-dump/mysqldump; "
             "Client-Paket ohne Server installieren und Onboarding wiederholen")

    missing_commands = [command for command in packages_by_command if not command_exists(command)]
    toml_import = subprocess.run(
        ["/usr/bin/python3", "-c", "try:\n import tomllib\nexcept ModuleNotFoundError:\n import tomli"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if missing_commands or toml_import.returncode != 0:
        details = ", ".join(missing_commands) or "Python-TOML-Modul"
        fail("Abhängigkeitsprüfung nach Installation fehlgeschlagen: " + details)
    print("Backup-Abhängigkeiten geprüft: Debian/Ubuntu, bash, rsync, OpenSSH, tar und zstd sind bereit.", flush=True)


def read_root_crontab():
    """Return root's crontab, empty when there is none.

    Any other failure ends the setup: the crontab is replaced as a whole later,
    so taking an unreadable one as empty would delete every job of the host.
    """
    listing = subprocess.run(["crontab", "-l"], text=True, errors="surrogateescape", capture_output=True)
    if listing.returncode == 0:
        return listing.stdout
    message = (listing.stderr or "").strip()
    if listing.returncode == 1 and "no crontab" in message.lower():
        return ""
    fail(f"Crontab von root ist nicht lesbar und bleibt unverändert (Status {listing.returncode}): {message[:300]}")


def without_client_block(text, client_slug):
    """Remove the managed block of one client; "web" must not match "web2"."""
    for marker_name in ("RAVEN", "PULSEONE"):
        begin = re.escape(f"# BEGIN {marker_name} BACKUP {client_slug}")
        end = re.escape(f"# END {marker_name} BACKUP {client_slug}")
        text = re.sub(rf"^{begin}\n.*?^{end}$\n?", "", text, flags=re.S | re.M)
    return text


def retire_ssh_identity(key_path):
    """Move an existing key pair aside so a fresh one can be generated.

    The previous private key is kept root-only next to the new one until the
    portal has accepted the new public key. If registration fails, the source
    still holds the key the portal knows and an operator can restore it.
    """
    if not key_path.exists():
        return None
    key_stat = key_path.lstat()
    if key_path.is_symlink() or not stat.S_ISREG(key_stat.st_mode) or key_stat.st_uid != 0:
        fail(f"unsicherer privater SSH-Schlüssel: {key_path}")
    stamp = time.strftime("%Y%m%d%H%M%S")
    retired_path = key_path.with_name(f"{key_path.name}.replaced-{stamp}")
    os.replace(key_path, retired_path)
    os.chmod(retired_path, 0o600)
    public_path = key_path.with_name(key_path.name + ".pub")
    if public_path.exists() or public_path.is_symlink():
        public_path.unlink()
    print(
        f"Bestehende SSH-Identität {key_path.name} beiseitegelegt ({retired_path.name}); "
        "ein neuer Ed25519-Schlüssel wird erzeugt.",
        flush=True,
    )
    return retired_path


def ensure_ssh_identity(ssh_dir, client_slug, rotate=False):
    key_path = ssh_dir / f"raven_backup_{client_slug}"
    legacy_key_path = ssh_dir / f"pulseone_backup_{client_slug}"

    if key_path.is_symlink():
        fail(f"unsicherer privater SSH-Schlüssel: {key_path}")
    retired_path = None
    if rotate:
        retired_path = retire_ssh_identity(key_path)
        if retired_path is None and legacy_key_path.exists():
            # Rotation replaces the historical identity as well instead of adopting it.
            retired_path = retire_ssh_identity(legacy_key_path)
    if not key_path.exists():
        if legacy_key_path.is_symlink():
            fail(f"unsicherer historischer SSH-Schlüssel: {legacy_key_path}")
        if legacy_key_path.exists():
            legacy_stat = legacy_key_path.lstat()
            if not stat.S_ISREG(legacy_stat.st_mode) or legacy_stat.st_uid != 0:
                fail(f"unsicherer historischer SSH-Schlüssel: {legacy_key_path}")
            file_descriptor, temporary_name = tempfile.mkstemp(
                prefix=f".{key_path.name}.", dir=ssh_dir
            )
            try:
                os.fchmod(file_descriptor, 0o600)
                with os.fdopen(file_descriptor, "wb") as target, legacy_key_path.open("rb") as source:
                    shutil.copyfileobj(source, target)
                os.replace(temporary_name, key_path)
            finally:
                try:
                    pathlib.Path(temporary_name).unlink()
                except FileNotFoundError:
                    pass
            print(
                f"Historische SSH-Identität {legacy_key_path.name} als {key_path.name} übernommen.",
                flush=True,
            )
        else:
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)],
                check=True,
            )

    key_stat = key_path.lstat()
    if key_path.is_symlink() or not stat.S_ISREG(key_stat.st_mode) or key_stat.st_uid != 0:
        fail(f"unsicherer privater SSH-Schlüssel: {key_path}")
    os.chmod(key_path, 0o600)
    derived = subprocess.run(
        ["ssh-keygen", "-y", "-f", str(key_path)],
        text=True,
        capture_output=True,
        check=False,
    )
    public_parts = derived.stdout.strip().split()
    if derived.returncode != 0 or len(public_parts) < 2 or public_parts[0] != "ssh-ed25519":
        fail(f"privater SSH-Schlüssel ist ungültig oder kein Ed25519-Schlüssel: {key_path}")
    public_key = " ".join(public_parts[:2])
    if rotate:
        print(f"Neuer öffentlicher Schlüssel: {public_key}", flush=True)

    public_path = key_path.with_name(key_path.name + ".pub")
    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{public_path.name}.", dir=ssh_dir
    )
    try:
        os.fchmod(file_descriptor, 0o644)
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as handle:
            handle.write(public_key + "\n")
        os.replace(temporary_name, public_path)
    finally:
        try:
            pathlib.Path(temporary_name).unlink()
        except FileNotFoundError:
            pass
    return key_path, public_key, retired_path


if os.geteuid() != 0:
    fail("dieses Programm muss als root ausgefuehrt werden")

ensure_backup_dependencies()
if "--dependencies-only" in sys.argv:
    raise SystemExit(0)

# An unreadable crontab has to show before the one-time token is spent.
read_root_crontab()

ssh_dir = pathlib.Path("/root/.ssh")
ssh_dir.mkdir(mode=0o700, exist_ok=True)
rotate_ssh_key = bool(globals().get("ROTATE_SSH_KEY", False))
key_path, public_key, retired_key_path = ensure_ssh_identity(ssh_dir, CLIENT_SLUG, rotate=rotate_ssh_key)

payload = json.dumps(
    {
        "public_key": public_key,
        "source_hostname": socket.getfqdn(),
        "has_mariadb": local_mariadb_server() is not None,
    }
).encode("utf-8")
request = urllib.request.Request(
    PORTAL_URL + "/api/onboard/register",
    data=payload,
    method="POST",
    headers={"Authorization": f"Bearer {DEPLOYMENT_TOKEN}", "Content-Type": "application/json"},
)
try:
    with urllib.request.urlopen(request, timeout=30) as response:
        result = json.loads(response.read().decode("utf-8"))
except Exception as exc:
    if retired_key_path is not None:
        print(
            f"Der bisherige Schlüssel liegt weiterhin unter {retired_key_path}; "
            f"zum Zurückrollen nach {key_path} zurückbenennen.",
            flush=True,
        )
    fail(f"Registrierung beim Portal nicht moeglich: {exc}")

if retired_key_path is not None:
    # The portal replaced the authorized key, so the old private key is now useless.
    retired_key_path.unlink()
    print("Bisheriger privater SSH-Schlüssel entfernt; das Portal akzeptiert nur noch den neuen Schlüssel.", flush=True)

backup_path = pathlib.Path("/root/backup")
backup_path.write_bytes(base64.b64decode(result["backup_script_b64"]))
os.chmod(backup_path, 0o700)
config_path = pathlib.Path("/root/backup-job.toml")
config_path.write_bytes(base64.b64decode(result["backup_config_b64"]))
os.chmod(config_path, 0o600)

config_file = ssh_dir / "config"
existing = config_file.read_text(encoding="utf-8", errors="surrogateescape") if config_file.exists() else ""
begin = f"# BEGIN RAVEN BACKUP {CLIENT_SLUG}"
end = f"# END RAVEN BACKUP {CLIENT_SLUG}"
block = begin + "\n" + result["ssh_config"].rstrip() + "\n" + end
existing = without_client_block(existing, CLIENT_SLUG).rstrip()
config_file.write_text(
    (existing + "\n\n" + block + "\n").lstrip(), encoding="utf-8", errors="surrogateescape"
)
os.chmod(config_file, 0o600)

known_hosts = ssh_dir / "known_hosts"
known = known_hosts.read_text(encoding="utf-8", errors="surrogateescape") if known_hosts.exists() else ""
if result["known_hosts_line"] not in known.splitlines():
    with known_hosts.open("a", encoding="utf-8") as handle:
        handle.write(result["known_hosts_line"] + "\n")
os.chmod(known_hosts, 0o600)

cron_text = without_client_block(read_root_crontab(), CLIENT_SLUG).rstrip()
cron_begin = f"# BEGIN RAVEN BACKUP {CLIENT_SLUG}"
cron_end = f"# END RAVEN BACKUP {CLIENT_SLUG}"
# Remove only historical versions of this exact backup job. Other root cron jobs
# remain untouched. This also avoids a duplicate schedule when onboarding an
# already managed source server.
cron_lines = []
for cron_line in cron_text.splitlines():
    if "/root/backup" in cron_line and "backup-job.toml" in cron_line:
        continue
    cron_lines.append(cron_line)
cron_text = "\n".join(cron_lines).rstrip()
cron_block = cron_begin + "\n" + result["cron_line"] + "\n" + cron_end
subprocess.run(
    ["crontab", "-"], input=cron_text + "\n\n" + cron_block + "\n", text=True, errors="surrogateescape", check=True
)

subprocess.run(["/usr/bin/python3", str(backup_path), "--config", str(config_path), "--preflight-only"], check=True)
subprocess.run(["/usr/bin/python3", str(backup_path), "--config", str(config_path), "--check-status"], check=True)
print("Onboarding, Preflight und Portal-Heartbeat erfolgreich.")
if result.get("run_initial_backup"):
    print("Initiales Backup wird gestartet ...")
    subprocess.run(
        ["/usr/bin/python3", str(backup_path), "--config", str(config_path), "--force", "--wait"],
        check=True,
    )
    print("Initiales Backup erfolgreich.")
