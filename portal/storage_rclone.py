"""Storage adapters that leave the protocol to rclone: SFTP and S3.

An SFTP server that also runs rsync gets its folders by rsync, which picks up
an interrupted file where it stopped. rclone keeps doing everything else there
and takes over whenever rsync fails.

rclone speaks SFTP without needing a shell on the other side and S3 with
multipart uploads, and compares checksums wherever the target offers them. It
gets the connection through its environment, so no secret shows up in a command
line or lies in a file. Only the ssh below rsync needs its key as a file; it lies
in a private folder as long as the connection is open.

Another protocol rclone knows, such as WebDAV, is a subclass of RcloneAdapter
with its fields and the rclone options they translate to.
"""

from __future__ import annotations

import json
import logging
import os
import re
import secrets
import shlex
import subprocess
import tempfile
import time
from typing import Any, Iterator

import mirror as mirror_module

from storage import Field, StorageAdapter, StorageError, StorageStopped


LOG = logging.getLogger("backup-portal")

RCLONE = "/usr/bin/rclone"
RSYNC = "/usr/bin/rsync"
REMOTE = "raven"
NOT_FOUND_CODES = {3, 4}
LOG_TIME_RE = re.compile(r"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d ")
QUICK_TIMEOUT = 90
LISTING_TIMEOUT = 3600
TRANSFER_TIMEOUT = 24 * 3600
FLAGS = (
    "--retries=3", "--low-level-retries=5", "--contimeout=30s", "--timeout=5m", "--stats=0", "--log-level=NOTICE",
    # The portal runs on a small host; backups are few large files.
    "--transfers=2", "--checkers=4", "--buffer-size=4M",
)
STREAM_CHUNK = 1024 * 1024
BASE_ENVIRONMENT = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8", "RCLONE_CONFIG": "/dev/null"}
# What rclone reports of the connection, in words that say what to look at.
KNOWN_ERRORS = (
    ("unable to authenticate", "Anmeldung abgelehnt: Benutzer, Schlüssel oder Passwort passen nicht"),
    ("knownhosts: key mismatch", "Der Server zeigt einen anderen Hostschlüssel als den hinterlegten"),
    ("no such host", "Der Hostname ist nicht bekannt"),
    ("connection refused", "Der Server nimmt auf diesem Port keine Verbindung an"),
    ("i/o timeout", "Der Server antwortet nicht"),
    ("InvalidAccessKeyId", "Den Access Key kennt der Speicher nicht"),
    ("SignatureDoesNotMatch", "Der Secret Key passt nicht zum Access Key"),
    ("NoSuchBucket", "Den Bucket gibt es nicht"),
)
HOME_LINE_RE = re.compile(r'Relative path resolved to "(/[^"\n]*)"')
MISSING_RCLONE = "rclone ist auf dem Portalserver nicht installiert"

PATH_RE = re.compile(r"^/?[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.@-]{0,63}$")
BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
ENDPOINT_RE = re.compile(r"^https?://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?$")
REGION_RE = re.compile(r"^[a-z0-9-]{0,40}$")


def validated_path(value: str) -> str:
    path = value.rstrip("/")
    if not PATH_RE.fullmatch(path) or any(part in {".", ".."} for part in path.split("/")):
        raise ValueError(
            "Der Zielordner muss ein Ordner wie /srv/raven sein, aus Buchstaben, Ziffern, Punkt, _ und - "
            "und ohne Leerzeichen; / allein geht nicht"
        )
    return path


def obscured(password: str) -> str:
    """Bring a password into the form rclone expects; it is encoding, not protection."""
    try:
        process = subprocess.run(
            [RCLONE, "obscure", "-"], input=password, capture_output=True, text=True, timeout=30, check=False,
            env=BASE_ENVIRONMENT,
        )
    except FileNotFoundError as exc:
        raise StorageError(MISSING_RCLONE) from exc
    if process.returncode != 0 or not process.stdout.strip():
        raise StorageError("Das Passwort konnte nicht an rclone übergeben werden")
    return process.stdout.strip()


class RcloneAdapter(StorageAdapter):
    """Everything about rclone that does not depend on the protocol."""

    def __enter__(self) -> "RcloneAdapter":
        self.environment = {
            **BASE_ENVIRONMENT,
            **{f"RCLONE_CONFIG_{REMOTE.upper()}_{name}": value for name, value in self.options().items() if value},
        }
        return self

    def __exit__(self, *_details: object) -> None:
        self.environment = {}

    def options(self) -> dict[str, str]:
        """Return the options of the rclone remote, TYPE included."""
        raise NotImplementedError

    def base(self) -> str:
        """Return the folder everything lies in, as rclone names it."""
        raise NotImplementedError

    def remote(self, path: str) -> str:
        return f"{REMOTE}:" + "/".join(part for part in (self.base(), path) if part)

    def run(
        self, *arguments: str, timeout: int = QUICK_TIMEOUT, stdin: str | None = None, missing_ok: bool = False,
    ) -> str:
        code, text, detail = self.execute([*arguments, *FLAGS], timeout, stdin)
        if code == 0 or (missing_ok and code in NOT_FOUND_CODES):
            return text if code == 0 else ""
        raise self.failure(code, detail)

    def failure(self, code: int, detail: str) -> StorageError:
        """Turn what rclone wrote into the error of an operation."""
        # rclone starts each line with the time, which the inventory keeps itself.
        # The debug lines of a login hold the secrets.
        lines = [LOG_TIME_RE.sub("", line).strip() for line in detail.splitlines() if line.strip()]
        lines = [line for line in lines if not line.startswith("DEBUG")]
        last = lines[-1] if lines else f"rclone endete mit Status {code}"
        return StorageError(next((text for known, text in KNOWN_ERRORS if known in last), last)[:500])

    def execute(self, arguments: list[str], timeout: int, stdin: str | None = None) -> tuple[int, str, str]:
        """Run rclone with the connection of this target; return its status, its output and the end of its log."""
        return self.launch([RCLONE, *arguments], self.environment, timeout, stdin, MISSING_RCLONE)

    def launch(
        self, command: list[str], environment: dict[str, str], timeout: int, stdin: str | bytes | None, missing: str,
        limited: bool = True,
    ) -> tuple[int, str, str]:
        if self.bandwidth_mbytes and limited:
            # rclone and rsync happen to agree on this one.
            command = [*command, f"--bwlimit={int(self.bandwidth_mbytes)}M"]
        # Files instead of pipes: a listing can outgrow a pipe while nobody reads it.
        with tempfile.TemporaryFile() as source, tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
            source.write(stdin if isinstance(stdin, bytes) else (stdin or "").encode("utf-8"))
            source.seek(0)
            try:
                process = subprocess.Popen(
                    command, stdin=source, stdout=output, stderr=errors, env=environment, cwd="/",
                )
            except FileNotFoundError as exc:
                raise StorageError(missing) from exc
            try:
                code = self.wait(process, timeout)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
            output.seek(0)
            errors.seek(0)
            text = output.read().decode("utf-8", "replace")
            detail = errors.read()[-16000:].decode("utf-8", "replace")
        return code, text, detail

    def wait(self, process: Any, timeout: int) -> int:
        deadline = time.monotonic() + timeout
        while True:
            try:
                return process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
            if self.stop is not None and self.stop.is_set():
                raise StorageStopped("Das Portal wurde während der Übertragung beendet")
            if time.monotonic() > deadline:
                raise StorageError(f"Keine Antwort innerhalb von {timeout} Sekunden")

    def list_files(self, path: str = "") -> dict[str, int]:
        text = self.run(
            "lsjson", "--recursive", "--files-only", "--no-modtime", "--no-mimetype", self.remote(path),
            timeout=LISTING_TIMEOUT, missing_ok=True,
        )
        try:
            return {str(entry["Path"]): int(entry["Size"]) for entry in json.loads(text or "[]")}
        except (ValueError, KeyError, TypeError) as exc:
            raise StorageError("Die Auflistung des Ziels ist nicht lesbar") from exc

    def read_file(self, path: str) -> str:
        return self.run("cat", self.remote(path))

    def stream_file(self, path: str) -> Iterator[bytes]:
        with tempfile.TemporaryFile() as errors:
            try:
                process = subprocess.Popen(
                    [RCLONE, "cat", self.remote(path), *FLAGS], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=errors, env=self.environment, cwd="/",
                )
            except FileNotFoundError as exc:
                raise StorageError(MISSING_RCLONE) from exc
            try:
                while chunk := process.stdout.read(STREAM_CHUNK):
                    yield chunk
                    if self.stop is not None and self.stop.is_set():
                        raise StorageStopped("Das Portal wurde während der Übertragung beendet")
                if code := process.wait(QUICK_TIMEOUT):
                    errors.seek(0)
                    raise self.failure(code, errors.read()[-16000:].decode("utf-8", "replace"))
            finally:
                if process.poll() is None:
                    process.kill()
                process.stdout.close()
                process.wait()

    def write_file(self, path: str, content: str) -> None:
        self.run("rcat", self.remote(path), stdin=content)

    def upload_file(self, source: str, path: str) -> None:
        self.run("copyto", "--checksum", source, self.remote(path), timeout=TRANSFER_TIMEOUT)

    def upload_folder(self, source: str, path: str, exclude: str) -> None:
        self.run("copy", "--checksum", f"--exclude=/{exclude}", source, self.remote(path), timeout=TRANSFER_TIMEOUT)

    def download_folder(self, path: str, destination: str) -> None:
        self.run("copy", self.remote(path), destination, timeout=TRANSFER_TIMEOUT)

    def move_folder(self, source: str, destination: str) -> None:
        self.run("moveto", self.remote(source), self.remote(destination), timeout=TRANSFER_TIMEOUT)
        parent = source.rpartition("/")[0]
        if parent:
            try:
                # Only succeeds with the last folder in it.
                self.run("rmdir", self.remote(parent), missing_ok=True)
            except StorageStopped:
                raise
            except StorageError:
                pass

    def usage(self) -> int:
        told = self.run("size", "--json", self.remote(""), timeout=LISTING_TIMEOUT, missing_ok=True)
        try:
            return int(json.loads(told)["bytes"]) if told else 0
        except (ValueError, KeyError, TypeError) as exc:
            raise StorageError("Die Belegung des Ziels ist nicht lesbar") from exc

    def space(self) -> tuple[int, int] | None:
        # S3 knows no such thing, and a folder that does not exist yet has no disk.
        try:
            told = json.loads(self.run("about", "--json", self.remote("")))
            return int(told["total"]), int(told["free"])
        except StorageStopped:
            raise
        except (StorageError, ValueError, KeyError, TypeError):
            return None

    def delete_file(self, path: str) -> None:
        try:
            self.run("deletefile", self.remote(path), missing_ok=True)
        except StorageStopped:
            raise
        except StorageError:
            # rclone has no status of its own for a file that is not there, so the folder has to tell.
            folder, _, name = path.rpartition("/")
            if name in self.run("lsf", self.remote(folder), missing_ok=True).splitlines():
                raise

    def delete_folder(self, path: str) -> None:
        if not path.strip("/"):
            raise StorageError("Der Ordner des Ziels selbst wird nicht gelöscht")
        self.run("purge", self.remote(path), timeout=LISTING_TIMEOUT, missing_ok=True)


class SftpAdapter(RcloneAdapter):
    key = "sftp"
    title = "SFTP über SSH"
    help = "Jeder Server mit SSH-Zugang und SFTP. Eine Shell ist nicht nötig. Kann der Server rsync, überträgt RAVEN damit, sonst per SFTP; das erkennt es selbst. Der Ordner sollte nur diesem Konto offenstehen (chmod 700)."
    pinned = True
    fields = (
        Field("host", "Hostname", placeholder="storage.example.com"),
        Field("port", "SSH-Port", default="22"),
        Field("username", "Benutzer", placeholder="raven"),
        Field("path", "Zielordner", "Absolut oder relativ zum Home-Ordner des Benutzers", placeholder="/srv/raven-apps",
              detect="Home-Ordner ermitteln"),
        Field("login", "Anmeldung", default="key", choices=(("key", "Privater Schlüssel"), ("password", "Passwort"))),
        Field("private_key", "Privater SSH-Schlüssel", "OpenSSH-Format, ohne Passphrase", secret=True, required=False,
              multiline=True, placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"),
        Field("password", "Passwort", "Nur bei Anmeldung mit Passwort", secret=True, required=False),
    )

    @classmethod
    def validated(cls, values: dict[str, str]) -> dict[str, str]:
        host = values["host"].lower()
        if not mirror_module.HOST_PATTERN.fullmatch(host):
            raise ValueError("Hostname ist ungültig")
        if not values["port"].isascii() or not values["port"].isdigit() or not 1 <= int(values["port"]) <= 65535:
            raise ValueError("SSH-Port ist ungültig")
        if not USERNAME_RE.fullmatch(values["username"]):
            raise ValueError("Benutzername ist ungültig")
        result = {
            "host": host, "port": str(int(values["port"])), "username": values["username"],
            "path": validated_path(values["path"].removeprefix("~/")), "login": values["login"],
        }
        # Only the secret in use is kept.
        if values["login"] == "key":
            if not values["private_key"]:
                raise ValueError("Der private Schlüssel fehlt")
            result["private_key"] = mirror_module.normalized_private_key(values["private_key"])
        else:
            if not values["password"]:
                raise ValueError("Das Passwort fehlt")
            result["password"] = values["password"]
        return result

    @classmethod
    def address(cls, values: dict[str, str]) -> str:
        port = f":{values['port']}" if values["port"] != "22" else ""
        return f"{values['username']}@{values['host']}{port}:{values['path']}"

    @classmethod
    def pin_subject(cls, values: dict[str, str]) -> tuple[str, ...]:
        return values["host"], values["port"]

    @classmethod
    def fetch_pin(cls, values: dict[str, str]) -> str:
        process = subprocess.run(
            ["/usr/bin/ssh-keyscan", "-T", "15", "-p", values["port"], "-t", "ed25519,rsa,ecdsa", values["host"]],
            capture_output=True, text=True, errors="replace", timeout=45, check=False,
        )
        try:
            return mirror_module.normalized_host_key(process.stdout, values["host"], int(values["port"]))
        except ValueError as exc:
            place = f"{values['host']}:{values['port']}"
            reason = (
                f"Der Hostname {values['host']} ist nicht bekannt" if "not known" in process.stderr
                else f"Unter {place} antwortet kein SSH-Server" if not process.stdout.strip() else str(exc)
            )
            raise StorageError(reason) from exc

    def __enter__(self) -> "SftpAdapter":
        if not self.pin.strip():
            raise StorageError("Für dieses Ziel ist noch kein Hostschlüssel hinterlegt")
        self.known_hosts = tempfile.NamedTemporaryFile("w", prefix="raven-known-hosts-", encoding="utf-8")
        self.known_hosts.write(self.pin.strip() + "\n")
        self.known_hosts.flush()
        self.private: tempfile.TemporaryDirectory[str] | None = None
        # Unknown until the first folder is copied.
        self.rsync: bool | None = None
        try:
            super().__enter__()
        except BaseException:
            self.known_hosts.close()
            raise
        return self

    def __exit__(self, *details: object) -> None:
        super().__exit__(*details)
        self.known_hosts.close()
        if self.private:
            self.private.cleanup()

    def detect(self, key: str, current: str) -> tuple[str, str]:
        """Find out the home of the user. SFTP has no variable for it; rclone names it when it logs in."""
        code, _text, detail = self.execute(
            ["backend", "features", f"{REMOTE}:", "--contimeout=30s", "--log-level=DEBUG"], QUICK_TIMEOUT
        )
        if code != 0:
            raise self.failure(code, detail)
        found = HOME_LINE_RE.search(detail)
        if not found:
            raise StorageError("Der Server hat den Home-Ordner nicht genannt; bitte den Zielordner von Hand eintragen")
        home = found.group(1).rstrip("/")
        folder = current.strip().removeprefix("~").strip("/") if not current.strip().startswith("/") else ""
        if folder:
            return f"{home}/{folder}", f"Der Home-Ordner von {self.values['username']} ist {home or '/'}"
        return home or "/", (
            f"Das ist der Home-Ordner von {self.values['username']}. "
            + (f"Ein eigener Unterordner ist übersichtlicher, etwa {home}/raven-apps" if home
               else "Bitte einen Unterordner anhängen, etwa /raven-apps")
        )

    def options(self) -> dict[str, str]:
        login = (
            {"KEY_PEM": self.values["private_key"].strip().replace("\n", "\\n")} if self.values["login"] == "key"
            else {"PASS": obscured(self.values["password"])}
        )
        return {
            "TYPE": "sftp", "HOST": self.values["host"], "PORT": self.values["port"], "USER": self.values["username"],
            "KNOWN_HOSTS_FILE": self.known_hosts.name, **login,
            # Some servers refuse it, and the time of a copy says nothing here.
            "SET_MODTIME": "false",
        }

    def base(self) -> str:
        return self.values["path"]

    # rsync

    def ssh(self) -> tuple[str, dict[str, str]]:
        """Return the ssh command rsync has to use and the environment it needs."""
        if self.private is None:
            self.private = tempfile.TemporaryDirectory(prefix="raven-rsync-")
            by_key = self.values["login"] == "key"
            name, mode, content = (
                ("key", 0o600, self.values["private_key"].strip() + "\n") if by_key
                # ssh takes a password from a program only.
                else ("password", 0o700, '#!/bin/sh\nprintf "%s\\n" "$RAVEN_STORAGE_PASSWORD"\n')
            )
            with open(
                os.open(f"{self.private.name}/{name}", os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "w", encoding="utf-8"
            ) as file:
                file.write(content)
        folder = self.private.name
        program, *options = mirror_module.ssh_transport(f"{folder}/key", self.known_hosts.name, int(self.values["port"]))
        environment = dict(BASE_ENVIRONMENT)
        # The first value of an option counts for ssh.
        first = ["-F", "none", "-l", self.values["username"]]
        if self.values["login"] == "password":
            first += ["-o", "BatchMode=no", "-o", "PubkeyAuthentication=no", "-o", "NumberOfPasswordPrompts=1",
                      "-o", "PreferredAuthentications=password,keyboard-interactive"]
            environment.update(
                SSH_ASKPASS=f"{folder}/password", SSH_ASKPASS_REQUIRE="force",
                RAVEN_STORAGE_PASSWORD=self.values["password"],
            )
        return shlex.join([program, *first, *options]), environment

    def place(self, path: str) -> str:
        folder = f"{self.base()}/{path}".rstrip("/")
        # A relative folder must not pass for an option.
        return f"{self.values['host']}:{folder if folder.startswith('/') else './' + folder}/"

    def run_rsync(self, *arguments: str, timeout: int = TRANSFER_TIMEOUT) -> str:
        shell, environment = self.ssh()
        code, text, detail = self.launch(
            [RSYNC, "--recursive", "--timeout=300", "-e", shell, *arguments], environment, timeout, None,
            "rsync ist auf dem Portalserver nicht installiert",
        )
        if code != 0:
            lines = [line.strip() for line in detail.splitlines() if line.strip()]
            raise StorageError((lines[0] if lines else f"rsync endete mit Status {code}")[:500])
        return text

    def shell(self, command: str, stdin: str | bytes | None = None, timeout: int = QUICK_TIMEOUT) -> str:
        """Run a command on the server and return its output; a server without a shell refuses."""
        shell, environment = self.ssh()
        code, text, detail = self.launch(
            [*shlex.split(shell), self.values["host"], command], environment, timeout, stdin,
            "ssh ist auf dem Portalserver nicht installiert", limited=False,
        )
        if code != 0:
            lines = [line.strip() for line in detail.splitlines() if line.strip()]
            raise StorageError((lines[-1] if lines else f"Der Befehl endete am Ziel mit Status {code}")[:500])
        return text

    def usage(self) -> int:
        """Let the server count. It does so in seconds and counts hard links once, which SFTP cannot."""
        folder = self.place("").partition(":")[2]
        try:
            return mirror_module.parse_used_space(
                self.shell(f"du -s -B1 -- {shlex.quote(folder)}", timeout=LISTING_TIMEOUT))
        except StorageStopped:
            raise
        except (StorageError, ValueError):
            pass
        # No shell, no du or no folder yet.
        return super().usage()

    def can_rsync(self) -> bool:
        """Find out once per connection whether the server runs rsync and sees the same folder with it.

        A server may show SFTP another root than its shell. So rsync has to find
        what was written by SFTP; nothing may end up in some other place.
        """
        if self.rsync is None:
            self.rsync = False
            folder = f"raven-test-{secrets.token_hex(8)}"
            try:
                self.write_file(f"{folder}/rsync", "rsync")
                try:
                    listing = self.run_rsync("--list-only", self.place(folder), timeout=QUICK_TIMEOUT)
                    self.rsync = any(line.endswith(" rsync") for line in listing.splitlines())
                finally:
                    self.delete_folder(folder)
            except StorageStopped:
                raise
            except StorageError as exc:
                LOG.info("%s überträgt per SFTP, rsync geht nicht: %s", self.values["host"], exc)
        return self.rsync

    def transfer_method(self) -> str:
        return "rsync" if self.can_rsync() else "SFTP"

    def copied_by_rsync(self, *arguments: str) -> bool:
        """Copy with rsync if the server can; False leaves the work to SFTP."""
        if not self.can_rsync():
            return False
        try:
            # In place: an interrupted file goes on where it stopped and leaves no second one behind.
            self.run_rsync("--times", "--omit-dir-times", "--inplace", *arguments)
        except StorageStopped:
            raise
        except StorageError as exc:
            LOG.warning("rsync mit %s abgebrochen, weiter per SFTP: %s", self.values["host"], exc)
            self.rsync = False
        return self.rsync

    def upload_folder(self, source: str, path: str, exclude: str) -> None:
        if self.can_rsync():
            # rsync creates the last folder of a path only.
            self.run("mkdir", self.remote(path))
        if not self.copied_by_rsync(
            f"--exclude=/{exclude}", "--perms", "--chmod=D700,F600", source.rstrip("/") + "/", self.place(path)
        ):
            super().upload_folder(source, path, exclude)

    def download_folder(self, path: str, destination: str) -> None:
        if not self.copied_by_rsync(self.place(path), destination.rstrip("/") + "/"):
            super().download_folder(path, destination)


class S3Adapter(RcloneAdapter):
    key = "s3"
    title = "S3-Bucket"
    help = "AWS S3 und alles, was dieselbe Schnittstelle spricht, etwa Hetzner, Contabo, Wasabi, Backblaze oder MinIO. Der Bucket muss bereits bestehen."
    fields = (
        Field("endpoint", "Endpunkt", "Leer für AWS", required=False, placeholder="https://fsn1.your-objectstorage.com"),
        Field("region", "Region", "Bei AWS nötig, sonst meist leer", required=False, placeholder="eu-central-1"),
        Field("bucket", "Bucket", placeholder="raven-apps"),
        Field("path", "Ordner im Bucket", "Leer für die oberste Ebene", required=False, placeholder="raven"),
        Field("access_key_id", "Access Key"),
        Field("secret_access_key", "Secret Key", secret=True),
    )

    @classmethod
    def validated(cls, values: dict[str, str]) -> dict[str, str]:
        endpoint, region = values["endpoint"].rstrip("/"), values["region"].lower()
        path = values["path"].strip("/")
        if endpoint and not ENDPOINT_RE.fullmatch(endpoint):
            raise ValueError("Der Endpunkt muss eine Adresse wie https://s3.example.com sein; leer steht für AWS")
        if not REGION_RE.fullmatch(region) or (not endpoint and not region):
            raise ValueError("Region fehlt oder ist ungültig")
        if not BUCKET_RE.fullmatch(values["bucket"]):
            raise ValueError("Der Name des Buckets ist ungültig")
        return {
            "endpoint": endpoint, "region": region, "bucket": values["bucket"],
            "path": validated_path(path) if path else "",
            "access_key_id": values["access_key_id"], "secret_access_key": values["secret_access_key"],
        }

    @classmethod
    def address(cls, values: dict[str, str]) -> str:
        place = "/".join(part for part in (values["bucket"], values["path"]) if part)
        return f"s3://{place}" + (f" ({values['endpoint']})" if values["endpoint"] else "")

    def options(self) -> dict[str, str]:
        return {
            "TYPE": "s3", "PROVIDER": "Other" if self.values["endpoint"] else "AWS",
            "ACCESS_KEY_ID": self.values["access_key_id"], "SECRET_ACCESS_KEY": self.values["secret_access_key"],
            "ENDPOINT": self.values["endpoint"], "REGION": self.values["region"],
            # A key limited to its bucket may neither ask for it nor create it.
            "NO_CHECK_BUCKET": "true", "CHUNK_SIZE": "16M",
        }

    def base(self) -> str:
        return "/".join(part for part in (self.values["bucket"], self.values["path"]) if part)
