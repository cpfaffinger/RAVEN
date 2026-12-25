"""SQLite databases and Docker volumes, end to end with the real tar, zstd, rsync and SQLite.

Only SSH is replaced: the command for the target runs in a local shell, so the
target is a folder and every pipeline is the one a host runs.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock


for module_name in ("fcntl", "pwd"):
    try:
        __import__(module_name)
    except ModuleNotFoundError:  # pragma: no cover - Windows test runner compatibility
        sys.modules[module_name] = types.ModuleType(module_name)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backupscript"))

import backup_job  # noqa: E402


POSIX_TOOLS = all(Path(tool).exists() for tool in ("/usr/bin/bash", "/usr/bin/tar", "/usr/bin/zstd"))


def make_database(path, rows=3, wal=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path)) as connection:
        if wal:
            connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("CREATE TABLE entry(value TEXT)")
        connection.executemany("INSERT INTO entry VALUES(?)", [(f"value {number}",) for number in range(rows)])
        connection.commit()
    return path


def rows_of(path):
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("PRAGMA quick_check").fetchone() == ("ok",)
        return connection.execute("SELECT count(*) FROM entry").fetchone()[0]


def damage(path):
    """Overwrite everything behind the header, which stays readable."""
    size = path.stat().st_size
    with open(path, "r+b") as handle:
        handle.seek(100)
        handle.write(b"\xa5" * (size - 100))
    return path


@unittest.skipUnless(POSIX_TOOLS, "bash, tar and zstd are required")
class LocalTargetTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.source = self.root / "etc"
        self.source.mkdir()
        self.run_dir = self.root / "target" / "20261221020103980"
        self.run_dir.mkdir(parents=True)
        self.work = self.root / "state"
        self.cfg = {
            "backup": {
                "ssh_target": "target", "stream_attempts": 1, "rsync_attempts": 1,
                "sqlite_enabled": True, "docker_volumes_enabled": True,
                "state_path": str(self.work / "agent.json"), "exclude_patterns": [],
            },
            "backup_paths": [{"source_path": str(self.source), "target_name": "etc", "mode": "tar"}],
        }
        self.start(mock.patch.object(backup_job, "ssh_command", lambda _cfg, command: ["/usr/bin/bash", "-c", command]))
        self.start(mock.patch.dict(backup_job.RUN_CONTENT_HASHES, clear=True))

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def roots(self, volumes=()):
        return backup_job.sqlite_roots(self.cfg, [], list(volumes))

    def dump_all(self, volumes=()):
        return backup_job.backup_sqlite(self.cfg, str(self.run_dir), self.roots(volumes))

    def archive_files(self, replaced):
        backup_job.backup_filesystems(self.cfg, str(self.root / "target"), str(self.run_dir), None, [], replaced)
        return self.names(self.run_dir / "filesystem" / "etc.tar.zst")

    @staticmethod
    def names(archive):
        listing = subprocess.run(
            ["/usr/bin/tar", "--quoting-style=literal", "-I", "zstd", "-tf", str(archive)],
            capture_output=True, text=True, check=True,
        )
        return {name for name in listing.stdout.splitlines() if not name.endswith("/")}

    def restore(self, kind, *args, target, **environment):
        return subprocess.run(
            ["sh", str(self.run_dir / kind / "restore.sh"), *args], capture_output=True, text=True,
            env={"PATH": os.environ["PATH"], "ZIEL": str(target), **environment},
        )


class DiscoveryTests(LocalTargetTestCase):
    def find(self, *patterns, skipped=()):
        below, anywhere, _ = backup_job.exclusions_for_source(str(self.source), list(patterns))
        found = backup_job.find_sqlite_files(str(self.source), [str(path) for path in skipped], below, anywhere)
        return [Path(path).relative_to(self.source).as_posix() for path in found]

    def test_the_header_decides_not_the_name(self):
        make_database(self.source / "app" / "no-suffix")
        make_database(self.source / "app" / "kuma.db.bak-20261124")
        (self.source / "app" / "notes.db").write_text("SQLite is not in here")
        (self.source / "app" / "link.db").symlink_to(self.source / "app" / "no-suffix")
        self.assertEqual(self.find(), ["app/kuma.db.bak-20261124", "app/no-suffix"])

    def test_an_empty_file_is_neither_a_database_nor_an_error(self):
        (self.source / "vision.db").touch()
        self.assertEqual(self.find(), [])
        report = self.dump_all()
        self.assertEqual((report["database_count"], report["failed"]), (0, []))
        self.assertEqual(self.archive_files([]), {"etc/vision.db"})

    def test_exclusions_and_dumped_data_directories_are_not_searched(self):
        for name in ("keep/a.db", "cache/b.db", "app/data/c.db", "pg/d.db", "keep/e.tmp"):
            make_database(self.source / name)
        self.assertEqual(
            self.find("cache", f"{self.source}/app/data", "*.tmp", skipped=[self.source / "pg"]), ["keep/a.db"]
        )


class DumpTests(LocalTargetTestCase):
    def test_a_wal_database_is_consistent_while_it_is_written(self):
        path = make_database(self.source / "kuma.db", rows=0, wal=True)
        stop, started = threading.Event(), threading.Event()

        def write():
            with closing(sqlite3.connect(path, timeout=10)) as connection:
                while not stop.is_set():
                    with connection:  # always two rows in one transaction
                        connection.execute("INSERT INTO entry VALUES('left')")
                        connection.execute("INSERT INTO entry VALUES('right')")
                    started.set()

        writer = threading.Thread(target=write)
        writer.start()
        try:
            self.assertTrue(started.wait(10))
            self.assertTrue(Path(f"{path}-wal").exists())
            report = self.dump_all()
        finally:
            stop.set()
            writer.join()
        self.assertEqual(report["failed"], [])
        result = self.restore("sqlite", target=self.root / "probe")
        self.assertEqual(result.returncode, 0, result.stderr)
        count = rows_of(Path(f"{self.root}/probe{path}"))
        self.assertGreater(count, 0)
        self.assertEqual(count % 2, 0)

    def test_rows_that_are_only_in_the_wal_are_part_of_the_dump(self):
        path = make_database(self.source / "data.db", rows=0, wal=True)
        with closing(sqlite3.connect(path)) as connection:
            connection.execute("PRAGMA wal_autocheckpoint=0")
            connection.execute("INSERT INTO entry VALUES('only in the wal')")
            connection.commit()
            target = self.root / "copy.db"
            backup_job.dump_sqlite(str(path), str(target))
        self.assertEqual(rows_of(target), 1)

    def test_a_damaged_database_is_reported_and_its_raw_copy_stays(self):
        good = make_database(self.source / "good.db")
        bad = damage(make_database(self.source / "bad.db", rows=2000))
        with self.assertLogs(backup_job.LOG, "WARNING") as logs:
            report = self.dump_all()
        self.assertEqual([item["instance"] for item in report["failed"]], [str(bad)])
        self.assertTrue(report["failed"][0]["reason"])
        self.assertIn(str(bad), logs.output[0])
        self.assertEqual(list(report["files"]), [str(good)])
        self.assertFalse((self.run_dir / f"sqlite{bad}.zst").exists())
        self.assertEqual(self.archive_files(backup_job.sqlite_live_files(report)), {"etc/bad.db"})

    def test_damage_that_only_quick_check_sees_is_reported(self):
        # The pages copy without an error; the header claims free pages that do not exist.
        path = make_database(self.source / "freelist.db")
        with open(path, "r+b") as handle:
            handle.seek(36)
            handle.write((9).to_bytes(4, "big"))
        with self.assertLogs(backup_job.LOG, "WARNING"):
            report = self.dump_all()
        self.assertEqual(report["files"], {})
        self.assertIn("quick_check meldet", report["failed"][0]["reason"])

    def test_a_locked_database_ends_after_the_deadline(self):
        path = make_database(self.source / "locked.db")
        self.start(mock.patch.object(backup_job, "SQLITE_LOCK_DEADLINE_SECONDS", 0))
        self.start(mock.patch.object(backup_job, "SQLITE_BUSY_TIMEOUT_SECONDS", 0.05))
        with closing(sqlite3.connect(path, isolation_level=None)) as holder:
            holder.execute("BEGIN EXCLUSIVE")
            with self.assertLogs(backup_job.LOG, "WARNING"):
                report = self.dump_all()
        self.assertIn("gesperrt", report["failed"][0]["reason"])

    def test_too_little_space_is_a_reason_and_not_a_crash(self):
        make_database(self.source / "big.db")
        usage = types.SimpleNamespace(free=1024)
        self.start(mock.patch.object(backup_job.shutil, "disk_usage", return_value=usage))
        with self.assertLogs(backup_job.LOG, "WARNING"):
            report = self.dump_all()
        self.assertIn("zu wenig Platz", report["failed"][0]["reason"])

    def test_nothing_is_left_in_the_work_directory(self):
        make_database(self.source / "good.db", wal=True)
        damage(make_database(self.source / "bad.db", rows=2000))
        stale = self.work / f"{backup_job.SQLITE_WORK_PREFIX}killed"
        stale.mkdir(parents=True)
        with self.assertLogs(backup_job.LOG, "WARNING"):
            self.dump_all()
        self.assertEqual(list(self.work.iterdir()), [])

    def test_a_disabled_policy_searches_nothing(self):
        make_database(self.source / "good.db")
        self.cfg["backup"].pop("sqlite_enabled")
        self.assertEqual(self.roots(), [])
        report = self.dump_all()
        self.assertEqual((report["enabled"], report["files"]), (False, {}))


class ArchiveTests(LocalTargetTestCase):
    ODD_NAMES = ("plain.db", "od[d] n*me?.db", "back\\slash.db", "ümlaut.db")

    def tree(self):
        for name in self.ODD_NAMES:
            path = make_database(self.source / "app" / name)
            for suffix in backup_job.SQLITE_SIDE_FILES:
                Path(f"{path}{suffix}").touch()
        (self.source / "app" / "plain.db-walnut").write_text("no side file")
        (self.source / "app" / "odd name.db").write_text("must not match a wildcard")

    KEPT = {"app/plain.db-walnut", "app/odd name.db"}

    def live_files(self):
        return backup_job.sqlite_live_files({"files": {str(self.source / "app" / name): {} for name in self.ODD_NAMES}})

    def test_tar_leaves_out_exactly_the_dumped_files(self):
        self.tree()
        self.assertEqual(self.archive_files(self.live_files()), {f"etc/{name}" for name in self.KEPT})

    @unittest.skipUnless(shutil.which("rsync"), "rsync is required")
    def test_rsync_leaves_out_the_same_files_and_drops_them_from_the_mirror(self):
        self.tree()
        mirror = self.root / "mirror"
        with mock.patch.object(backup_job, "run", side_effect=lambda args, **_kwargs: subprocess.run(
            [arg for arg in args[:-2] if arg not in ("-e", "--rsync-path=/usr/bin/rsync --fake-super")
             and "BatchMode" not in arg] + [args[-2], str(mirror) + "/"], check=True, capture_output=True,
        )):
            backup_job.rsync_source(self.cfg, str(self.source), "/ignored", None, 1)
            self.assertTrue((mirror / "app" / "plain.db").exists())
            backup_job.rsync_source(self.cfg, str(self.source), "/ignored", None, 1, replaced=self.live_files())
        self.assertEqual({path.relative_to(mirror).as_posix() for path in mirror.rglob("*") if path.is_file()}, self.KEPT)

    def test_a_file_that_changes_is_a_warning_and_the_archive_is_kept(self):
        growing = self.source / "log"
        with open(growing, "wb") as handle:
            handle.truncate(300_000_000)
        stop = threading.Event()

        def grow():
            with open(growing, "ab", buffering=0) as handle:
                while not stop.is_set():
                    handle.write(b"x" * 512)

        writer = threading.Thread(target=grow)
        writer.start()
        try:
            with self.assertLogs(backup_job.LOG, "WARNING") as logs:
                names = self.archive_files([])
        finally:
            stop.set()
            writer.join()
        self.assertEqual(names, {"etc/log"})
        self.assertIn("file changed as we read it", logs.output[0])
        self.assertIn("producer exit 1 toleriert", logs.output[0])

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads every file")
    def test_an_unreadable_file_fails_the_archive(self):
        (self.source / "secret").write_text("x")
        (self.source / "secret").chmod(0)
        with self.assertLogs(backup_job.LOG, "WARNING"), self.assertRaisesRegex(RuntimeError, "Status 2"):
            self.archive_files([])
        self.assertFalse((self.run_dir / "filesystem" / "etc.tar.zst").exists())

    def test_an_archive_that_does_not_read_back_is_not_published(self):
        (self.source / "hosts").write_text("x")
        self.start(mock.patch.object(backup_job, "zstd_compress_command", return_value="head -c 200"))
        with self.assertLogs(backup_job.LOG, "WARNING"), self.assertRaises(RuntimeError):
            self.archive_files([])
        self.assertEqual(list((self.run_dir / "filesystem").iterdir()), [])


class SqliteRestoreTests(LocalTargetTestCase):
    def setUp(self):
        super().setUp()
        self.path = make_database(self.source / "it's" / "a b.db", rows=7)
        self.path.chmod(0o640)
        self.other = make_database(self.source / "other.db")
        self.dump_all()
        self.probe = self.root / "probe"
        self.copy = Path(f"{self.probe}{self.path}")

    def test_all_databases_come_back_with_their_mode(self):
        result = self.restore("sqlite", target=self.probe)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(rows_of(self.copy), 7)
        self.assertEqual(self.copy.stat().st_mode & 0o7777, 0o640)
        self.assertEqual(self.copy.stat().st_uid, self.path.stat().st_uid)
        self.assertTrue(Path(f"{self.probe}{self.other}").exists())

    def test_one_database_can_be_named(self):
        self.assertEqual(self.restore("sqlite", str(self.path), target=self.probe).returncode, 0)
        self.assertFalse(Path(f"{self.probe}{self.other}").exists())
        self.assertEqual(self.restore("sqlite", "/etc/unknown.db", target=self.probe).returncode, 2)

    def test_nothing_that_exists_is_replaced(self):
        for suffix in ("", "-wal"):
            with self.subTest(suffix or "database"):
                shutil.rmtree(self.probe, ignore_errors=True)
                self.copy.parent.mkdir(parents=True)
                Path(f"{self.copy}{suffix}").write_text("live")
                result = self.restore("sqlite", str(self.path), target=self.probe)
                self.assertEqual(result.returncode, 1)
                self.assertIn("wird nicht ersetzt", result.stderr)
                self.assertEqual([item.read_text() for item in self.copy.parent.iterdir()], ["live"])

    def test_without_a_target_and_with_a_damaged_dump_it_refuses(self):
        self.assertNotEqual(self.restore("sqlite", target="").returncode, 0)
        Path(f"{self.run_dir}/sqlite{self.path}.zst").write_bytes(b"damaged")
        result = self.restore("sqlite", str(self.path), target=self.probe)
        self.assertIn("Pruefsumme falsch", result.stderr)
        self.assertFalse(self.copy.exists())


class VolumeTestCase(LocalTargetTestCase):
    def setUp(self):
        super().setUp()
        self.volumes = {}
        self.docker_answers = True
        self.volume_root = self.root / "volumes"
        self.real_run = backup_job.run
        self.start(mock.patch.object(backup_job, "run", self.run_command))
        self.start(mock.patch.object(backup_job, "DOCKER_VOLUME_ROOT", self.volume_root))
        real_exists = Path.exists
        self.docker_installed = True
        self.start(mock.patch.object(
            Path, "exists",
            lambda path, **kwargs: self.docker_installed if str(path) == "/usr/bin/docker" else real_exists(path, **kwargs),
        ))

    def run_command(self, args, **kwargs):
        if args[0] != "/usr/bin/docker":
            return self.real_run(args, **kwargs)
        self.assertTrue(self.docker_installed, "docker was called on a host without it")
        if not self.docker_answers:
            return subprocess.CompletedProcess(args, 1, "", "Cannot connect to the Docker daemon")
        if args[1:3] == ["volume", "ls"]:
            return subprocess.CompletedProcess(args, 0, "\n".join(self.volumes), "")
        if args[1:3] == ["volume", "inspect"]:
            return subprocess.CompletedProcess(args, 0, json.dumps([self.volumes[args[3]]]), "")
        if args[1] == "ps":
            return subprocess.CompletedProcess(args, 0, "app\t/etc/app,app_data\nold\tapp_data\n", "")
        raise AssertionError(args)

    def volume(self, name, *files, driver="local", options=None, labels=None):
        data = self.volume_root / name / "_data"
        data.mkdir(parents=True)
        for file in files:
            (data / file).parent.mkdir(parents=True, exist_ok=True)
            (data / file).write_text(file)
        self.volumes[name] = {
            "Name": name, "Driver": driver, "Mountpoint": str(data), "Options": options, "Labels": labels,
        }
        return data

    def plan(self, *data_directories):
        return backup_job.plan_docker_volumes(self.cfg, [str(path) for path in data_directories])

    def statuses(self, *data_directories):
        return {item["name"]: item["status"] for item in self.plan(*data_directories)}


class VolumePlanTests(VolumeTestCase):
    def test_every_volume_is_saved_unless_there_is_a_reason(self):
        self.volume("app_data", "x")
        self.volume("just-created", "x")
        self.volume("a" * 64)
        plan = {item["name"]: item for item in self.plan()}
        self.assertEqual(
            {name: item["status"] for name, item in plan.items()},
            {"app_data": "save", "just-created": "save", "a" * 64: "empty"},
        )
        self.assertEqual(plan["app_data"]["containers"], ["app", "old"])
        self.assertGreater(plan["app_data"]["logical_bytes"], 0)

    def test_the_policy_excludes_a_volume_by_path_wildcard_or_name(self):
        for name in ("vision_models", "vision_data", "shop_cache"):
            self.volume(name, "x")
        for pattern, left in (
            (f"{self.volume_root}/vision_models", {"vision_data", "shop_cache"}),
            (f"{self.volume_root}/vision_*", {"shop_cache"}),
            ("*_cache", {"vision_models", "vision_data"}),
            (f"{self.volume_root}/vision_data/_data/sub", {"vision_models", "vision_data", "shop_cache"}),
        ):
            with self.subTest(pattern):
                self.cfg["backup"]["exclude_patterns"] = [pattern]
                self.assertEqual({name for name, status in self.statuses().items() if status == "save"}, left)

    def test_a_dumped_database_volume_is_not_saved_again(self):
        whole = self.volume("db-data", "PG_VERSION", "base/1")
        nested = self.volume("db18-data", "18/docker/PG_VERSION")
        mixed = self.volume("mixed", "pg/PG_VERSION", "uploads/a.jpg")
        directories = (whole, nested / "18" / "docker", mixed / "pg")
        self.assertEqual(self.statuses(*directories), {"db-data": "covered", "db18-data": "covered", "mixed": "save"})
        # Without a dump, for example because the server refused the login, the files are all there is.
        self.assertEqual(set(self.statuses().values()), {"save"})
        report = backup_job.backup_docker_volumes(self.cfg, str(self.run_dir), self.plan(*directories), [])
        self.assertEqual(report["volume_count"], 1)
        self.assertEqual(self.names(self.run_dir / "volumes" / "mixed.tar.zst"), {"_data/uploads/a.jpg"})

    def test_a_volume_below_a_backup_path_is_already_in_its_archive(self):
        self.volume("app_data", "x")
        self.volume("bound", options={"type": "none", "o": "bind", "device": str(self.source / "app")})
        self.cfg["backup_paths"].append({"source_path": str(self.volume_root), "target_name": "v", "mode": "tar"})
        self.assertEqual(self.statuses(), {"app_data": "covered", "bound": "covered"})

    def test_what_cannot_be_read_is_reported(self):
        self.volume("cloud", "x", driver="rexray")
        self.volume("nfs", options={"type": "nfs", "device": ":/export"})
        shutil.rmtree(self.volume("gone").parent)
        with self.assertLogs(backup_job.LOG, "WARNING"):
            report = backup_job.backup_docker_volumes(self.cfg, str(self.run_dir), self.plan(), [])
        reasons = {item["instance"]: item["reason"] for item in report["failed"]}
        self.assertIn("rexray", reasons["cloud"])
        self.assertIn(":/export", reasons["nfs"])
        self.assertIn("Verzeichnis fehlt", reasons["gone"])

    def test_a_volume_removed_while_it_is_looked_at_does_not_end_the_plan(self):
        self.volume("going", "x")
        self.volume("staying", "x")
        real_listdir = os.listdir

        def listdir(path):
            if "going" in str(path):
                shutil.rmtree(self.volume_root / "going", ignore_errors=True)
            return real_listdir(path)

        with mock.patch.object(backup_job.os, "listdir", listdir):
            self.assertEqual(self.statuses(), {"going": "failed", "staying": "save"})

    def test_a_host_without_docker_has_nothing_to_save(self):
        self.docker_installed = False
        self.assertEqual(self.plan(), [])
        report = backup_job.backup_docker_volumes(self.cfg, str(self.run_dir), [], [])
        self.assertEqual((report["volume_count"], report["failed"]), (0, []))
        self.assertFalse((self.run_dir / "volumes").exists())

    def test_a_silent_docker_is_reported_only_if_there_are_volumes(self):
        self.docker_answers = False
        self.assertEqual(self.plan(), [])
        self.volume("app_data", "x")
        plan = self.plan()
        self.assertEqual(plan[0]["status"], "failed")
        self.assertIn("Cannot connect", plan[0]["reason"])


class VolumeBackupTests(VolumeTestCase):
    def save(self):
        plan = self.plan()
        sqlite_report = self.dump_all(plan)
        self.sqlite_report = sqlite_report
        return backup_job.backup_docker_volumes(
            self.cfg, str(self.run_dir), plan, backup_job.sqlite_live_files(sqlite_report)
        )

    def test_backup_and_restore_keep_content_modes_and_the_database(self):
        data = self.volume("app_data", "keys/key.xml", "vision.db", labels={"com.docker.compose.volume": "data"})
        (data / "vision.db").write_bytes(b"")
        (data / "keys" / "key.xml").chmod(0o600)
        data.chmod(0o750)
        make_database(data / "vision_dev.db", rows=5, wal=True)
        report = self.save()
        self.assertEqual(report["failed"], [])
        entry = report["volumes"]["app_data"]
        self.assertEqual(entry["sqlite"], [str(data / "vision_dev.db")])
        self.assertEqual(self.names(self.run_dir / "volumes" / "app_data.tar.zst"), {"_data/keys/key.xml", "_data/vision.db"})
        self.assertTrue((self.run_dir / "volumes" / "app_data.tar.zst.index.zst").exists())

        probe = self.root / "probe"
        result = self.restore("volumes", target=probe)
        self.assertEqual(result.returncode, 0, result.stderr)
        restored = probe / "app_data" / "_data"
        self.assertEqual(restored.stat().st_mode & 0o7777, 0o750)
        self.assertEqual((restored / "keys" / "key.xml").stat().st_mode & 0o7777, 0o600)
        self.assertEqual((restored / "keys" / "key.xml").read_text(), "keys/key.xml")
        self.assertIn("Nicht leer", self.restore("volumes", target=probe).stderr)
        self.assertEqual(self.restore("sqlite", target=probe).returncode, 0)
        self.assertEqual(rows_of(Path(f"{probe}{data / 'vision_dev.db'}")), 5)

    def test_restore_into_docker_creates_the_volume_with_its_labels(self):
        self.volume("app_data", "a", labels={"com.docker.compose.volume": "my data"})
        self.save()
        tools, new = self.root / "tools", self.root / "new" / "_data"
        tools.mkdir()
        log = self.root / "docker.log"
        (tools / "docker").write_text(
            "#!/bin/sh\n"
            f'printf "%s|" "$@" >> {log}; echo >> {log}\n'
            f'case "$1 $2" in "ps -q") [ -z "$IN_USE" ] || echo 1 ;; "volume create") mkdir -p {new} ;;\n'
            f'"volume inspect") [ -d {new} ] || exit 1; echo {new} ;; esac\n'
        )
        (tools / "docker").chmod(0o755)
        path = f"{tools}:{os.environ['PATH']}"
        busy = self.restore("volumes", "app_data", target="docker", PATH=path, IN_USE="1")
        self.assertIn("zuerst anhalten", busy.stderr)
        result = self.restore("volumes", "app_data", target="docker", PATH=path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("volume|create|--label=com.docker.compose.volume=my data|app_data|", log.read_text())
        self.assertEqual((new / "a").read_text(), "a")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads every file")
    def test_one_failing_volume_does_not_stop_the_others(self):
        (self.volume("a_locked", "secret") / "secret").chmod(0)
        self.volume("b_fine", "x")
        with self.assertLogs(backup_job.LOG, "WARNING"):
            report = self.save()
        self.assertEqual(report["volume_count"], 1)
        self.assertEqual(report["failed"][0]["instance"], "a_locked")
        self.assertIn("Status 2", report["failed"][0]["reason"])
        self.assertIn("secret", report["failed"][0]["reason"])

    def test_a_volume_removed_after_the_plan_is_reported_and_the_others_are_saved(self):
        self.volume("a_going", "x")
        self.volume("b_staying", "x")
        plan = self.plan()
        shutil.rmtree(self.volume_root / "a_going")
        sqlite_report = self.dump_all(plan)
        with self.assertLogs(backup_job.LOG, "WARNING"):
            report = backup_job.backup_docker_volumes(self.cfg, str(self.run_dir), plan, [])
        self.assertEqual(sqlite_report["failed"], [])
        self.assertEqual([item["instance"] for item in report["failed"]], ["a_going"])
        self.assertEqual(report["volumes"]["b_staying"]["status"], "saved")


class ReportTests(unittest.TestCase):
    def test_the_policy_switches_are_off_when_the_portal_does_not_send_them(self):
        policy = {"id": 1, "name": "Alt", "paths": []}
        cfg = {"backup": {}}
        backup_job.apply_command_policy(cfg, {"policy": policy})
        self.assertFalse(cfg["backup"]["sqlite_enabled"] or cfg["backup"]["docker_volumes_enabled"])
        backup_job.apply_command_policy(cfg, {"policy": {**policy, "sqlite_enabled": True, "docker_volumes_enabled": True}})
        self.assertTrue(cfg["backup"]["sqlite_enabled"] and cfg["backup"]["docker_volumes_enabled"])

    def test_the_warning_mail_names_object_and_cause(self):
        with mock.patch.object(backup_job, "send_mail") as send:
            backup_job.notify_degraded(
                {"backup": {}, "notifications": {"mail_on_failure": True}}, "20261221", [], [],
                [{"instance": "/etc/app/data.db", "reason": "database disk image is malformed"}],
                [{"instance": "app_data", "reason": "Streaming-Pipeline endete mit Status 2"}],
            )
        _cfg, subject, title, body = send.call_args.args
        self.assertIn("[Backup-WARNUNG]", subject)
        self.assertEqual(title, "Backup mit Warnungen")
        self.assertIn("SQLite /etc/app/data.db: database disk image is malformed", body)
        self.assertIn("Docker-Volume app_data: Streaming-Pipeline endete mit Status 2", body)

    def test_the_run_list_of_the_portal_shows_the_warning(self):
        self.assertEqual(backup_job.warning_summary({}), "")
        self.assertEqual(
            backup_job.warning_summary({"sqlite": {"failed": [{}]}, "docker_volumes": {"failed": [{}, {}]}}),
            "; Warnung: 1 SQLite-Datenbanken nur als Rohkopie, 2 Docker-Volumes nicht gesichert",
        )

    def test_a_mariadb_volume_is_covered_only_when_its_databases_are_dumped(self):
        instance = {"container": "db", "label": "db"}
        with mock.patch.object(backup_job, "mariadb_query", return_value=[["/var/lib/mysql/"]]), \
                mock.patch.object(backup_job, "docker_host_path", side_effect=lambda _c, path: f"/v{path}"):
            on = backup_job.mariadb_data_directories({"backup": {"mariadb_policy_databases_enabled": True}}, [instance])
            off = backup_job.mariadb_data_directories({"backup": {"mariadb_policy_databases_enabled": False}}, [instance])
        self.assertEqual((on, off), (["/v/var/lib/mysql"], []))


if __name__ == "__main__":
    unittest.main()
