"""A database container that is removed while the backup runs.

The run is the real one, with the real tar and zstd and a folder as its target.
Only Docker is simulated: ``containers`` holds the state of each container, and
a dump can be told to fail or to lose its container halfway.
"""

import base64
import json
import shutil
import unittest
from pathlib import Path
from unittest import mock

from test_sqlite_volumes import VolumeTestCase, backup_job


def postgres(name, **extra):
    return {
        "name": f"docker_{name}", "kind": "docker", "container": name, "label": f"Docker-Container {name}",
        "version": "18", "endpoint": "Socket", "data_directory": None, **extra,
    }


def mariadb(name):
    return {
        "name": f"docker_{name}", "kind": "docker", "container": name, "label": f"Docker-Container {name}",
        "version": "11.4-MariaDB", "flavor": "mariadb", "endpoint": "Socket", "client": "mariadb",
        "dump": "mariadb-dump", "connection": [],
    }


class RemovedContainerTestCase(VolumeTestCase):
    def setUp(self):
        super().setUp()
        self.cfg["backup"].update({
            "postgresql_databases_enabled": True, "postgresql_roles_enabled": True,
            "mariadb_policy_databases_enabled": True, "mariadb_policy_users_enabled": True,
            "expected_remote_hostname": "target", "sqlite_enabled": False, "crontab_enabled": False,
        })
        self.cfg["notifications"] = {"mail_on_failure": True}
        # name -> state, a list of states for one question each, or None while it does not exist
        self.containers = {}
        self.ids = {}
        # After this many questions for its containers Docker answers nothing at all any more.
        self.questions, self.silent_after = 0, None
        # container -> how many queries it refuses because its server is still starting
        self.starting = {}
        # (container, word of the dump command) -> whether the container is removed by then
        self.broken_dumps = {}
        self.data_paths = {}
        self.postgres, self.mariadb = [], []
        self.start(mock.patch.object(backup_job, "postgres_command", self.dump_command))
        self.start(mock.patch.object(backup_job, "mariadb_command", self.dump_command))
        self.start(mock.patch.object(backup_job, "postgres_query", self.postgres_query))
        self.start(mock.patch.object(backup_job, "mariadb_query", self.mariadb_query))
        self.start(mock.patch.object(backup_job, "docker_host_path", lambda name, _path: self.data_paths.get(name)))
        self.start(mock.patch.object(backup_job, "preflight", self.preflight))
        self.start(mock.patch.object(backup_job, "post_status", return_value=True))
        self.sleep = self.start(mock.patch.object(backup_job.time, "sleep"))
        self.send_mail = self.start(mock.patch.object(backup_job, "send_mail"))
        for name in ("CURRENT_PHASE", "CURRENT_RUN_ID"):
            self.start(mock.patch.object(backup_job, name, None))

    def run_command(self, args, **kwargs):
        if args[0] == "/usr/bin/docker" and args[1:3] == ["ps", "-a"] and "{{.Mounts}}" not in args[-1]:
            self.questions += 1
            if self.silent_after is not None and self.questions > self.silent_after:
                self.docker_answers = False
            if not self.docker_answers:
                return backup_job.subprocess.CompletedProcess(args, 1, "", "Cannot connect to the Docker daemon")
            lines = []
            for name, state in self.containers.items():
                if isinstance(state, list) and len(state) > 1:
                    state = state.pop(0)
                elif isinstance(state, list):
                    state = state[0]
                if state:
                    line = args[-1]
                    for field, value in (("ID", self.ids.get(name, f"id-of-{name}")), ("Names", name), ("State", state)):
                        line = line.replace("{{." + field + "}}", value)
                    self.assertNotIn("{{", line)
                    lines.append(line)
            return backup_job.subprocess.CompletedProcess(args, 0, "\n".join(lines) + "\n", "")
        return super().run_command(args, **kwargs)

    def preflight(self, _cfg):
        directories = backup_job.dumped_data_directories(self.cfg, self.postgres)
        directories += backup_job.mariadb_data_directories(self.cfg, self.mariadb)
        return {
            "remote_home": str(self.root / "target"), "mariadb_enabled": False,
            "mariadb_instances": self.mariadb, "mariadb_skipped": [],
            "postgresql_instances": self.postgres, "postgresql_skipped": [],
            "docker_volumes": backup_job.plan_docker_volumes(self.cfg, directories),
        }

    def add(self, instance, state="running"):
        self.containers[instance["container"]] = state
        (self.mariadb if "client" in instance else self.postgres).append(instance)

    def answers(self, name):
        state = self.containers.get(name)
        return (state[0] if isinstance(state, list) else state) == "running"

    def dump_command(self, instance, program, *args):
        name = instance.get("container", "local")
        words = " ".join((program, *args))
        for (container, word), removed in self.broken_dumps.items():
            if container == name and word in words:
                if removed:
                    self.containers[name] = None
                return ["/usr/bin/bash", "-c", "echo half; echo 'connection to server was lost' >&2; exit 1"]
        if name != "local" and not self.answers(name):
            return ["/usr/bin/bash", "-c", f"echo 'Error response from daemon: No such container: {name}' >&2; exit 1"]
        return ["/usr/bin/echo", "dump", name, words]

    def ask(self, instance):
        if "container" in instance and not self.answers(instance["container"]):
            raise RuntimeError(f"Error response from daemon: No such container: {instance['container']}")
        if self.starting.get(instance.get("container"), 0) > 0:
            self.starting[instance["container"]] -= 1
            raise RuntimeError("FATAL: the database system is starting up")

    def postgres_query(self, instance, sql, database="postgres"):
        self.ask(instance)
        if sql == "SHOW server_version":
            return [["18.1"]]
        if sql == "SHOW data_directory":
            return [["/var/lib/postgresql/data"]]
        if "FROM pg_database" in sql:
            return [["app", "100"], ["postgres", "5"]]
        if "UNION ALL" in sql:
            return [["postgresql.conf", base64.b64encode(b"port = 5432\n").decode()]]
        return []

    def mariadb_query(self, sql, *, database=None, instance=None):
        self.ask(instance)
        if sql == "SELECT VERSION()":
            return [["11.4.9-MariaDB"]]
        if sql == "SELECT @@datadir":
            return [["/var/lib/mysql/"]]
        if sql == "SHOW DATABASES":
            return [["shop"], ["wiki"], ["mysql"]]
        if "GROUP BY table_schema" in sql:
            return [["shop", "1000"], ["wiki", "20"]]
        raise AssertionError(sql)

    def backup(self):
        """Run the whole backup and return its manifest as it lies on the target."""
        report = backup_job.execute_backup(self.cfg, False)
        self.run_dir = self.root / "target" / report["run_id"]
        self.assertTrue((self.run_dir / ".backup-ok").exists())
        return json.loads((self.run_dir / "manifest.json").read_text())

    def assert_run_fails(self, message):
        with self.assertRaisesRegex(RuntimeError, message), self.assertLogs(backup_job.LOG, "WARNING"):
            backup_job.execute_backup(self.cfg, False)
        self.assertEqual(list((self.root / "target").glob("*/.backup-ok")), [])
        self.send_mail.assert_not_called()

    def waits(self):
        """Return the pauses of the agent; subprocess sleeps for fractions of a second on its own."""
        return [call.args[0] for call in self.sleep.call_args_list if call.args[0] >= 1]

    def stored(self, below):
        return sorted(str(path.relative_to(self.run_dir)) for path in (self.run_dir / below).rglob("*") if path.is_file())


class LeftOutTests(RemovedContainerTestCase):
    def test_a_postgresql_container_removed_before_its_dump_is_left_out(self):
        self.add(postgres("aaa-test"), None)
        self.add(postgres("shop"))
        with self.assertLogs(backup_job.LOG, "WARNING") as logs:
            manifest = self.backup()
        section = manifest["postgresql"]
        self.assertEqual(section["skipped_instances"], [
            {"instance": "Docker-Container aaa-test", "reason": "Container wurde waehrend des Laufs entfernt"},
        ])
        self.assertTrue(any("aaa-test wird nicht gesichert" in line for line in logs.output))
        # The server after it is saved as always, and only it counts.
        self.assertEqual(list(section["instances"]), ["docker_shop"])
        self.assertEqual((section["instance_count"], section["database_count"], section["estimated_bytes"]), (1, 2, 105))
        self.assertEqual({Path(path).parts[1] for path in self.stored("postgresql")}, {"docker_shop"})
        self.assertIn("filesystem/etc.tar.zst", manifest["content_hashes"])

    def test_what_was_stored_before_the_container_vanished_does_not_stay(self):
        self.add(postgres("aaa-test"))
        self.add(postgres("shop"))
        self.broken_dumps[("aaa-test", "dbname='postgres'")] = True  # its globals and "app" are already stored
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        section = manifest["postgresql"]
        self.assertEqual(section["skipped_instances"][0]["instance"], "Docker-Container aaa-test")
        self.assertFalse((self.run_dir / "postgresql" / "docker_aaa-test").exists())
        self.assertFalse(any("aaa-test" in path for path in manifest["content_hashes"]))
        self.assertEqual((section["instance_count"], section["database_count"], section["estimated_bytes"]), (1, 2, 105))
        sizes = {path: (self.run_dir / path).stat().st_size for path in self.stored("postgresql/docker_shop")}
        self.assertEqual(section["roles_bytes"], sizes["postgresql/docker_shop/globals.sql.zst"])
        self.assertEqual(section["data_compressed_bytes"],
                         sum(size for path, size in sizes.items() if "/databases/" in path))
        self.assertEqual(section["compressed_bytes"], section["roles_bytes"] + section["data_compressed_bytes"])
        # Every file has its checksum, except the small ones that are written without a stream.
        self.assertEqual({path for path in manifest["content_hashes"] if path.startswith("postgresql/")},
                         {path for path in sizes if path.endswith(".sql.zst")})

    def test_a_mariadb_container_removed_before_its_dump_is_left_out(self):
        self.add(mariadb("aaa-test"), None)
        self.add(mariadb("shop"))
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        section = manifest["mariadb"]
        self.assertEqual(section["skipped_instances"], [
            {"instance": "Docker-Container aaa-test", "reason": "Container wurde waehrend des Laufs entfernt"},
        ])
        self.assertEqual(list(section["instances"]), ["docker_shop"])
        self.assertEqual((section["database_count"], section["estimated_bytes"]), (2, 1020))

    def test_a_half_dumped_mariadb_container_leaves_nothing_behind(self):
        self.add(mariadb("aaa-test"))
        self.add(mariadb("shop"))
        self.broken_dumps[("aaa-test", "--skip-triggers wiki")] = True  # users, shop and the schema of wiki are stored
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        section = manifest["mariadb"]
        self.assertEqual(section["skipped_instances"][0]["instance"], "Docker-Container aaa-test")
        self.assertFalse((self.run_dir / "mariadb" / "docker_aaa-test").exists())
        self.assertFalse(any("aaa-test" in path for path in manifest["content_hashes"]))
        self.assertEqual((section["database_count"], section["estimated_bytes"]), (2, 1020))
        self.assertEqual(section["compressed_bytes"],
                         sum((self.run_dir / path).stat().st_size for path in self.stored("mariadb")))

    def test_the_warning_mail_and_the_run_list_name_it(self):
        for engine, make in (("PostgreSQL", postgres), ("MariaDB", mariadb)):
            with self.subTest(engine):
                self.postgres.clear()
                self.mariadb.clear()
                self.add(make("aaa-test"), None)
                with self.assertLogs(backup_job.LOG, "WARNING"):
                    manifest = self.backup()
                _cfg, subject, _title, body = self.send_mail.call_args.args
                self.assertIn("[Backup-WARNUNG]", subject)
                self.assertIn(f"{engine} Docker-Container aaa-test: Container wurde waehrend des Laufs entfernt", body)
                self.assertEqual(backup_job.warning_summary(manifest), f"; Warnung: 1 {engine}-Server nicht gesichert")

    def test_servers_dumped_before_the_removed_one_stay_whole(self):
        # The order of the incident. "test-2" also begins with the name of the removed one.
        for engine, make, word, dumps in (
            ("postgresql", postgres, "dbname='postgres'", 3), ("mariadb", mariadb, "--skip-triggers wiki", 5),
        ):
            with self.subTest(engine):
                self.postgres.clear()
                self.mariadb.clear()
                self.add(make("test-2"))
                self.add(make("test"))
                self.broken_dumps = {("test", word): True}
                with self.assertLogs(backup_job.LOG, "WARNING"):
                    manifest = self.backup()
                self.assertEqual(list(manifest[engine]["instances"]), ["docker_test-2"])
                stored = {path for path in self.stored(engine) if path.endswith(".sql.zst")}
                self.assertEqual({Path(path).parts[1] for path in stored}, {"docker_test-2"})
                self.assertEqual(len(stored), dumps)
                self.assertLessEqual(stored, set(manifest["content_hashes"]))
                self.assertIn("filesystem/etc.tar.zst", manifest["content_hashes"])

    def test_a_query_that_hangs_until_the_container_is_gone_is_no_other_failure(self):
        hanging = backup_job.subprocess.TimeoutExpired("docker exec", 120)
        for engine, make, dump in (
            ("postgresql", postgres, "dump_postgres_instance"), ("mariadb", mariadb, "backup_databases"),
        ):
            with self.subTest(engine):
                self.postgres.clear()
                self.mariadb.clear()
                self.add(make("aaa-test"), None)
                with mock.patch.object(backup_job, dump, side_effect=hanging), \
                        self.assertLogs(backup_job.LOG, "WARNING"):
                    manifest = self.backup()
                self.assertEqual(manifest[engine]["skipped_instances"][0]["instance"], "Docker-Container aaa-test")

    def test_servers_left_out_before_the_run_stay_in_the_report(self):
        self.add(postgres("aaa-test"), None)
        self.add(mariadb("bbb-test"), None)
        refused = {"instance": "Docker-Container other", "reason": "refused"}
        early = {**self.preflight(self.cfg), "postgresql_skipped": [refused], "mariadb_skipped": [refused]}
        with mock.patch.object(backup_job, "preflight", return_value=early), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        for section, name in (("postgresql", "aaa-test"), ("mariadb", "bbb-test")):
            self.assertEqual([item["instance"] for item in manifest[section]["skipped_instances"]],
                             ["Docker-Container other", f"Docker-Container {name}"])


class RawCopyTests(RemovedContainerTestCase):
    """Data that a dump would have covered has to be in the archives when there is no dump."""

    def bind_mount(self, name):
        directory = self.source / "compose" / name / "data"
        directory.mkdir(parents=True)
        (directory / "PG_VERSION").write_text("18")
        return str(directory)

    def test_the_data_directory_of_a_removed_server_is_in_the_archive_of_its_folder(self):
        self.add(postgres("aaa-test", data_directory=self.bind_mount("aaa-test")), None)
        self.add(postgres("shop", data_directory=self.bind_mount("shop")))
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual(self.names(self.run_dir / "filesystem" / "etc.tar.zst"),
                         {"etc/compose/aaa-test/data/PG_VERSION"})
        self.assertEqual(manifest["filesystem"]["sources"][str(self.source)]["excluded"], ["compose/shop/data"])

    def test_the_volumes_of_removed_servers_are_saved_and_the_others_stay_covered(self):
        for name in ("pg-gone", "pg-shop", "maria-gone", "maria-shop"):
            self.data_paths[name] = str(self.volume(name, "raw"))
        self.volume("mixed", "pg/raw", "uploads/a.jpg")
        mixed = self.volume_root / "mixed" / "_data" / "pg"
        self.add(postgres("pg-gone", data_directory=self.data_paths["pg-gone"]))
        self.add(postgres("pg-mixed", data_directory=str(mixed)))
        self.add(postgres("pg-shop", data_directory=self.data_paths["pg-shop"]))
        self.add(mariadb("maria-gone"))
        self.add(mariadb("maria-shop"))
        self.broken_dumps = {("pg-gone", "--globals-only"): True, ("pg-mixed", "--globals-only"): True,
                             ("maria-gone", "--system=users"): True}
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        volumes = manifest["docker_volumes"]["volumes"]
        self.assertEqual({name: entry["status"] for name, entry in volumes.items()}, {
            "pg-gone": "saved", "maria-gone": "saved", "mixed": "saved", "pg-shop": "covered", "maria-shop": "covered",
        })
        self.assertEqual(self.names(self.run_dir / "volumes" / "pg-gone.tar.zst"), {"_data/raw"})
        self.assertEqual(self.names(self.run_dir / "volumes" / "mixed.tar.zst"), {"_data/pg/raw", "_data/uploads/a.jpg"})
        self.assertEqual(manifest["docker_volumes"]["failed"], [])

    def test_a_volume_that_went_with_its_container_is_not_missed(self):
        self.data_paths["maria-gone"] = str(self.volume("maria-gone", "raw"))
        self.volume("app", "x")
        self.add(mariadb("maria-gone"))
        early = self.preflight(self.cfg)
        self.containers["maria-gone"] = None
        shutil.rmtree(self.volume_root / "maria-gone")
        with mock.patch.object(backup_job, "preflight", return_value=early), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual({name: entry["status"] for name, entry in manifest["docker_volumes"]["volumes"].items()},
                         {"app": "saved", "maria-gone": "removed"})
        self.assertEqual(manifest["docker_volumes"]["failed"], [])

    def test_any_other_volume_that_vanished_is_missed(self):
        # Also one that holds more than the database of a server that was dumped.
        names = ("app", "maria-shop", "pg-shop")
        for name in names:
            self.volume(name, "db/raw", "upload.jpg")
        self.data_paths["maria-shop"] = str(self.volume_root / "maria-shop" / "_data" / "db")
        self.add(postgres("aaa-test"))
        self.add(postgres("pg-shop", data_directory=str(self.volume_root / "pg-shop" / "_data" / "db")))
        self.add(mariadb("maria-shop"))
        early = self.preflight(self.cfg)
        self.containers["aaa-test"] = None
        for name in names:
            shutil.rmtree(self.volume_root / name)
        with mock.patch.object(backup_job, "preflight", return_value=early), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual(sorted(item["instance"] for item in manifest["docker_volumes"]["failed"]), sorted(names))

    def test_the_volume_of_a_removed_postgresql_server_alone_is_saved(self):
        self.data_paths["pg-gone"] = str(self.volume("pg-gone", "raw"))
        self.add(postgres("pg-gone", data_directory=self.data_paths["pg-gone"]))
        self.broken_dumps[("pg-gone", "--globals-only")] = True
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual(manifest["docker_volumes"]["volumes"]["pg-gone"]["status"], "saved")
        self.assertGreater(manifest["docker_volumes"]["volumes"]["pg-gone"]["logical_bytes"], 0)

    def test_a_volume_shared_with_a_dumped_server_is_saved_without_its_data(self):
        both = self.volume("both", "gone/raw", "kept/raw")
        self.data_paths["kept"] = str(both / "kept")
        self.add(postgres("gone", data_directory=str(both / "gone")))
        self.add(mariadb("kept"))
        self.broken_dumps[("gone", "--globals-only")] = True
        with self.assertLogs(backup_job.LOG, "WARNING"):
            self.backup()
        self.assertEqual(self.names(self.run_dir / "volumes" / "both.tar.zst"), {"_data/gone/raw"})

    def test_a_volume_that_could_not_be_saved_anyway_stays_reported(self):
        # Some drivers mount a volume only while a container uses it; without the folder it is not gone.
        self.data_paths["maria-gone"] = str(self.volume("remote", "raw", driver="rclone"))
        self.add(mariadb("maria-gone"))
        early = self.preflight(self.cfg)
        self.containers["maria-gone"] = None
        shutil.rmtree(self.volume_root / "remote")
        with mock.patch.object(backup_job, "preflight", return_value=early), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual([(item["instance"], item["reason"]) for item in manifest["docker_volumes"]["failed"]],
                         [("remote", "Treiber rclone wird nicht unterstuetzt")])

    def test_a_docker_that_was_silent_while_the_volumes_were_planned_ends_no_run(self):
        self.add(postgres("shop"))
        silent = [{"name": "alle", "status": "failed", "reason": "Docker antwortet nicht: Timeout"}]
        early = {**self.preflight(self.cfg), "docker_volumes": silent}
        with mock.patch.object(backup_job, "preflight", return_value=early), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual([item["instance"] for item in manifest["docker_volumes"]["failed"]], ["alle"])

    def test_the_volumes_do_not_need_docker_a_second_time(self):
        # A silent Docker after the removal must not cost the volumes that were planned long ago.
        self.data_paths["maria-gone"] = str(self.volume("maria-gone", "raw"))
        self.volume("uploads", "a.jpg")
        self.add(mariadb("maria-gone"))
        early = self.preflight(self.cfg)
        self.containers["maria-gone"] = None
        self.silent_after = backup_job.CONTAINER_GONE_CONFIRMATIONS
        with mock.patch.object(backup_job, "preflight", return_value=early), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertFalse(self.docker_answers)
        self.assertEqual({name: entry["status"] for name, entry in manifest["docker_volumes"]["volumes"].items()},
                         {"maria-gone": "saved", "uploads": "saved"})
        self.assertEqual([item["instance"] for item in manifest["mariadb"]["skipped_instances"]],
                         ["Docker-Container maria-gone"])

    def test_a_policy_without_volumes_saves_none_after_a_removal_either(self):
        self.cfg["backup"]["docker_volumes_enabled"] = False
        self.data_paths["maria-gone"] = str(self.volume("maria-gone", "raw"))
        self.add(mariadb("maria-gone"), None)
        early = {**self.preflight(self.cfg), "docker_volumes": []}
        with mock.patch.object(backup_job, "preflight", return_value=early), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual(manifest["docker_volumes"]["volumes"], {})


class StillFailingTests(RemovedContainerTestCase):
    """Whatever is not a removed container has to end the run as before."""

    def test_a_failing_dump_of_a_running_postgresql_container_fails_the_run(self):
        self.add(postgres("shop"))
        self.broken_dumps[("shop", "dbname='app'")] = False
        self.assert_run_fails("connection to server was lost")

    def test_a_failing_dump_of_a_running_mariadb_container_fails_the_run(self):
        self.add(mariadb("shop"))
        self.broken_dumps[("shop", "--no-data shop")] = False
        self.assert_run_fails("connection to server was lost")

    def test_a_container_that_is_only_stopped_fails_the_run(self):
        for instance in (postgres("shop"), mariadb("shop")):
            with self.subTest("client" in instance):
                self.postgres.clear()
                self.mariadb.clear()
                self.add(instance, "exited")
                self.assert_run_fails("No such container|Error response")

    def test_a_silent_docker_proves_nothing(self):
        self.add(postgres("shop"), None)
        early = self.preflight(self.cfg)
        self.docker_answers = False
        with mock.patch.object(backup_job, "preflight", return_value=early):
            self.assert_run_fails("No such container")

    def test_a_docker_that_hangs_leaves_the_error_of_the_dump(self):
        self.add(postgres("shop"), None)
        original = self.run_command

        def hanging(args, **kwargs):
            if args[:3] == ["/usr/bin/docker", "ps", "-a"] and "{{.Mounts}}" not in args[-1]:
                raise backup_job.subprocess.TimeoutExpired(args, 60)
            return original(args, **kwargs)

        with mock.patch.object(backup_job, "run", hanging):
            self.assert_run_fails("No such container")

    def test_a_container_that_is_being_replaced_fails_the_run(self):
        # Compose removes the old container before the new one takes its name.
        self.add(postgres("shop"), [None, None, "created", "running"])
        self.assert_run_fails("No such container")

    def test_a_renamed_container_fails_the_run(self):
        self.add(postgres("shop", container_id="abc"), None)
        self.containers["shop-old"], self.ids["shop-old"] = "running", "abc"
        self.assert_run_fails("No such container")

    def test_a_local_server_fails_the_run_without_asking_docker(self):
        self.postgres.append({"name": "local", "kind": "local", "label": "lokaler Cluster", "version": "18"})
        self.broken_dumps[("local", "--globals-only")] = False
        self.assert_run_fails("connection to server was lost")
        self.assertEqual(self.questions, 0)

    def test_leftovers_that_cannot_be_removed_fail_the_run(self):
        self.add(postgres("aaa-test"))
        self.broken_dumps[("aaa-test", "dbname='app'")] = True
        real_ssh = backup_job.ssh

        def ssh(cfg, command, **kwargs):
            if command.startswith("rm -rf"):
                raise RuntimeError("Connection closed")
            return real_ssh(cfg, command, **kwargs)

        with mock.patch.object(backup_job, "ssh", ssh):
            self.assert_run_fails("Connection closed")


class ReturningServerTests(RemovedContainerTestCase):
    """`docker compose down` and `up` look like a removal until the container is back."""

    BACK = [None] * 3 + ["running"]

    def test_a_restarted_server_is_dumped_after_the_others(self):
        for engine, make, databases, version in (
            ("postgresql", postgres, 2, "18.1"), ("mariadb", mariadb, 2, "11.4.9-MariaDB"),
        ):
            with self.subTest(engine):
                self.postgres.clear()
                self.mariadb.clear()
                self.data_paths["db"] = str(self.volume(f"{engine}-db", "raw"))
                database = make("db")
                if engine == "postgresql":
                    database["data_directory"] = self.data_paths["db"]
                self.add(database)
                self.add(make("other"))
                early = self.preflight(self.cfg)
                self.containers["db"] = list(self.BACK)
                with mock.patch.object(backup_job, "preflight", return_value=early), \
                        self.assertLogs(backup_job.LOG, "WARNING"):
                    manifest = self.backup()
                section = manifest[engine]
                self.assertEqual(section["skipped_instances"], [])
                self.assertEqual(set(section["instances"]), {"docker_other", "docker_db"})
                self.assertEqual(section["database_count"], 2 * databases)
                self.assertEqual(section["instances"]["docker_db"]["version"], version)
                self.assertEqual(manifest["docker_volumes"]["volumes"][f"{engine}-db"]["status"], "covered")
                stored = {path for path in self.stored(f"{engine}/docker_db") if path.endswith(".sql.zst")}
                self.assertTrue(stored)
                self.assertLessEqual(stored, set(manifest["content_hashes"]))
                self.send_mail.assert_not_called()

    def test_the_old_data_of_a_server_that_returns_with_new_storage_is_saved(self):
        # Without a named volume `down` leaves the old data behind, and `up` starts with an empty volume.
        for engine, make in (("postgresql", postgres), ("mariadb", mariadb)):
            with self.subTest(engine):
                self.postgres.clear()
                self.mariadb.clear()
                database = make("db")
                self.data_paths["db"] = str(self.volume(f"{engine}-old", "raw"))
                if engine == "postgresql":
                    database["data_directory"] = self.data_paths["db"]
                self.add(database)
                early = self.preflight(self.cfg)
                self.assertEqual({item["name"]: item["status"] for item in early["docker_volumes"]}[f"{engine}-old"],
                                 "covered")
                self.data_paths["db"] = str(self.volume_root / f"{engine}-new" / "_data")
                self.containers["db"] = list(self.BACK)
                with mock.patch.object(backup_job, "preflight", return_value=early), \
                        self.assertLogs(backup_job.LOG, "WARNING"):
                    manifest = self.backup()
                self.assertEqual(list(manifest[engine]["instances"]), ["docker_db"])
                self.assertEqual(manifest["docker_volumes"]["volumes"][f"{engine}-old"]["status"], "saved")
                self.assertEqual(self.names(self.run_dir / "volumes" / f"{engine}-old.tar.zst"), {"_data/raw"})

    def test_the_old_folder_of_a_server_that_returns_with_another_is_in_the_archive(self):
        for version in ("data-17", "data-18"):
            (self.source / "db" / version).mkdir(parents=True)
            (self.source / "db" / version / "PG_VERSION").write_text(version)
        self.add(postgres("db", data_directory=str(self.source / "db" / "data-17")), list(self.BACK))
        self.data_paths["db"] = str(self.source / "db" / "data-18")
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual(manifest["filesystem"]["sources"][str(self.source)]["excluded"], ["db/data-18"])

    def test_old_data_below_the_new_directory_is_saved_with_it(self):
        # `--datadir` or PGDATA was dropped from the compose file: a new server lies around the old one.
        for engine, make in (("postgresql", postgres), ("mariadb", mariadb)):
            with self.subTest(engine):
                self.postgres.clear()
                self.mariadb.clear()
                database = make("db")
                new = self.volume(f"{engine}-nested", "old/raw", "raw")
                self.data_paths["db"] = str(new / "old")
                if engine == "postgresql":
                    database["data_directory"] = self.data_paths["db"]
                self.add(database)
                early = self.preflight(self.cfg)
                self.data_paths["db"] = str(new)
                self.containers["db"] = list(self.BACK)
                with mock.patch.object(backup_job, "preflight", return_value=early), \
                        self.assertLogs(backup_job.LOG, "WARNING"):
                    self.backup()
                self.assertEqual(self.names(self.run_dir / "volumes" / f"{engine}-nested.tar.zst"),
                                 {"_data/old/raw", "_data/raw"})

    def test_an_old_folder_below_the_new_one_is_in_the_archive(self):
        (self.source / "db" / "old").mkdir(parents=True)
        (self.source / "db" / "old" / "PG_VERSION").write_text("18")
        self.add(postgres("db", data_directory=str(self.source / "db" / "old")), list(self.BACK))
        self.data_paths["db"] = str(self.source / "db")
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual(manifest["filesystem"]["sources"][str(self.source)]["excluded"], [])

    def test_a_returned_server_that_does_not_name_its_directory_covers_none(self):
        self.data_paths["db"] = str(self.volume("db-old", "raw"))
        self.add(mariadb("db"))
        early = self.preflight(self.cfg)
        self.containers["db"] = list(self.BACK)
        answer = self.mariadb_query

        def mariadb_query(sql, **kwargs):
            if sql == "SELECT @@datadir":
                raise RuntimeError("Lost connection")
            return answer(sql, **kwargs)

        with mock.patch.object(backup_job, "preflight", return_value=early), \
                mock.patch.object(backup_job, "mariadb_query", mariadb_query), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual(list(manifest["mariadb"]["instances"]), ["docker_db"])
        self.assertEqual(manifest["docker_volumes"]["volumes"]["db-old"]["status"], "saved")

    def test_the_totals_count_a_server_that_returns_once(self):
        self.add(postgres("db"), list(self.BACK))
        self.add(postgres("other"))
        with self.assertLogs(backup_job.LOG, "WARNING"):
            section = self.backup()["postgresql"]
        sizes = {path: (self.run_dir / path).stat().st_size for path in self.stored("postgresql")}
        self.assertEqual((section["instance_count"], section["database_count"]), (2, 4))
        self.assertEqual(section["roles_bytes"], sum(size for path, size in sizes.items() if "globals" in path))
        self.assertEqual(section["data_compressed_bytes"],
                         sum(size for path, size in sizes.items() if "/databases/" in path))
        self.assertEqual(section["compressed_bytes"], section["roles_bytes"] + section["data_compressed_bytes"])

    def test_a_server_that_returns_and_is_renamed_fails_the_run(self):
        # The new container has another ID than the one that was found at first.
        for make, word in ((postgres, "dbname='app'"), (mariadb, "--no-data shop")):
            with self.subTest(word):
                self.postgres.clear()
                self.mariadb.clear()
                self.containers.pop("db-old", None)
                self.add({**make("db"), "container_id": "first"}, list(self.BACK))
                self.ids = {"db": "second", "db-old": "second"}
                self.broken_dumps = {("db", word): True}
                original = self.dump_command

                def dump_command(instance, program, *args):
                    command = original(instance, program, *args)
                    if self.containers["db"] is None:
                        self.containers["db-old"] = "running"
                    return command

                with mock.patch.object(backup_job, "postgres_command", dump_command), \
                        mock.patch.object(backup_job, "mariadb_command", dump_command):
                    self.assert_run_fails("connection to server was lost|No such container")

    def test_both_engines_can_come_back(self):
        self.add(postgres("pg"), list(self.BACK))
        self.add(mariadb("maria"), list(self.BACK))
        self.add(mariadb("gone"), None)
        # Every question for one container moves the others on, too.
        self.containers["pg"] = [None] * 9 + ["running"]
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual(list(manifest["postgresql"]["instances"]), ["docker_pg"])
        self.assertEqual(list(manifest["mariadb"]["instances"]), ["docker_maria"])
        self.assertEqual([item["instance"] for item in manifest["mariadb"]["skipped_instances"]],
                         ["Docker-Container gone"])

    def test_the_second_look_comes_after_the_slowest_stack_is_down(self):
        self.add(postgres("db"), None)
        clock = [1000.0]
        self.sleep.side_effect = lambda seconds: clock.__setitem__(0, clock[0] + (seconds if seconds >= 1 else 0))
        asked = []
        original = backup_job.docker_containers

        def docker_containers():
            asked.append(clock[0])
            return original()

        with mock.patch.object(backup_job.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(backup_job, "docker_containers", docker_containers), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            self.backup()
        self.assertEqual(asked, [1000, 1010, 1020, 1020 + backup_job.RETURN_WAIT_SECONDS])
        self.assertGreaterEqual(backup_job.RETURN_WAIT_SECONDS, 180)

    def test_time_the_other_dumps_took_is_not_waited_again(self):
        self.add(postgres("db"), None)
        self.add(postgres("large"))
        self.backup_with_a_large_server()
        self.assertEqual(self.waits(), [10, 10])

    def test_the_wait_counts_from_the_server_that_was_left_out_last(self):
        self.add(postgres("aaa"), None)
        self.add(postgres("large"))
        self.add(postgres("zzz"), None)
        self.backup_with_a_large_server()
        self.assertEqual(self.waits(), [10, 10, 10, 10, backup_job.RETURN_WAIT_SECONDS])

    def backup_with_a_large_server(self):
        clock = [1000.0]
        real_dump = backup_job.dump_postgres_instance

        def dump(cfg, run_dir, instance):
            if instance["container"] == "large":
                clock[0] += 900
            return real_dump(cfg, run_dir, instance)

        with mock.patch.object(backup_job.time, "monotonic", lambda: clock[0]), \
                mock.patch.object(backup_job, "dump_postgres_instance", dump), \
                self.assertLogs(backup_job.LOG, "WARNING"):
            self.backup()

    def test_a_server_that_is_still_starting_is_waited_for(self):
        for engine, make in (("postgresql", postgres), ("mariadb", mariadb)):
            with self.subTest(engine):
                self.postgres.clear()
                self.mariadb.clear()
                database = make("db")
                self.data_paths["db"] = str(self.volume(f"{engine}-slow", "raw"))
                if engine == "postgresql":
                    database["data_directory"] = self.data_paths["db"]
                self.add(database)
                early = self.preflight(self.cfg)
                self.containers["db"], self.starting["db"] = list(self.BACK), 5
                with mock.patch.object(backup_job, "preflight", return_value=early), \
                        self.assertLogs(backup_job.LOG, "WARNING"):
                    manifest = self.backup()
                self.assertEqual(manifest[engine]["skipped_instances"], [])
                self.assertEqual(manifest[engine]["database_count"], 2)
                self.assertEqual(manifest["docker_volumes"]["volumes"][f"{engine}-slow"]["status"], "covered")

    def test_a_server_that_returns_and_goes_again_is_left_out(self):
        self.add(postgres("db"), list(self.BACK))
        self.broken_dumps[("db", "dbname='app'")] = True
        with self.assertLogs(backup_job.LOG, "WARNING"):
            manifest = self.backup()
        self.assertEqual(manifest["postgresql"]["skipped_instances"], [
            {"instance": "Docker-Container db", "reason": "Container wurde waehrend des Laufs entfernt"},
        ])
        self.assertEqual(self.stored("postgresql"), [])

    def test_a_server_that_returns_but_cannot_be_dumped_fails_the_run(self):
        for make, word in ((postgres, "dbname='app'"), (mariadb, "--no-data shop")):
            with self.subTest(word):
                self.postgres.clear()
                self.mariadb.clear()
                self.add(make("db"), list(self.BACK))
                self.broken_dumps = {("db", word): False}
                self.assert_run_fails("connection to server was lost")

    def test_a_run_without_a_removed_container_waits_for_nothing(self):
        self.add(postgres("db"))
        self.add(mariadb("shop"))
        self.backup()
        self.assertEqual(self.waits(), [])
        self.assertEqual(self.questions, 0)


class ContainerGoneTests(RemovedContainerTestCase):
    def gone(self, name="db", container_id=None):
        return backup_job.docker_container_gone({"container": name, "container_id": container_id})

    def test_a_container_is_gone_after_three_answers_ten_seconds_apart(self):
        self.containers = {"other": "running"}
        self.assertTrue(self.gone())
        self.assertEqual(self.waits(), [10, 10])

    def test_a_container_on_its_way_out_is_waited_for(self):
        # Docker calls a container running until its process has ended, and stopped before it is removed.
        self.containers = {"db": ["running"] * 5 + ["exited", "removing", None], "other": "running"}
        self.assertTrue(self.gone())

    def test_a_container_that_stays_is_not_gone(self):
        for state in ("running", "paused", "restarting", "exited"):
            self.containers = {"db": state}
            self.sleep.reset_mock()
            self.assertFalse(self.gone())
            self.assertLessEqual(sum(self.waits()), 90)

    def test_the_three_answers_have_to_follow_each_other(self):
        for states in ([None, None, "running"] * 4, ["running"] * 8 + [None, None], ["running"] * 9 + [None]):
            self.containers = {"db": list(states), "other": "running"}
            self.assertFalse(self.gone())

    def test_a_silence_in_between_proves_nothing(self):
        with mock.patch.object(backup_job, "docker_containers", side_effect=[{}, None, {}, {}, {}]):
            self.assertFalse(self.gone())

    def test_only_the_exact_name_counts(self):
        self.containers = {"db-1": "running", "my-db": "running"}
        self.assertTrue(self.gone())
        self.containers = {"db,web/database": "running"}  # how Docker lists a container with a legacy link
        self.assertFalse(self.gone())

    def test_a_renamed_container_is_known_by_its_id(self):
        self.containers, self.ids = {"db-old": "running"}, {"db-old": "abc"}
        self.assertFalse(self.gone(container_id="abc"))
        self.assertTrue(self.gone(container_id="def"))

    def test_a_server_of_the_host_is_never_gone(self):
        self.assertFalse(backup_job.docker_container_gone({"kind": "local"}))
        self.assertEqual(self.questions, 0)


if __name__ == "__main__":
    unittest.main()
