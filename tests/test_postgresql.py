import base64
import hashlib
import io
import shlex
import tarfile
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:  # pragma: no cover - Windows test runner compatibility
    sys.modules["fcntl"] = types.ModuleType("fcntl")
try:
    import pwd  # noqa: F401
except ModuleNotFoundError:  # pragma: no cover - Windows test runner compatibility
    sys.modules["pwd"] = types.ModuleType("pwd")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backupscript"))

import backup_job  # noqa: E402


DOCKER = {"name": "docker_db-1", "kind": "docker", "container": "db-1", "label": "Docker-Container db-1"}
LOCAL = {"name": "local", "kind": "local", "runuser": "/usr/sbin/runuser", "label": "lokaler Cluster"}


class CommandTests(unittest.TestCase):
    def test_docker_commands_run_as_the_image_superuser(self):
        command = backup_job.postgres_command(DOCKER, "pg_dump", "--no-password")
        self.assertEqual(command[:3], ["/usr/bin/docker", "exec", "db-1"])
        self.assertIn('PGUSER="${POSTGRES_USER:-postgres}"', command[5])
        self.assertEqual(command[6:], ["pg_dump", "--no-password"])

    def test_local_commands_run_as_postgres(self):
        self.assertEqual(
            backup_job.postgres_command(LOCAL, "psql", "-c", "select 1"),
            ["/usr/sbin/runuser", "-u", "postgres", "--", "psql", "-c", "select 1"],
        )

    def test_database_names_cannot_become_connection_parameters(self):
        self.assertEqual(backup_job.postgres_conninfo("shop"), "dbname='shop'")
        self.assertEqual(
            backup_job.postgres_conninfo("x' host=evil"), "dbname='x\\' host=evil'"
        )


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)


class DiscoveryTests(unittest.TestCase):
    """Instances are found per host, so one policy fits hosts with and without PostgreSQL."""

    def discover(self, containers, servers, queries):
        def fake_query(instance, sql):
            outcome = queries[instance["container"]]
            if isinstance(outcome, Exception):
                raise outcome
            return [["17.1"]] if "version" in sql else [[""]]

        with mock.patch.object(backup_job, "local_postgres_sockets", return_value=[]), \
                mock.patch.object(backup_job, "docker_postgres_containers", return_value=containers), \
                mock.patch.object(backup_job, "docker_container_runs_postgres", side_effect=lambda c: c in servers), \
                mock.patch.object(backup_job, "run", return_value=completed()), \
                mock.patch.object(backup_job, "postgres_query", fake_query):
            return backup_job.postgres_instances()

    def test_host_without_postgresql_has_nothing_to_back_up(self):
        self.assertEqual(self.discover([], set(), {}), ([], []))

    def test_helper_container_built_on_the_server_image_is_not_an_instance(self):
        instances, skipped = self.discover(
            ["chargeglobe-backup-1", "chargeglobe-db-1"],
            {"chargeglobe-db-1"},
            {"chargeglobe-db-1": None, "chargeglobe-backup-1": RuntimeError("must not be asked")},
        )
        self.assertEqual([item["container"] for item in instances], ["chargeglobe-db-1"])
        self.assertEqual(skipped, [])

    def test_unreachable_server_is_skipped_and_reported_instead_of_failing_the_run(self):
        error = RuntimeError('Befehl fehlgeschlagen (2): psql\npsql: error: password authentication failed')
        instances, skipped = self.discover(
            ["locked-db", "open-db"], {"locked-db", "open-db"}, {"locked-db": error, "open-db": None},
        )
        self.assertEqual([item["container"] for item in instances], ["open-db"])
        self.assertEqual(len(skipped), 1)
        self.assertEqual(skipped[0]["instance"], "Docker-Container locked-db")
        self.assertIn("password authentication failed", skipped[0]["reason"])

    def test_server_probe_asks_for_a_postgres_process(self):
        with mock.patch.object(backup_job, "run", return_value=completed(1)) as run:
            self.assertFalse(backup_job.docker_container_runs_postgres("helper"))
        self.assertIn("/proc/", run.call_args.args[0][-1])
        with mock.patch.object(backup_job, "run", return_value=completed(0)):
            self.assertTrue(backup_job.docker_container_runs_postgres("db"))


class PortDiscoveryTests(unittest.TestCase):
    """A server is reached wherever it listens, not only on 5432 at the default socket."""

    def discover(self, *, local=(), containers=None, refuse=()):
        """Run the discovery against fake containers: name -> (probe output, environment lines)."""
        containers = containers or {}
        asked: list[dict] = []

        def fake_run(args, **kwargs):
            if args[:2] == ["/usr/bin/docker", "inspect"]:
                return completed(stdout=containers[args[-1]][1])
            if args[-1] == backup_job.POSTGRES_DOCKER_PROBE:
                return completed(stdout=containers[args[2]][0])
            return completed()

        def fake_query(instance, sql, database="postgres"):
            asked.append(instance)
            if instance["endpoint"] in refuse:
                error = RuntimeError("Befehl fehlgeschlagen (2): docker exec ...")
                error.stderr = "psql: error: connection to server failed\nIs the server running locally?"
                raise error
            return [["18.1"]] if "version" in sql else [["/var/lib/postgresql/data"]]

        with mock.patch.object(backup_job, "local_postgres_sockets", return_value=list(local)), \
                mock.patch.object(backup_job, "Path", side_effect=lambda p: mock.Mock(exists=lambda: True)), \
                mock.patch.object(backup_job.pwd, "getpwnam", create=True, return_value=object()), \
                mock.patch.object(backup_job, "docker_postgres_containers", return_value=list(containers)), \
                mock.patch.object(backup_job, "docker_container_runs_postgres", return_value=True), \
                mock.patch.object(backup_job, "docker_host_path", return_value=None), \
                mock.patch.object(backup_job, "run", fake_run), \
                mock.patch.object(backup_job, "postgres_query", fake_query):
            instances, skipped = backup_job.postgres_instances()
        return instances, skipped

    def test_container_on_a_non_default_port_is_reached_through_its_socket(self):
        probe = "socket /var/run/postgresql/.s.PGSQL.33026\ncmdline postgres -c port=33026 \n"
        instances, skipped = self.discover(containers={"mailrelay-db": (probe, "PG_MAJOR=18\n")})
        self.assertEqual(skipped, [])
        [instance] = instances
        # One server keeps the plain name, so backup paths and history stay where they were.
        self.assertEqual(instance["name"], "docker_mailrelay-db")
        self.assertEqual(instance["label"], "Docker-Container mailrelay-db")
        self.assertEqual(instance["version"], "18.1")
        command = backup_job.postgres_command(instance, "pg_dump", "--no-password")
        self.assertEqual(command[:5], ["/usr/bin/docker", "exec", "-e", "PGPORT=33026", "mailrelay-db"])
        self.assertEqual(command[-2:], ["pg_dump", "--no-password"])

    def test_a_port_the_container_sets_itself_is_left_alone(self):
        probe = "socket /var/run/postgresql/.s.PGSQL.33026\nsocket /run/postgresql/.s.PGSQL.33026\n"
        env = "PG_MAJOR=18\nPGPORT=33026\nPOSTGRES_PASSWORD=s3cret\n"
        instances, _skipped = self.discover(containers={"mailrelay-db": (probe, env)})
        [instance] = instances
        self.assertEqual(instance["env"], {})
        command = backup_job.postgres_command(instance, "psql")
        self.assertEqual(command[:3], ["/usr/bin/docker", "exec", "mailrelay-db"])
        self.assertNotIn("s3cret", " ".join(command))

    def test_two_local_clusters_are_two_instances(self):
        sockets = ["/var/run/postgresql/.s.PGSQL.5432", "/var/run/postgresql/.s.PGSQL.5433",
                   "/run/postgresql/.s.PGSQL.5432"]
        instances, _skipped = self.discover(local=sockets)
        self.assertEqual([item["name"] for item in instances], ["local", "local_5433"])
        self.assertEqual([item["label"] for item in instances],
                         ["lokaler Cluster Port 5432", "lokaler Cluster Port 5433"])
        default, second = (backup_job.postgres_command(item, "psql") for item in instances)
        self.assertEqual(default, [instances[0]["runuser"], "-u", "postgres", "--", "psql"])
        self.assertEqual(second[4:], ["/usr/bin/env", "PGPORT=5433", "psql"])

    def test_two_sockets_in_one_container_are_two_servers(self):
        probe = "socket /var/run/postgresql/.s.PGSQL.5432\nsocket /tmp/.s.PGSQL.6543\n"
        instances, _skipped = self.discover(containers={"multi": (probe, "PGDATA=/data\n")})
        self.assertEqual([item["name"] for item in instances], ["docker_multi", "docker_multi_6543"])
        self.assertEqual(instances[1]["env"], {"PGPORT": "6543", "PGHOST": "/tmp"})

    def test_a_single_local_cluster_keeps_its_name_on_any_port(self):
        instances, _skipped = self.discover(local=["/var/run/postgresql/.s.PGSQL.5433"])
        [instance] = instances
        self.assertEqual((instance["name"], instance["label"]), ("local", "lokaler Cluster"))
        self.assertEqual(instance["env"], {"PGPORT": "5433"})

    def test_without_a_socket_the_server_is_asked_over_tcp_at_its_port(self):
        probe = "cmdline postgres -c listen_addresses=127.0.0.1 -c port=33026 \n"
        instances, _skipped = self.discover(containers={"db": (probe, "PG_MAJOR=18\nPOSTGRES_PASSWORD=s3cret\n")})
        [instance] = instances
        self.assertEqual(instance["env"], {"PGHOST": "127.0.0.1", "PGPORT": "33026"})
        self.assertTrue(instance["endpoint"].startswith("TCP 127.0.0.1:33026"))
        self.assertNotIn("s3cret", repr(instance))

    def test_postmaster_pid_names_the_port_when_the_command_line_does_not(self):
        probe = "pidport 6000\ncmdline /usr/lib/postgresql/17/bin/postgres -D /data -c config_file=/etc/pg.conf \n"
        instances, _skipped = self.discover(containers={"db": (probe, "PG_MAJOR=17\n")})
        self.assertEqual(instances[0]["env"], {"PGHOST": "127.0.0.1", "PGPORT": "6000"})

    def test_the_skip_reason_names_what_was_tried(self):
        probe = "socket /var/run/postgresql/.s.PGSQL.33026\n"
        endpoint = "Socket /var/run/postgresql/.s.PGSQL.33026"
        instances, skipped = self.discover(containers={"db": (probe, "PG_MAJOR=18\n")}, refuse={endpoint})
        self.assertEqual(instances, [])
        self.assertEqual(skipped, [{
            "instance": "Docker-Container db",
            "reason": f"Is the server running locally? (versucht: {endpoint})",
        }])

    def test_ports_are_read_from_every_spelling_of_the_command_line(self):
        cases = {
            "postgres -c port=33026": "33026",
            "postgres -p 5433 -D /data": "5433",
            "postgres -p5434": "5434",
            "postgres --port=5435": "5435",
            "/usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main": None,
            "postgres -c listen_addresses=* -c shared_buffers=1GB": None,
        }
        for cmdline, port in cases.items():
            self.assertEqual(backup_job.postgres_port_from_cmdline(cmdline), port, cmdline)

    def test_lock_files_next_to_sockets_are_not_servers(self):
        self.assertEqual(
            backup_job.postgres_socket_ports(["/tmp/.s.PGSQL.5432.lock", "/tmp/.s.PGSQL.5432"]),
            [("5432", "/tmp")],
        )

    def test_container_environment_keeps_no_secret_values(self):
        listing = "PGPORT=33026\nPOSTGRES_PASSWORD=s3cret\nPOSTGRES_PASSWORD_FILE=\nAPI_KEY=abc\nPATH=/bin\n"
        with mock.patch.object(backup_job, "run", return_value=completed(stdout=listing)):
            env = backup_job.docker_container_env("db")
        self.assertEqual(env, {
            "PGPORT": "33026", "POSTGRES_PASSWORD": "***", "POSTGRES_PASSWORD_FILE": "", "API_KEY": "***",
            "PATH": "/bin",
        })


@unittest.skipUnless(shutil.which("sh"), "sh is required")
class DockerWrapperTests(unittest.TestCase):
    """The password is read inside the container and handed to the client by environment only."""

    def wrapped_env(self, environment):
        result = subprocess.run(
            ["sh", "-c", backup_job.POSTGRES_DOCKER_WRAPPER, "env"],
            env={"PATH": "/usr/bin:/bin", **environment}, capture_output=True, text=True, check=True,
        )
        return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)

    def test_password_comes_from_the_container_environment(self):
        env = self.wrapped_env({"POSTGRES_USER": "app", "POSTGRES_PASSWORD": "s3cret"})
        self.assertEqual((env["PGUSER"], env["PGPASSWORD"]), ("app", "s3cret"))

    def test_password_file_wins_over_the_variable(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("from-file\n")
        try:
            env = self.wrapped_env({"POSTGRES_PASSWORD_FILE": handle.name, "POSTGRES_PASSWORD": "other"})
        finally:
            Path(handle.name).unlink()
        self.assertEqual((env["PGUSER"], env["PGPASSWORD"]), ("postgres", "from-file"))

    def test_a_password_the_container_sets_itself_stays(self):
        env = self.wrapped_env({"PGPASSWORD": "own", "POSTGRES_PASSWORD": "other"})
        self.assertEqual(env["PGPASSWORD"], "own")

    def test_no_password_leaves_pgpassword_unset(self):
        self.assertNotIn("PGPASSWORD", self.wrapped_env({}))


class DataDirectoryTests(unittest.TestCase):
    def test_container_path_maps_to_the_longest_bind_mount(self):
        mounts = "/home/postgres\t/srv/other\n/home/postgres/pgdata\t/etc/compose/data/postgres\n"
        result = subprocess.CompletedProcess([], 0, stdout=mounts, stderr="")
        with mock.patch.object(backup_job, "run", return_value=result):
            self.assertEqual(
                backup_job.docker_host_path("db-1", "/home/postgres/pgdata/data"),
                str(Path("/etc/compose/data/postgres") / "data"),
            )

    def test_unmounted_container_path_has_no_host_path(self):
        result = subprocess.CompletedProcess([], 0, stdout="/var/log\t/srv/log\n", stderr="")
        with mock.patch.object(backup_job, "run", return_value=result):
            self.assertIsNone(backup_job.docker_host_path("db-1", "/var/lib/postgresql/data"))
            self.assertIn('(eq .Type "volume")', backup_job.run.call_args.args[0][3])

    def test_only_paths_below_a_source_are_excluded(self):
        excluded = ["/etc/compose/db/data", "/var/lib/postgresql/17/main", "/etc"]
        self.assertEqual(backup_job.excluded_below("/etc", excluded), ["compose/db/data"])
        self.assertEqual(backup_job.excluded_below("/home", excluded), [])

    def test_data_directories_stay_when_databases_are_not_dumped(self):
        instances = [dict(DOCKER, data_directory="/etc/compose/db/data")]
        enabled = {"backup": {"postgresql_databases_enabled": True}}
        disabled = {"backup": {"postgresql_databases_enabled": False, "postgresql_roles_enabled": True}}
        self.assertEqual(backup_job.dumped_data_directories(enabled, instances), ["/etc/compose/db/data"])
        self.assertEqual(backup_job.dumped_data_directories(disabled, instances), [])


def fake_server_query(instance, sql, database="postgres"):
    """Answers the queries of a backup like a TimescaleDB container would."""
    if "UNION ALL" in sql:
        raise RuntimeError("permission denied")  # pg_ident.conf is unreadable, so the whole query fails
    if "FROM pg_extension" in sql:
        if database == "app":
            return [["plpgsql", "1.0", "pg_catalog"], ["timescaledb", "2.30.2", "public"],
                    ["postgis", "3.5.2", "public"], ["postgis_topology", "3.5.2", "topology"]]
        return [["plpgsql", "1.0", "pg_catalog"]]
    if "FROM pg_settings WHERE source" in sql:
        return [["max_connections", "100", "", "configuration file"],
                ["max_locks_per_transaction", "256", "", "configuration file"],
                ["shared_buffers", "16384", "8kB", "configuration file"]]
    if "name = 'config_file'" in sql:
        return [["/var/lib/postgresql/data/postgresql.conf"]]
    if "name = 'hba_file'" in sql:
        return [["/var/lib/postgresql/data/pg_hba.conf"]]
    if "name = 'ident_file'" in sql:
        raise RuntimeError("permission denied")
    if "current_setting('data_directory')" in sql:
        return [["/var/lib/postgresql/data/" + sql.split("'/")[-1].rstrip("'")]]
    if "pg_read_binary_file" in sql:
        name = sql.split("/")[-1].split("'")[0]
        return [[base64.b64encode(f"# {name}\n".encode()).decode()]]
    raise AssertionError(f"unexpected query: {sql}")


class BackupTests(unittest.TestCase):
    def backup(self, cfg, instances, hashes=None, query=fake_server_query):
        recorded: list[tuple[list[str], str]] = []
        written: dict[str, tuple[str, int]] = {}

        def record(cfg, producer, destination, attempts, **kwargs):
            recorded.append((producer, destination))
            if hashes is not None:
                backup_job.RUN_CONTENT_HASHES[destination] = hashes.get(destination, "0" * 64)

        def remote(cfg, command, input_text=None, **kwargs):
            # Unpack what the target's tar would get.
            base = shlex.split(command)[-1]
            data = base64.b64decode(input_text)
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                for member in archive.getmembers():
                    content = archive.extractfile(member).read().decode()
                    written[f"{base}/{member.name}"] = (content, member.mode)

        with mock.patch.object(backup_job, "stream_compressed", record), \
                mock.patch.object(backup_job, "remote_file_size", return_value=10), \
                mock.patch.object(backup_job, "postgres_query", query), \
                mock.patch.object(backup_job, "ssh", remote), \
                mock.patch.dict(backup_job.RUN_CONTENT_HASHES, clear=True), \
                mock.patch.object(backup_job, "postgres_database_inventory",
                                  return_value=(["app", "postgres"], {"app": 100, "postgres": 5})):
            report = backup_job.backup_postgresql(cfg, "/run/20261204035501846", instances)
        return report, recorded, written

    def test_every_database_and_the_globals_land_per_instance(self):
        cfg = {"backup": {"postgresql_databases_enabled": True, "postgresql_roles_enabled": True}}
        report, recorded, _written = self.backup(cfg, [dict(DOCKER, version="17")])
        destinations = [destination for _producer, destination in recorded]
        self.assertEqual(destinations, [
            "/run/20261204035501846/postgresql/docker_db-1/globals.sql.zst",
            "/run/20261204035501846/postgresql/docker_db-1/databases/app.sql.zst",
            "/run/20261204035501846/postgresql/docker_db-1/databases/postgres.sql.zst",
        ])
        self.assertIn("--globals-only", recorded[0][0])
        self.assertIn("--dbname=dbname='app'", recorded[1][0])
        self.assertEqual(report["database_count"], 2)
        self.assertEqual(report["estimated_bytes"], 105)
        self.assertEqual(report["compressed_bytes"], 30)

    def test_the_manifest_names_extension_versions_and_changed_settings(self):
        cfg = {"backup": {"postgresql_databases_enabled": True, "postgresql_roles_enabled": True}}
        report, _recorded, _written = self.backup(cfg, [dict(DOCKER, version="17")])
        entry = report["instances"]["docker_db-1"]
        self.assertIn({"name": "timescaledb", "version": "2.30.2", "schema": "public"},
                      entry["databases"]["app"]["extensions"])
        self.assertEqual(entry["databases"]["postgres"]["extensions"],
                         [{"name": "plpgsql", "version": "1.0", "schema": "pg_catalog"}])
        self.assertIn({"name": "max_connections", "setting": "100", "unit": "", "source": "configuration file"},
                      entry["settings"])

    def test_the_configuration_is_saved_although_the_data_directory_is_left_out(self):
        cfg = {"backup": {"postgresql_databases_enabled": True, "postgresql_roles_enabled": False}}
        with self.assertLogs("raven-backup", level="WARNING") as logs:
            report, _recorded, written = self.backup(cfg, [dict(DOCKER, version="17")])
        base = "/run/20261204035501846/postgresql/docker_db-1/config/"
        self.assertEqual(written[base + "postgresql.conf"][0], "# postgresql.conf\n")
        self.assertEqual(written[base + "pg_hba.conf"][0], "# pg_hba.conf\n")
        self.assertEqual(written[base + "PG_VERSION"][0], "# PG_VERSION\n")
        self.assertNotIn(base + "pg_ident.conf", written)
        self.assertIn("pg_ident.conf nicht gesichert", logs.output[0])
        self.assertEqual(set(report["instances"]["docker_db-1"]["config_files"]),
                         {"postgresql.conf", "pg_hba.conf", "postgresql.auto.conf", "PG_VERSION"})

    def test_all_configuration_files_come_in_one_query_when_they_can(self):
        asked = []

        def readable(instance, sql, database="postgres"):
            asked.append(sql)
            if "UNION ALL" in sql:
                names = [part.split("'")[1] for part in sql.split("UNION ALL")]
                return [[name, base64.b64encode(f"# {name}\n".encode()).decode()] for name in names]
            return fake_server_query(instance, sql, database)

        cfg = {"backup": {"postgresql_databases_enabled": True, "postgresql_roles_enabled": False}}
        report, _recorded, written = self.backup(cfg, [dict(DOCKER, version="17")], query=readable)
        self.assertEqual(sum("pg_read_binary_file" in sql for sql in asked), 1)
        base = "/run/20261204035501846/postgresql/docker_db-1/config/"
        self.assertEqual(written[base + "pg_ident.conf"], ("# pg_ident.conf\n", 0o600))
        self.assertEqual(len(report["instances"]["docker_db-1"]["config_files"]), 5)

    def restore_script(self):
        cfg = {"backup": {"postgresql_databases_enabled": True, "postgresql_roles_enabled": True}}
        base = "/run/20261204035501846/postgresql/docker_db-1"
        hashes = {
            f"{base}/globals.sql.zst": hashlib.sha256(b"globals").hexdigest(),
            f"{base}/databases/app.sql.zst": hashlib.sha256(b"app").hexdigest(),
            f"{base}/databases/postgres.sql.zst": hashlib.sha256(b"postgres").hexdigest(),
        }
        _report, _recorded, written = self.backup(cfg, [dict(DOCKER, version="17")], hashes)
        text, mode = written[f"{base}/restore.sh"]
        self.assertEqual(mode, 0o700)
        return text

    def run_restore(self, text, *args, app=b"app"):
        """Run the script with stand-ins: psql logs what it gets, zstd only copies."""
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / "docker_db-1"
            (folder / "databases").mkdir(parents=True)
            (folder / "globals.sql.zst").write_bytes(b"globals")
            (folder / "databases" / "app.sql.zst").write_bytes(app)
            (folder / "databases" / "postgres.sql.zst").write_bytes(b"postgres")
            (folder / "restore.sh").write_text(text)
            tools = Path(root) / "bin"
            tools.mkdir()
            log = Path(root) / "psql.log"
            (tools / "zstd").write_text("#!/bin/sh\nexec cat \"$2\"\n")
            (tools / "fake-psql").write_text(
                "#!/bin/sh\n{ printf '%s|' \"$@\"; [ -t 0 ] || cat; echo; } >> \"$PSQL_LOG\"\n"
            )
            for tool in tools.iterdir():
                tool.chmod(0o755)
            environment = {
                "PATH": f"{tools}:/usr/bin:/bin", "PSQL": "fake-psql -U postgres", "PSQL_LOG": str(log),
            }
            result = subprocess.run(
                ["sh", str(folder / "restore.sh"), *args], env=environment,
                capture_output=True, text=True, stdin=subprocess.DEVNULL,
            )
            return result, log.read_text() if log.exists() else ""

    @unittest.skipUnless(shutil.which("sha256sum"), "sha256sum is required")
    def test_the_restore_script_rebuilds_timescaledb_in_the_source_version(self):
        result, log = self.run_restore(self.restore_script(), "app")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = log.strip().splitlines()
        self.assertIn("globals", calls[0])
        app = [line for line in calls if "dbname='app'" in line]
        steps = [line.split("-c|")[-1].rstrip("|") if "-c|" in line else "<dump>" for line in app]
        self.assertEqual(steps, [
            'CREATE EXTENSION IF NOT EXISTS "timescaledb" WITH SCHEMA "public" VERSION \'2.30.2\'',
            'CREATE EXTENSION IF NOT EXISTS "postgis" WITH SCHEMA "public" VERSION \'3.5.2\'',
            "SELECT timescaledb_pre_restore()",
            "<dump>",
            "SELECT timescaledb_post_restore()",
            "ANALYZE",
        ])
        self.assertTrue(any('CREATE DATABASE "app" TEMPLATE template0' in line for line in calls))
        self.assertTrue(all("ON_ERROR_STOP=1" in line for line in app))
        self.assertFalse(any("dbname='postgres'|" in line and "ANALYZE" in line for line in calls))

    @unittest.skipUnless(shutil.which("sha256sum"), "sha256sum is required")
    def test_without_names_every_database_but_postgres_is_restored(self):
        result, log = self.run_restore(self.restore_script())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CREATE DATABASE "app"', log)
        self.assertNotIn("dbname='postgres'", log)
        # Named explicitly, postgres goes into the database every cluster has.
        result, log = self.run_restore(self.restore_script(), "postgres")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('CREATE DATABASE "postgres"', log)
        self.assertIn("dbname='postgres'|postgres", log)

    @unittest.skipUnless(shutil.which("sha256sum"), "sha256sum is required")
    def test_the_restore_script_refuses_a_damaged_dump(self):
        result, log = self.run_restore(self.restore_script(), "app", app=b"damaged")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Pruefsumme falsch: databases/app.sql.zst", result.stderr)
        self.assertNotIn("CREATE DATABASE", log)

    def test_the_restore_script_names_the_settings_to_carry_over(self):
        text = self.restore_script()
        self.assertIn("#   max_connections = 100  (configuration file)", text)
        self.assertIn("#   shared_buffers = 16384 x 8kB  (configuration file)", text)
        self.assertIn("# Legt der Dump an, Version der Quelle: CREATE EXTENSION", text)
        syntax = subprocess.run(["sh", "-n"], input=text, text=True, capture_output=True)
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_disabled_policy_dumps_nothing(self):
        cfg = {"backup": {"postgresql_databases_enabled": False, "postgresql_roles_enabled": False}}
        with mock.patch.object(backup_job, "stream_compressed") as stream:
            report = backup_job.backup_postgresql(cfg, "/run", [DOCKER])
        stream.assert_not_called()
        self.assertEqual(report["database_count"], 0)

    def test_policy_snapshot_switches_postgresql(self):
        cfg = {"backup": {"mariadb_available": False}}
        backup_job.apply_command_policy(cfg, {"policy": {
            "id": 1, "name": "Standard", "paths": [],
            "postgresql_databases_enabled": True, "postgresql_roles_enabled": False,
        }})
        self.assertTrue(cfg["backup"]["postgresql_databases_enabled"])
        self.assertFalse(cfg["backup"]["postgresql_roles_enabled"])


class DumpDiagnosticsTests(unittest.TestCase):
    """TimescaleDB's catalog always makes pg_dump warn about circular foreign keys."""

    CURRENT = [
        "pg_dump: warning: there are circular foreign-key constraints on this table:",
        "pg_dump: detail: hypertable",
        "pg_dump: hint: You might not be able to restore the dump without using --disable-triggers or temporarily dropping the constraints.",
        "pg_dump: hint: Consider using a full dump instead of a --data-only dump to avoid this problem.",
        "pg_dump: warning: there are circular foreign-key constraints on this table:",
        "pg_dump: detail: continuous_agg",
    ]
    BEFORE_15 = [
        "pg_dump: warning: there are circular foreign-key constraints on this table:",
        "pg_dump:   chunk",
        "pg_dump: You might not be able to restore the dump without using --disable-triggers or temporarily dropping the constraints.",
        "pg_dump: Consider using a full dump instead of a --data-only dump to avoid this problem.",
    ]

    def test_circular_foreign_keys_alone_are_harmless(self):
        self.assertTrue(backup_job.harmless_dump_diagnostics(self.CURRENT))
        self.assertTrue(backup_job.harmless_dump_diagnostics(self.BEFORE_15))

    def test_anything_else_stays_a_warning(self):
        self.assertFalse(backup_job.harmless_dump_diagnostics(["pg_dump: warning: could not read file"]))
        self.assertFalse(backup_job.harmless_dump_diagnostics(self.CURRENT + ["raven: producer exit 1 toleriert"]))
        self.assertFalse(backup_job.harmless_dump_diagnostics(["pg_dump: detail: hypertable"]))


TAR = shutil.which("tar")


@unittest.skipUnless(TAR, "tar is required")
class TarExcludeTests(unittest.TestCase):
    def test_anchored_exclude_drops_exactly_the_data_directory(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root) / "etc"
            (base / "compose" / "db" / "data").mkdir(parents=True)
            (base / "compose" / "db" / "data" / "PG_VERSION").write_text("17")
            (base / "compose" / "db" / "init.sql").write_text("--")
            (base / "data").mkdir()
            (base / "data" / "keep").write_text("x")
            listing = subprocess.run(
                [TAR, "--anchored", "--no-wildcards", "--exclude=etc/compose/db/data",
                 "-C", root, "-cf", "-", "etc"],
                capture_output=True, check=True,
            )
            names = subprocess.run(
                [TAR, "-tf", "-"], input=listing.stdout, capture_output=True, check=True
            ).stdout.decode().split()
        self.assertIn("etc/compose/db/init.sql", names)
        self.assertIn("etc/data/keep", names)
        self.assertFalse(any(name.startswith("etc/compose/db/data") for name in names))


if __name__ == "__main__":
    unittest.main()
