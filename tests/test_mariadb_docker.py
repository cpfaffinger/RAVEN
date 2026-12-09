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


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout=stdout, stderr=stderr)


class FakeDocker:
    """Answers the agent's docker calls for a set of containers and records every command."""

    def __init__(self, containers):
        # name -> dict(env=..., server=bool, probe=..., version=str | (stderr,))
        self.containers = containers
        self.commands: list[list[str]] = []

    def __call__(self, args, **kwargs):
        self.commands.append(args)
        if args[:2] == ["/usr/bin/docker", "inspect"]:
            return completed(stdout=self.containers[args[-1]]["env"])
        name = args[2]
        container = self.containers[name]
        if "grep -lxE" in args[-1]:
            return completed(0 if container.get("server", True) else 1)
        if args[-1] == backup_job.MARIADB_DOCKER_PROBE:
            return completed(stdout=container["probe"])
        if "--execute" in args:
            version = container["version"]
            if isinstance(version, tuple):
                if kwargs.get("check", True):
                    error = RuntimeError("Befehl fehlgeschlagen (1): docker exec ...")
                    error.stderr = version[0]
                    raise error
                return completed(1, stderr=version[0])
            return completed(stdout=f"{version}\n")
        raise AssertionError(f"unexpected command: {args}")

    def discover(self):
        with mock.patch.object(backup_job, "docker_container_names", return_value=sorted(self.containers)), \
                mock.patch.object(backup_job, "run", self):
            return backup_job.docker_mariadb_instances()


MARIADB_ENV = "MARIADB_VERSION=1:11.4.2\nMARIADB_ROOT_PASSWORD=s3cret\nPATH=/usr/bin\n"


class DiscoveryTests(unittest.TestCase):
    def test_container_is_reached_through_its_socket(self):
        docker = FakeDocker({"shop-db": {
            "env": MARIADB_ENV,
            "probe": "client mariadb\ndump mariadb-dump\nsocket /run/mysqld/mysqld.sock\n"
                     "socket /var/run/mysqld/mysqld.sock\n",
            "version": "11.4.2-MariaDB-ubu2404",
        }})
        instances, skipped = docker.discover()
        self.assertEqual(skipped, [])
        [instance] = instances
        self.assertEqual(instance["name"], "docker_shop-db")
        self.assertEqual(instance["label"], "Docker-Container shop-db")
        self.assertEqual(instance["connection"], ["--protocol=socket", "--socket=/run/mysqld/mysqld.sock"])
        self.assertEqual(instance["flavor"], "mariadb")
        command = backup_job.mariadb_command(instance, "dump", "--no-data", "shop")
        self.assertEqual(command[:4], ["/usr/bin/docker", "exec", "shop-db", "sh"])
        self.assertEqual(command[6:], [
            "mariadb-dump", "--protocol=socket", "--socket=/run/mysqld/mysqld.sock", "--no-data", "shop",
        ])
        # The password never leaves the container: not in a command, not in the instance.
        self.assertFalse(any("s3cret" in " ".join(args) for args in docker.commands + [command]))
        self.assertNotIn("s3cret", repr(instance))

    def test_server_options_name_the_socket_before_the_usual_paths(self):
        docker = FakeDocker({"bitnami": {
            "env": "MARIADB_ROOT_PASSWORD=x\n",
            "probe": "client mariadb\ndump mariadb-dump\nsocket /opt/bitnami/mariadb/tmp/mysql.sock\n"
                     "port 3306\nsocket /run/mysqld/mysqld.sock\n",
            "version": "11.4.2-MariaDB",
        }})
        [instance], _skipped = docker.discover()
        self.assertEqual(instance["connection"][1], "--socket=/opt/bitnami/mariadb/tmp/mysql.sock")

    def test_without_a_socket_the_server_is_asked_over_tcp_at_its_port(self):
        docker = FakeDocker({"legacy": {
            "env": "MYSQL_MAJOR=8.4\nMYSQL_ROOT_PASSWORD_FILE=/run/secrets/root\n",
            "probe": "client mysql\ndump mysqldump\nport 3307\n",
            "version": "8.4.3",
        }})
        [instance], skipped = docker.discover()
        self.assertEqual(skipped, [])
        self.assertEqual(instance["connection"], ["--protocol=tcp", "--host=127.0.0.1", "--port=3307"])
        self.assertTrue(instance["endpoint"].startswith("TCP 127.0.0.1:3307"))
        self.assertEqual((instance["client"], instance["dump"], instance["flavor"]), ("mysql", "mysqldump", "mysql"))

    def test_tcp_without_a_named_port_uses_3306(self):
        connection, _endpoint = backup_job.mariadb_connection(["client mariadb", "dump mariadb-dump"])
        self.assertEqual(connection, ["--protocol=tcp", "--host=127.0.0.1", "--port=3306"])

    def test_application_container_with_mysql_variables_is_not_a_server(self):
        docker = FakeDocker({"wordpress": {"env": "MYSQL_HOST=db\nMYSQL_PASSWORD=x\n", "server": False}})
        self.assertEqual(docker.discover(), ([], []))
        self.assertFalse(any(backup_job.MARIADB_DOCKER_PROBE in args for args in docker.commands))

    def test_container_without_a_dump_program_is_left_out(self):
        docker = FakeDocker({"slim": {"env": MARIADB_ENV, "probe": "client mariadb\nsocket /run/mysqld/mysqld.sock\n"}})
        self.assertEqual(docker.discover(), ([], []))

    def test_container_without_mariadb_variables_is_not_asked(self):
        docker = FakeDocker({"web": {"env": "PATH=/usr/bin\nPGDATA=/data\n"}})
        self.assertEqual(docker.discover(), ([], []))
        self.assertEqual(len(docker.commands), 1)

    def test_random_root_password_is_skipped_with_the_reason(self):
        docker = FakeDocker({"random": {
            "env": "MARIADB_VERSION=11.4\nMARIADB_RANDOM_ROOT_PASSWORD=yes\n",
            "probe": "client mariadb\ndump mariadb-dump\nsocket /run/mysqld/mysqld.sock\n",
            "version": ("ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: NO)",),
        }})
        instances, skipped = docker.discover()
        self.assertEqual(instances, [])
        [entry] = skipped
        self.assertEqual(entry["instance"], "Docker-Container random")
        self.assertIn("Access denied for user 'root'@'localhost'", entry["reason"])
        self.assertIn("versucht: Socket /run/mysqld/mysqld.sock", entry["reason"])
        self.assertIn("zufaellig erzeugt", entry["reason"])

    def test_missing_credentials_are_named_in_the_reason(self):
        docker = FakeDocker({"nopass": {
            "env": "MYSQL_VERSION=8.0\nMYSQL_ALLOW_EMPTY_PASSWORD=\n",
            "probe": "client mysql\ndump mysqldump\nport 3306\n",
            "version": ("ERROR 1045 (28000): Access denied for user 'root'@'127.0.0.1' (using password: NO)",),
        }})
        _instances, [entry] = docker.discover()
        self.assertIn("kein Root-Passwort im Container", entry["reason"])
        self.assertIn("TCP 127.0.0.1:3306", entry["reason"])

    def test_refusal_despite_a_password_does_not_claim_one_is_missing(self):
        docker = FakeDocker({"locked": {
            "env": MARIADB_ENV,
            "probe": "client mariadb\ndump mariadb-dump\nsocket /run/mysqld/mysqld.sock\n",
            "version": ("ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: YES)",),
        }})
        _instances, [entry] = docker.discover()
        self.assertNotIn("Root-Passwort", entry["reason"])
        self.assertNotIn("s3cret", entry["reason"])


@unittest.skipUnless(shutil.which("sh"), "sh is required")
class WrapperTests(unittest.TestCase):
    """The root password is read inside the container and reaches the client as MYSQL_PWD only."""

    def wrapped(self, environment):
        with tempfile.TemporaryDirectory() as root:
            client = Path(root) / "client"
            client.write_text('#!/bin/sh\necho "args=$*"\necho "pwd=${MYSQL_PWD-<unset>}"\n')
            client.chmod(0o755)
            result = subprocess.run(
                ["sh", "-c", backup_job.MARIADB_DOCKER_WRAPPER, str(client), "--protocol=socket", "shop"],
                env={"PATH": "/usr/bin:/bin", **environment}, capture_output=True, text=True, check=True,
            )
        return dict(line.split("=", 1) for line in result.stdout.splitlines())

    def test_root_password_from_the_variable(self):
        output = self.wrapped({"MARIADB_ROOT_PASSWORD": "s3cret"})
        self.assertEqual(output, {"args": "--user=root --protocol=socket shop", "pwd": "s3cret"})

    def test_mysql_password_file(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            handle.write("from file\n")
        try:
            output = self.wrapped({"MYSQL_ROOT_PASSWORD_FILE": handle.name, "MYSQL_ROOT_PASSWORD": "other"})
        finally:
            Path(handle.name).unlink()
        self.assertEqual(output["pwd"], "from file")

    def test_without_password_the_client_tries_socket_authentication(self):
        self.assertEqual(self.wrapped({})["pwd"], "<unset>")


SHOP = {
    "name": "docker_shop-db", "kind": "docker", "container": "shop-db", "label": "Docker-Container shop-db",
    "client": "mariadb", "dump": "mariadb-dump", "connection": ["--protocol=socket", "--socket=/run/mysqld/mysqld.sock"],
    "endpoint": "Socket /run/mysqld/mysqld.sock", "version": "11.4.2-MariaDB", "flavor": "mariadb",
}


class BackupTests(unittest.TestCase):
    def backup(self, cfg, instances, report=None):
        recorded: list[tuple[list[str], str]] = []

        def record(cfg, producer, destination, attempts, **kwargs):
            recorded.append((producer, destination))

        def query(sql, *, database=None, instance=None):
            self.assertIsNotNone(instance)
            if sql == "SHOW DATABASES":
                return [["shop"], ["mysql"], ["information_schema"]]
            if "GROUP BY table_schema" in sql:
                return [["shop", "1000"]]
            raise AssertionError(sql)

        report = report if report is not None else {
            "database_count": 0, "estimated_bytes": 0, "compressed_bytes": 0, "schema_compressed_bytes": 0,
            "data_compressed_bytes": 0, "data_file_count": 0, "split_database_count": 0,
            "users_and_grants_bytes": 0, "users_and_grants_statements": 0, "databases": {},
            "databases_enabled": False, "users_enabled": False, "disabled": True,
        }
        with mock.patch.object(backup_job, "stream_compressed", record), \
                mock.patch.object(backup_job, "remote_file_size", return_value=10), \
                mock.patch.object(backup_job, "mariadb_query", query), \
                mock.patch.object(backup_job, "ssh", return_value=completed(stdout="3\n")):
            backup_job.backup_mariadb_instances(cfg, "/run/20261209", instances, report)
        return report, recorded

    def test_container_dumps_land_beside_the_local_ones_in_the_same_format(self):
        # The host has no MariaDB of its own; the policy still asks for databases and users.
        cfg = {"backup": {
            "mariadb_available": False, "mariadb_databases_enabled": False, "mariadb_users_enabled": False,
            "mariadb_policy_databases_enabled": True, "mariadb_policy_users_enabled": True,
        }}
        report, recorded = self.backup(cfg, [SHOP])
        self.assertEqual([destination for _producer, destination in recorded], [
            "/run/20261209/mariadb/docker_shop-db/system/users-and-grants.sql.zst",
            "/run/20261209/mariadb/docker_shop-db/shop/schema.sql.zst",
            "/run/20261209/mariadb/docker_shop-db/shop/data.sql.zst",
        ])
        users, schema, data = (producer for producer, _destination in recorded)
        self.assertEqual(users[:3], ["/usr/bin/docker", "exec", "shop-db"])
        self.assertIn("--system=users", users)
        self.assertEqual(schema[-1], "shop")
        self.assertNotIn("--databases", data)
        self.assertEqual(report["database_count"], 1)
        self.assertEqual(report["compressed_bytes"], 30)
        self.assertEqual(report["users_and_grants_statements"], 3)
        self.assertTrue(report["databases_enabled"] and report["users_enabled"])
        self.assertNotIn("disabled", report)
        entry = report["instances"]["docker_shop-db"]
        self.assertEqual(entry["connection"], "Socket /run/mysqld/mysqld.sock")
        self.assertIn("shop", entry["databases"])

    def test_mysql_containers_skip_users_they_cannot_export(self):
        cfg = {"backup": {"mariadb_policy_databases_enabled": True, "mariadb_policy_users_enabled": True}}
        mysql = dict(SHOP, name="docker_legacy", dump="mysqldump", client="mysql", flavor="mysql")
        report, recorded = self.backup(cfg, [mysql])
        self.assertFalse(any("--system=users" in producer for producer, _destination in recorded))
        self.assertEqual(report["instances"]["docker_legacy"]["users_skipped_reason"],
                         "mysqldump kann Benutzer und Rechte nicht exportieren")

    def test_policy_without_mariadb_dumps_no_container(self):
        cfg = {"backup": {"mariadb_policy_databases_enabled": False, "mariadb_policy_users_enabled": False}}
        _report, recorded = self.backup(cfg, [SHOP])
        self.assertEqual(recorded, [])


class PolicyTests(unittest.TestCase):
    def test_containers_follow_the_policy_on_a_host_without_local_mariadb(self):
        cfg = {"backup": {"mariadb_available": False}}
        backup_job.apply_command_policy(cfg, {"policy": {
            "id": 1, "name": "Standard", "paths": [],
            "mariadb_databases_enabled": True, "mariadb_users_enabled": False,
        }})
        self.assertFalse(cfg["backup"]["mariadb_databases_enabled"])
        self.assertEqual(backup_job.mariadb_policy_flags(cfg["backup"]), (True, False))

    def test_older_configurations_fall_back_to_the_local_switches(self):
        self.assertEqual(
            backup_job.mariadb_policy_flags({"mariadb_databases_enabled": True, "mariadb_users_enabled": False}),
            (True, False),
        )


class MailTests(unittest.TestCase):
    def test_warning_names_skipped_servers_of_both_engines(self):
        cfg = {"notifications": {"mail_on_failure": True}}
        with mock.patch.object(backup_job, "notifications_enabled", return_value=True), \
                mock.patch.object(backup_job, "send_mail") as send:
            backup_job.notify_degraded(
                cfg, "20261209",
                [{"instance": "Docker-Container pg", "reason": "refused"}],
                [{"instance": "Docker-Container shop-db", "reason": "Access denied"}],
            )
        _cfg, subject, title, body = send.call_args.args
        self.assertEqual(title, "Backup ohne PostgreSQL und MariaDB-Instanzen")
        self.assertIn("MariaDB Docker-Container shop-db: Access denied", body)
        rows = dict(send.call_args.kwargs["report_rows"])
        self.assertEqual(rows["Nicht gesichert: PostgreSQL Docker-Container pg"], "refused")


if __name__ == "__main__":
    unittest.main()
