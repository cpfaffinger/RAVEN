"""The host's own MariaDB is looked for on every run, not taken from onboarding."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from test_agent_flow import POLL_URL, AgentTestCase, backup_job


class LocalServerDetectionTests(unittest.TestCase):
    def fake_proc(self, processes, own_namespace="mnt:[1]"):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        proc = Path(temporary.name)
        if own_namespace is not None:
            (proc / "self" / "ns").mkdir(parents=True)
            os.symlink(own_namespace, proc / "self" / "ns" / "mnt")
        for pid, (comm, namespace) in processes.items():
            (proc / str(pid) / "ns").mkdir(parents=True)
            (proc / str(pid) / "comm").write_text(comm + "\n", encoding="utf-8")
            os.symlink(namespace, proc / str(pid) / "ns" / "mnt")
        return proc

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs POSIX symlinks")
    def test_a_server_in_the_hosts_namespace_counts(self):
        proc = self.fake_proc({100: ("mariadbd", "mnt:[1]")})
        self.assertTrue(backup_job.host_runs_mariadb(proc))

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs POSIX symlinks")
    def test_a_server_in_a_container_does_not(self):
        proc = self.fake_proc({100: ("mariadbd", "mnt:[2]"), 200: ("postgres", "mnt:[1]")})
        self.assertFalse(backup_job.host_runs_mariadb(proc))

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "needs POSIX symlinks")
    def test_without_readable_namespaces_every_server_counts(self):
        proc = self.fake_proc({100: ("mysqld", "mnt:[2]")}, own_namespace=None)
        self.assertTrue(backup_job.host_runs_mariadb(proc))

    def test_an_installed_but_stopped_server_still_counts(self):
        with mock.patch.object(backup_job.Path, "exists", lambda path: str(path) == "/usr/sbin/mariadbd"), \
                mock.patch.object(backup_job, "host_runs_mariadb", return_value=False):
            self.assertEqual(backup_job.local_mariadb_server(), "/usr/sbin/mariadbd")

    def test_nothing_installed_and_nothing_running_is_no_server(self):
        with mock.patch.object(backup_job.Path, "exists", return_value=False), \
                mock.patch.object(backup_job, "host_runs_mariadb", return_value=False):
            self.assertIsNone(backup_job.local_mariadb_server())

    def test_mysql_names_stand_in_for_missing_mariadb_ones(self):
        found = {"mysql": "/usr/bin/mysql", "mysqldump": "/usr/bin/mysqldump"}
        with mock.patch.object(backup_job.shutil, "which", side_effect=lambda name, path=None: found.get(name)):
            self.assertEqual(backup_job.local_mariadb_tools(), ("/usr/bin/mysql", "/usr/bin/mysqldump"))


class PreflightTests(AgentTestCase):
    """oracle2: MariaDB was purged after onboarding, the config still says it is there."""

    def setUp(self):
        super().setUp()
        self.cfg["backup"].update({
            "mariadb_available": True, "mariadb_enabled": True,
            "mariadb_databases_enabled": True, "mariadb_users_enabled": True,
            "mariadb_policy_databases_enabled": True, "mariadb_policy_users_enabled": True,
        })
        self.start(mock.patch.object(backup_job, "docker_mariadb_instances", return_value=([], [])))
        self.start(mock.patch.object(backup_job, "postgres_instances", return_value=([], [])))
        self.start(mock.patch.dict(backup_job.LOCAL_MARIADB))
        self.query = self.start(mock.patch.object(
            backup_job, "mariadb_query",
            side_effect=lambda sql, **_: [["12.3.4-MariaDB"]] if "VERSION()" in sql else [["0"]],
        ))

    def test_a_removed_server_is_no_longer_required(self):
        with mock.patch.object(backup_job, "local_mariadb_server", return_value=None), \
                mock.patch.object(backup_job, "local_mariadb_tools") as tools:
            result = backup_job.preflight(self.cfg)
        tools.assert_not_called()
        self.query.assert_not_called()
        self.assertFalse(result["mariadb_enabled"])
        self.assertFalse(self.cfg["backup"]["mariadb_databases_enabled"])
        self.assertFalse(self.cfg["backup"]["mariadb_users_enabled"])

    def test_a_server_without_client_fails_and_names_the_client_package(self):
        with mock.patch.object(backup_job, "local_mariadb_server", return_value="/usr/sbin/mariadbd"), \
                mock.patch.object(backup_job, "local_mariadb_tools", return_value=(None, None)), \
                self.assertRaisesRegex(RuntimeError, r"--no-install-recommends --no-remove mariadb-client"):
            backup_job.preflight(self.cfg)

    def test_a_server_with_mysql_programs_uses_them_without_users(self):
        with mock.patch.object(backup_job, "local_mariadb_server", return_value="/usr/sbin/mariadbd"), \
                mock.patch.object(backup_job, "local_mariadb_tools",
                                  return_value=("/usr/bin/mysql", "/usr/bin/mysqldump")), \
                mock.patch.object(backup_job, "mariadb_dump_flavor", return_value="mysql"):
            result = backup_job.preflight(self.cfg)
        self.assertTrue(result["mariadb_enabled"])
        self.assertEqual(backup_job.LOCAL_MARIADB["client"], "/usr/bin/mysql")
        self.assertEqual(backup_job.LOCAL_MARIADB["dump"], "/usr/bin/mysqldump")
        self.assertEqual(backup_job.LOCAL_MARIADB["flavor"], "mysql")

    def test_a_server_installed_after_onboarding_is_backed_up(self):
        self.cfg["backup"].update({"mariadb_available": False, "mariadb_enabled": False,
                                   "mariadb_databases_enabled": False, "mariadb_users_enabled": False})
        with mock.patch.object(backup_job, "local_mariadb_server", return_value="/usr/sbin/mariadbd"), \
                mock.patch.object(backup_job, "local_mariadb_tools",
                                  return_value=("/usr/bin/mariadb", "/usr/bin/mariadb-dump")), \
                mock.patch.object(backup_job, "mariadb_dump_flavor", return_value="mariadb"):
            result = backup_job.preflight(self.cfg)
        self.assertTrue(result["mariadb_databases_enabled"] and result["mariadb_users_enabled"])
        self.assertEqual(backup_job.LOCAL_MARIADB["flavor"], "mariadb")


class PollTests(AgentTestCase):
    def test_the_poll_reports_what_the_host_has_now(self):
        self.cfg["backup"]["mariadb_available"] = True
        with mock.patch.object(backup_job, "local_mariadb_server", return_value=None):
            self.assertEqual(self.run_main("--poll"), 0)
        self.assertFalse(self.portal.bodies(POLL_URL)[-1]["mariadb_available"])


if __name__ == "__main__":
    unittest.main()
