import sys
import types
import unittest
from pathlib import Path
from unittest import mock


try:
    import fcntl  # noqa: F401
except ModuleNotFoundError:  # pragma: no cover - Windows test runner compatibility
    sys.modules["fcntl"] = types.ModuleType("fcntl")

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backupscript"))

import backup_job  # noqa: E402


class DumpCommandTests(unittest.TestCase):
    def producers(self, call) -> list[list[str]]:
        recorded: list[list[str]] = []

        def record(cfg, producer, destination, attempts):
            recorded.append(producer)

        with mock.patch.object(backup_job, "stream_compressed", record), \
                mock.patch.object(backup_job, "remote_file_size", return_value=0):
            call()
        return recorded

    def test_schema_dump_names_the_database_positionally(self):
        producer = self.producers(
            lambda: backup_job.dump_schema({}, "shop", "/run/db/shop", 2)
        )[0]
        self.assertNotIn("--databases", producer)
        self.assertEqual(producer[-1], "shop")
        for flag in ("--routines", "--events", "--triggers", "--no-data"):
            self.assertIn(flag, producer)

    def test_data_dump_names_the_database_positionally(self):
        producer = self.producers(
            lambda: backup_job.dump_database_data({}, "shop", "/run/db/shop", 2)
        )[0]
        self.assertNotIn("--databases", producer)
        self.assertEqual(producer[-1], "shop")
        self.assertIn("--no-create-info", producer)

    def test_table_fallback_names_database_and_table(self):
        rows = [("kunden",), ("rechnungen",)]
        with mock.patch.object(backup_job, "mariadb_query", return_value=rows):
            producers = self.producers(
                lambda: backup_job.dump_database_by_table({}, "shop", "/run/db/shop", 2)
            )
        self.assertEqual(len(producers), 2)
        for producer, table in zip(producers, ("kunden", "rechnungen")):
            self.assertNotIn("--databases", producer)
            self.assertEqual(producer[-2:], ["shop", table])

    def test_table_fallback_asks_for_system_versioned_tables_too(self):
        # SHOW FULL TABLES still calls them BASE TABLE, information_schema does not (MDEV-22049).
        # Once MariaDB aligns the two, their rows must not go missing without a word.
        with mock.patch.object(backup_job, "mariadb_query", return_value=[]) as query:
            backup_job.dump_database_by_table({}, "shop", "/run/db/shop", 2)
        statement = query.call_args.args[0]
        self.assertIn("'BASE TABLE'", statement)
        self.assertIn("'SYSTEM VERSIONED'", statement)
        self.assertNotIn("VIEW", statement)


class LiveSourceTests(unittest.TestCase):
    """Files that vanish while a live folder is read are normal and must not end the run."""

    def tool(self, returncode, stdout="", stderr=""):
        return mock.patch.object(
            backup_job.subprocess, "run",
            side_effect=lambda args, **_kwargs: backup_job.subprocess.CompletedProcess(args, returncode, stdout, stderr),
        )

    def test_a_vanished_file_does_not_spoil_the_size(self):
        with self.tool(1, "4096\t/home\n", "/usr/bin/du: cannot access '/home/x': No such file or directory"):
            self.assertEqual(backup_job.source_bytes("/home"), 4096)

    def test_a_missing_source_is_still_an_error(self):
        with self.tool(1, "", "/usr/bin/du: cannot access '/srv': No such file or directory"):
            with self.assertRaisesRegex(RuntimeError, "/srv"):
                backup_job.source_bytes("/srv")

    def test_a_name_that_is_no_utf8_does_not_stop_the_report(self):
        cfg = {"status": {"enabled": True, "endpoint": "https://portal.test/status", "token": "t"}}
        with mock.patch.object(backup_job.urllib.request, "urlopen") as urlopen:
            urlopen.return_value.__enter__.return_value.status = 200
            urlopen.return_value.__enter__.return_value.read.return_value = b"{}"
            self.assertTrue(backup_job.post_status(cfg, "success", {"file": "k\udcfcche"}))
            self.assertIn(b"k?che", urlopen.call_args.args[0].data)
            backup_job.status_api_post(cfg, "https://portal.test/logs", {"file": "k\udcfcche"})
            self.assertIn(b"k?che", urlopen.call_args.args[0].data)

    def rsync(self):
        cfg = {"backup": {"ssh_target": "target"}}
        backup_job.rsync_source(cfg, "/home", "/target/home", None, 1)

    def test_rsync_accepts_vanished_files(self):
        with self.tool(24) as called:
            self.rsync()
        self.assertEqual(called.call_count, 1)

    def test_rsync_still_fails_on_real_errors(self):
        for code in (12, 23, 255):
            with self.subTest(code), self.tool(code), self.assertRaises(RuntimeError):
                self.rsync()


if __name__ == "__main__":
    unittest.main()
