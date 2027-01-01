"""What keeps a deployment from restarting the portal under a running job."""

from __future__ import annotations

import contextlib
import io
import re
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from portal_harness import PortalTestCase, hours_ago, portal_core

INSTALLER = Path(__file__).resolve().parents[1] / "deploy" / "remote-install.sh"


class ActiveRunTests(PortalTestCase):
    def active_runs(self) -> int:
        """Run the query of the installer against the database of the portal."""
        script = INSTALLER.read_text(encoding="utf-8")
        source = re.search(r"^active_runs\(\) \{\n.*?<<'PY'\n(.*?)^PY$", script, re.MULTILINE | re.DOTALL).group(1)
        output = io.StringIO()
        with mock.patch.object(sys, "argv", ["-", str(portal_core.DB_PATH)]), contextlib.redirect_stdout(output):
            exec(compile(source, str(INSTALLER), "exec"), {})
        return int(output.getvalue())

    def test_an_idle_portal_may_be_deployed(self):
        self.add_client("alpha", last_event="success", last_event_at=hours_ago(1))
        bravo = self.add_client("bravo", last_event="failure", last_event_at=hours_ago(1))
        self.add_command(bravo.id, "failure")
        self.add_command(bravo.id, "queued")
        self.assertEqual(self.active_runs(), 0)

    def test_a_backup_started_on_the_host_itself_counts(self):
        # Such a run has no command in the portal, only the start its agent reported.
        self.add_client("alpha", last_event="started", last_event_at=hours_ago(1))
        self.assertEqual(self.active_runs(), 1)

    def test_a_backup_the_portal_ordered_counts_once(self):
        alpha = self.add_client("alpha", last_event="started", last_event_at=hours_ago(1))
        self.add_command(alpha.id, "running")
        bravo = self.add_client("bravo", last_event="success", last_event_at=hours_ago(20))
        self.add_command(bravo.id, "claimed")
        self.assertEqual(self.active_runs(), 2)


class RollbackTests(unittest.TestCase):
    """A release that does not answer gives way to the former one, with the database it knew."""

    def test_the_database_goes_back_together_with_the_code(self):
        script = INSTALLER.read_text(encoding="utf-8")
        function = re.search(r"^copy_database\(\) \{\n.*?^\}$", script, re.MULTILINE | re.DOTALL).group(0)
        branch = re.search(r"^if ! wait_ready; then\n.*?^fi$", script, re.MULTILINE | re.DOTALL).group(0)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "venv" / "bin").mkdir(parents=True)
            (root / "venv" / "bin" / "python").symlink_to(sys.executable)
            database, before = root / "portal.db", root / "portal.db.pre-abc"
            with contextlib.closing(sqlite3.connect(before)) as connection, connection:
                connection.execute("CREATE TABLE state(value)")
                connection.execute("INSERT INTO state VALUES('before')")
            # The failed release leaves its changes in the write-ahead log as well.
            failed = sqlite3.connect(database)
            self.addCleanup(failed.close)
            failed.execute("PRAGMA journal_mode=WAL")
            failed.execute("CREATE TABLE state(value)")
            failed.execute("INSERT INTO state VALUES('after')")
            failed.commit()
            result = subprocess.run(["bash", "-c", f"""
set -euo pipefail
app={root} database={database} sha=abc previous=former tries=0
die() {{ echo "die: $*"; exit 1; }}
systemctl() {{ echo "systemctl $*"; }}
install_tree() {{ echo "install $1"; }}
wait_ready() {{ tries=$((tries + 1)); [ $tries -gt 1 ]; }}
{function}
{branch}
"""], capture_output=True, text=True)
            self.assertEqual(result.stdout.splitlines(), [
                "systemctl stop raven", "install former", "systemctl start raven", "die: Stand abc zurückgerollt"],
                result.stderr)
            self.assertEqual(result.returncode, 1)
            with contextlib.closing(sqlite3.connect(database)) as connection:
                self.assertEqual(connection.execute("SELECT value FROM state").fetchall(), [("before",)])


if __name__ == "__main__":
    unittest.main()
