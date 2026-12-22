"""What keeps a deployment from restarting the portal under a running job."""

from __future__ import annotations

import contextlib
import io
import re
import sys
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


if __name__ == "__main__":
    unittest.main()
