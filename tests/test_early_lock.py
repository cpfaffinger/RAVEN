"""A --poll call ends before the heavy imports while a run holds the lock."""

import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from test_agent_flow import backup_job


@unittest.skipUnless(hasattr(backup_job.fcntl, "flock"), "flock needs POSIX")
class LeaveIfBusyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.lock = self.root / "agent.lock"
        self.lock.write_text("", encoding="utf-8")
        self.config = self.root / "agent.toml"
        self.write_config()

    def write_config(self, logging_section=""):
        self.config.write_text(
            f'[backup]\nlocal_lock_path = "{self.lock}"\n{logging_section}', encoding="utf-8",
        )

    def hold_lock(self):
        handle = open(self.lock, "a+", encoding="utf-8")
        self.addCleanup(handle.close)
        backup_job.fcntl.flock(handle.fileno(), backup_job.fcntl.LOCK_EX | backup_job.fcntl.LOCK_NB)

    def probe(self, *argv):
        output = io.StringIO()
        with mock.patch.object(backup_job.os, "_exit", side_effect=SystemExit) as leave, redirect_stdout(output):
            try:
                backup_job.leave_if_busy(["backup", *argv])
            except SystemExit:
                pass
        return leave, output.getvalue()

    def test_a_held_lock_ends_the_poll_and_says_so(self):
        self.hold_lock()
        leave, output = self.probe("--config", str(self.config), "--poll")
        leave.assert_called_once_with(0)
        self.assertIn("INFO Backup-Agent ist bereits aktiv; dieser Aufruf wird uebersprungen", output)

    def test_the_equals_form_of_config_is_understood(self):
        self.hold_lock()
        leave, _output = self.probe(f"--config={self.config}", "--poll")
        leave.assert_called_once_with(0)

    def test_a_quiet_log_level_keeps_the_skip_out_of_the_log(self):
        self.write_config('[logging]\nlevel = "WARNING"\n')
        self.hold_lock()
        leave, output = self.probe("--config", str(self.config), "--poll")
        leave.assert_called_once_with(0)
        self.assertEqual(output, "")

    def test_a_free_lock_lets_the_start_go_on_and_stays_free(self):
        leave, _output = self.probe("--config", str(self.config), "--poll")
        leave.assert_not_called()
        self.hold_lock()

    def test_only_poll_calls_are_ended(self):
        self.hold_lock()
        leave, _output = self.probe("--config", str(self.config))
        leave.assert_not_called()

    def test_without_config_or_lock_file_the_normal_start_decides(self):
        leave, _output = self.probe("--config", str(self.root / "missing.toml"), "--poll")
        leave.assert_not_called()
        os.remove(self.lock)
        leave, _output = self.probe("--config", str(self.config), "--poll")
        leave.assert_not_called()


class CronLineTests(unittest.TestCase):
    def test_cron_starts_no_second_agent_while_one_runs(self):
        from portal_harness import portal_routes_agent_api

        line = portal_routes_agent_api.agent_cron_line("tunnel")
        self.assertTrue(line.startswith(
            "* * * * * /usr/bin/flock -n -o -E 0 /run/raven-backup-cron-tunnel.lock /usr/bin/python3 -u /root/backup "
        ))
        # The bootstrap drops earlier lines of this job by these two names.
        self.assertIn("/root/backup", line)
        self.assertIn("backup-job.toml --poll >> /var/log/raven-backup.log 2>&1", line)


if __name__ == "__main__":
    unittest.main()
