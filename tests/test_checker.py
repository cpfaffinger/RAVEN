import contextlib
import errno
import inspect
import io
import json
import os
import shutil
import signal
import sys
import tempfile
import types
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock


try:
    import pwd  # noqa: F401
except ModuleNotFoundError:  # pragma: no cover - Windows test runner compatibility
    sys.modules["pwd"] = types.ModuleType("pwd")

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import backup_check  # noqa: E402


# Mid-July and mid-day keep the naive run names clear of any DST switch.
NOW = datetime(2026, 7, 15, 12, 0, tzinfo=timezone.utc).astimezone()
MARKER = ".backup-ok"


class CheckerTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.temp = Path(temporary.name)
        self.home_root = self.temp / "home"
        self.home_root.mkdir()
        self.state_path = self.temp / "state.json"
        self.now = NOW
        self.cfg = {
            "monitor": {
                "home_root": str(self.home_root),
                "user_glob": "backup_*",
                "max_age_hours": 36,
                # Same list as install.sh: the 17-digit run ids need %f.
                "timestamp_formats": ["%Y%m%d", "%Y%m%d%H%M", "%Y%m%d%H%M%S", "%Y%m%d%H%M%S%f"],
                "require_ok_file_for_users": ["backup_*"],
                "ok_marker_name": MARKER,
                "incomplete_grace_hours": 6,
                "check_volume_change": False,
                "ssh_activity_for_mirrors": False,
                "volume_timeout_seconds": 1,
            },
            "smtp": {"enabled": True},
            "alerts": {"state_file": str(self.state_path), "reminder_hours": 24},
            "storage": {"enabled": False},
        }
        self.start(mock.patch.object(backup_check, "local_now", side_effect=lambda: self.now))
        self.getpwnam = self.start(
            mock.patch.object(backup_check.pwd, "getpwnam", side_effect=self.account, create=True)
        )

    def start(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def account(self, name):
        path = self.home_root / name
        if not path.is_dir():
            raise KeyError(name)
        return types.SimpleNamespace(pw_dir=str(path), pw_uid=path.stat().st_uid)

    def home(self, name="backup_web"):
        path = self.home_root / name
        path.mkdir(exist_ok=True)
        return path

    def run_name(self, hours_ago):
        return (self.now - timedelta(hours=hours_ago)).astimezone().strftime("%Y%m%d%H%M%S") + "000"

    def marked_run(self, home, hours_ago):
        run = home / self.run_name(hours_ago)
        run.mkdir()
        marker = run / MARKER
        marker.write_text(json.dumps({"status": "ok", "run_id": run.name}), encoding="utf-8")
        finished = (self.now - timedelta(hours=hours_ago)).timestamp()
        os.utime(marker, (finished, finished))
        return run

    def unmarked_run(self, home, hours_ago, marker_bytes=None):
        run = home / self.run_name(hours_ago)
        run.mkdir()
        (run / "manifest.json").write_text("{}", encoding="utf-8")
        if marker_bytes is not None:
            (run / MARKER).write_bytes(marker_bytes)
        touched = (self.now - timedelta(hours=hours_ago)).timestamp()
        os.utime(run, (touched, touched))
        return run

    def evaluate_one(self):
        results = backup_check.evaluate(self.cfg)
        self.assertEqual(len(results), 1)
        return results[0]


class EvaluateTests(CheckerTestCase):
    def test_a_fresh_run_with_a_valid_marker_is_ok(self):
        run = self.marked_run(self.home(), 2)
        result = self.evaluate_one()
        self.assertEqual((result.user, result.status, result.mode), ("backup_web", "OK", "timestamped"))
        self.assertEqual(result.age_hours, 2)
        self.assertIn(run.name, result.detail)

    def test_a_run_older_than_the_max_age_alarms(self):
        self.marked_run(self.home(), 37)
        result = self.evaluate_one()
        self.assertEqual(result.status, "STALE")
        self.assertEqual(result.age_hours, 37)

    def test_a_run_just_inside_the_max_age_is_ok(self):
        self.marked_run(self.home(), 35)
        self.assertEqual(self.evaluate_one().status, "OK")

    def test_a_run_without_marker_is_not_counted(self):
        self.unmarked_run(self.home(), 2)
        result = self.evaluate_one()
        self.assertEqual(result.status, "STALE")
        self.assertIsNone(result.latest)
        self.assertIn("kein vollstaendiger", result.detail)

    def test_an_unmarked_run_does_not_shadow_the_last_complete_one(self):
        home = self.home()
        self.marked_run(home, 20)
        self.unmarked_run(home, 2)
        result = self.evaluate_one()
        self.assertEqual(result.status, "OK")
        self.assertEqual(result.age_hours, 20)

    def test_an_unmarked_newest_run_alarms_after_the_grace_period(self):
        home = self.home()
        self.marked_run(home, 20)
        self.unmarked_run(home, 7)
        result = self.evaluate_one()
        self.assertEqual(result.status, "ERROR")
        self.assertIn("unvollstaendig", result.detail)

    def test_ignored_accounts_are_skipped(self):
        self.marked_run(self.home("backup_web"), 2)
        self.home("backup_archive")  # no system account: would be an ERROR if it were looked at
        self.cfg["monitor"]["ignore"] = ["backup_archive"]
        self.assertEqual([result.user for result in backup_check.evaluate(self.cfg)], ["backup_web"])
        self.assertNotIn(mock.call("backup_archive"), self.getpwnam.call_args_list)

    def test_a_home_without_system_account_alarms(self):
        self.home("backup_web")
        self.getpwnam.side_effect = KeyError("backup_web")
        result = self.evaluate_one()
        self.assertEqual((result.status, result.mode), ("ERROR", "account"))

    def test_a_corrupt_marker_does_not_count(self):
        name = self.run_name(2)
        cases = {
            "not json": b"{broken",
            "not utf-8": b"\xff\xfe\xff",
            "not an object": b"[]",
            "null": b"null",
            "wrong status": json.dumps({"status": "failed", "run_id": name}).encode(),
            "other run id": json.dumps({"status": "ok", "run_id": "20200101000000000"}).encode(),
        }
        for label, content in cases.items():
            with self.subTest(label):
                home = self.home("backup_case")
                self.unmarked_run(home, 2, marker_bytes=content)
                result = self.evaluate_one()
                self.assertEqual(result.status, "STALE")
                self.assertIsNone(result.latest)
                (home / name / MARKER).unlink()
                (home / name / "manifest.json").unlink()
                (home / name).rmdir()


class ElsewhereTests(CheckerTestCase):
    """Servers whose backups lie at a storage target."""

    def judge(self, **values):
        server = {"name": "backup_web", "max_age_hours": 36, "place": "box", "last_success_at": None, **values}
        return backup_check.server_results([server], backup_check.local_now())[0]

    def test_the_age_at_the_target_decides(self):
        now = backup_check.local_now()
        fresh = self.judge(last_success_at=(now - timedelta(hours=5)).isoformat())
        self.assertEqual((fresh.user, fresh.status, round(fresh.age_hours)), ("backup_web", "OK", 5))
        old = self.judge(last_success_at=(now - timedelta(hours=40)).isoformat())
        self.assertEqual(old.status, "STALE")
        self.assertIn("box", old.detail)
        self.assertEqual(self.judge().status, "STALE")
        failed = self.judge(last_success_at=now.isoformat(), transfer_error="kein Platz")
        self.assertEqual(failed.status, "ERROR")
        self.assertIn("kein Platz", failed.detail)

    def test_the_home_of_such_a_server_says_nothing(self):
        cfg = {"monitor": {"home_root": str(self.home_root), "registered_users": ["backup_web"], "check_volume_change": False,
                           "ssh_activity_for_mirrors": False}}
        self.assertEqual([item.user for item in backup_check.evaluate(cfg)], ["backup_web"])
        self.assertEqual(backup_check.evaluate(cfg, None, frozenset({"backup_web"})), [])


class RetentionTests(CheckerTestCase):
    def setUp(self):
        super().setUp()
        self.cfg["cleanup"] = {
            "enabled": True,
            "snapshot_name_digits": 17,
            "snapshot_retention_days": 7,
            "minimum_snapshots_to_keep": 2,
            "incomplete_snapshot_retention_hours": 48,
            "legacy_file_retention_days": 5,
        }
        self.measure = self.start(
            mock.patch.object(backup_check, "measure_volume_bytes", return_value=1000)
        )

    def cleanup(self, *, dry_run=False):
        return backup_check.cleanup_backups(self.cfg, dry_run=dry_run, ignore_run_hour=True)

    def test_the_newest_marked_runs_stay_even_when_expired(self):
        home = self.home()
        oldest = self.marked_run(home, 30 * 24)
        middle = self.marked_run(home, 20 * 24)
        newest = self.marked_run(home, 10 * 24)
        result = self.cleanup()
        self.assertEqual(result.status, "OK")
        self.assertFalse(oldest.exists())
        self.assertTrue(middle.exists())
        self.assertTrue(newest.exists())
        self.assertIn("1 erfolgreiche Snapshots", result.detail)
        self.assertEqual(result.volume_bytes, 1000)

    def test_only_expired_runs_beyond_the_minimum_go(self):
        home = self.home()
        expired = self.marked_run(home, 8 * 24)
        kept = [self.marked_run(home, days * 24) for days in (6, 2, 1)]
        self.cleanup()
        self.assertFalse(expired.exists())
        self.assertTrue(all(run.exists() for run in kept))

    def test_incomplete_runs_go_only_after_the_limit(self):
        home = self.home()
        self.marked_run(home, 24)
        old = self.unmarked_run(home, 49)
        young = self.unmarked_run(home, 47)
        result = self.cleanup()
        self.assertFalse(old.exists())
        self.assertTrue(young.exists())
        self.assertIn("1 unvollstaendige", result.detail)

    def test_a_run_whose_marker_is_too_large_to_read_stays(self):
        # It lists the checksum of every table, so a real one can outgrow the limit.
        home = self.home()
        runs = [self.marked_run(home, days * 24) for days in (1, 20, 30)]
        large = self.marked_run(home, 5 * 24)
        with (large / MARKER).open("a", encoding="utf-8") as handle:
            handle.write(" " * 200)
        old = (self.now - timedelta(days=5)).timestamp()
        os.utime(large, (old, old))
        with mock.patch.object(backup_check, "RUN_FILE_LIMIT", 150):
            result = self.cleanup()
        self.assertTrue(large.exists())
        self.assertEqual(result.status, "ERROR")
        self.assertIn(large.name, result.detail)
        self.assertEqual([run.exists() for run in runs], [True, True, False])

    def test_a_corrupt_marker_gets_no_protected_slot(self):
        self.cfg["cleanup"]["minimum_snapshots_to_keep"] = 1
        name = self.run_name(72)
        cases = {
            "backup_broken": b"{broken",
            "backup_failed": json.dumps({"status": "failed", "run_id": name}).encode(),
            "backup_foreign": json.dumps({"status": "ok", "run_id": "20200101000000000"}).encode(),
        }
        for user, content in cases.items():
            with self.subTest(user):
                home = self.home(user)
                older = self.marked_run(home, 30 * 24)
                last_complete = self.marked_run(home, 20 * 24)
                corrupt = self.unmarked_run(home, 72, marker_bytes=content)
                self.cleanup()
                self.assertFalse(corrupt.exists())
                self.assertFalse(older.exists())
                self.assertTrue(last_complete.exists())

    def test_dry_run_deletes_nothing_but_reports_the_same(self):
        home = self.home()
        runs = [self.marked_run(home, days * 24) for days in (30, 20, 10)]
        incomplete = self.unmarked_run(home, 72)
        legacy = home / "old.sql"
        legacy.write_text("dump", encoding="utf-8")
        old = (self.now - timedelta(days=30)).timestamp()
        os.utime(legacy, (old, old))
        empty = home / "empty"
        empty.mkdir()

        result = self.cleanup(dry_run=True)

        self.assertTrue(all(run.exists() for run in runs))
        self.assertTrue(incomplete.exists())
        self.assertTrue(legacy.exists())
        self.assertTrue(empty.exists())
        self.assertIn("Cleanup-Dry-Run", result.detail)
        self.assertIn("1 erfolgreiche Snapshots, 1 unvollstaendige", result.detail)
        self.assertEqual(result.volume_bytes, 2000 + len("dump"))

    def test_an_invalid_retention_is_an_error_and_deletes_nothing(self):
        home = self.home()
        self.cfg["cleanup"]["policy_by_user"] = {"backup_web": {"enabled": True, "retention_days": 0}}
        runs = [self.marked_run(home, days * 24) for days in (30, 20, 10)]
        result = self.cleanup()
        self.assertEqual(result.status, "ERROR")
        self.assertTrue(all(run.exists() for run in runs))

    def test_old_dumps_in_the_current_mirror_survive(self):
        # The legacy sweep must stay out of current/, or
        # a synced *.sql or *.gz whose source mtime is older than
        # legacy_file_retention_days disappears from the mirror every night,
        # although the manual promises that retention never touches current/.
        synced = self.home() / "current" / "www"
        synced.mkdir(parents=True)
        dump = synced / "shop.sql"
        dump.write_text("dump", encoding="utf-8")
        old = (self.now - timedelta(days=30)).timestamp()
        os.utime(dump, (old, old))
        self.cleanup()
        self.assertTrue(dump.exists())

    def old(self, path):
        """Create a file, or an empty directory for a name without a dot, that is due for the legacy sweep."""
        path.parent.mkdir(parents=True, exist_ok=True)
        if "." in path.name:
            path.write_text("dump", encoding="utf-8")
        else:
            path.mkdir()
        due = (self.now - timedelta(days=30)).timestamp()
        os.utime(path, (due, due))
        return path

    def test_old_dumps_and_emptied_folders_go_outside_the_runs(self):
        home = self.home()
        run = self.marked_run(home, 24)
        kept = [self.old(run / "dump.sql"), self.old(home / "notes" / "readme.txt")]
        young = home / "young.sql"
        young.write_text("dump", encoding="utf-8")
        link = home / "link.sql"
        link.symlink_to(kept[1])
        gone = [self.old(home / "a" / "b" / "old.tgz"), self.old(home / "old.sql"), self.old(home / "c" / "empty")]
        result = self.cleanup()
        self.assertEqual(result.status, "OK")
        self.assertIn("2 Legacy-Dateien und 4 leere Ordner", result.detail)
        self.assertEqual(result.volume_bytes, 8)
        self.assertFalse(any(path.exists() for path in [*gone, home / "a", home / "c"]))
        self.assertTrue(all(path.exists() for path in [*kept, young, link]))

    def test_a_folder_swapped_for_a_link_leads_no_deletion_out_of_the_home(self):
        # The account can rename its folders while root works through them.
        home = self.home("backup_evil")
        victim = self.home("backup_victim") / "current"
        names = [f"{index}.sql" for index in range(4)]
        for name in names:
            self.old(home / "old" / name)
            self.old(victim / name)
        real_unlink = os.unlink

        def unlink(path, *, dir_fd=None):
            real_unlink(path, dir_fd=dir_fd)
            if not (home / "old").is_symlink():
                (home / "old").rename(home / "moved")
                (home / "old").symlink_to(victim)

        with mock.patch.object(os, "unlink", unlink):
            self.cleanup()
        self.assertTrue((home / "old").is_symlink())
        self.assertEqual(sorted(path.name for path in victim.iterdir()), names)

    def test_an_empty_folder_outside_the_home_survives_the_same_swap(self):
        home = self.home("backup_evil")
        victim = self.home("backup_victim") / "current"
        self.old(home / "run" / "sshd")
        self.old(victim / "sshd")
        real_rmdir = os.rmdir

        def rmdir(path, *, dir_fd=None):
            if not (home / "run").is_symlink():
                (home / "run").rename(home / "moved")
                (home / "run").symlink_to(victim)
            real_rmdir(path, dir_fd=dir_fd)

        with mock.patch.object(os, "rmdir", rmdir):
            self.cleanup()
        self.assertTrue((home / "run").is_symlink())
        self.assertTrue((victim / "sshd").is_dir())

    def test_a_copy_that_runs_meanwhile_is_no_error(self):
        # An agentless source may write into current_copy/ during the sweep.
        home = self.home()
        self.old(home / "current_copy" / "gone" / "old.sql")
        self.old(home / "current_copy" / "refilled")
        real_open, real_rmdir = os.open, os.rmdir

        def open_folder(path, flags, *args, **kwargs):
            if path == "gone":
                shutil.rmtree(home / "current_copy" / "gone")
            return real_open(path, flags, *args, **kwargs)

        def rmdir(path, *, dir_fd=None):
            if path == "refilled":
                (home / "current_copy" / "refilled" / "new.txt").write_text("new", encoding="utf-8")
            real_rmdir(path, dir_fd=dir_fd)

        with mock.patch.object(os, "open", open_folder), mock.patch.object(os, "rmdir", rmdir):
            result = self.cleanup()
        self.assertEqual((result.status, result.detail.count("Fehler")), ("OK", 0))
        self.assertTrue((home / "current_copy" / "refilled" / "new.txt").exists())

    def test_folders_nested_too_deep_keep_the_rest_of_the_home_in_the_sweep(self):
        # The order of a folder is up to the file system, so there are dumps on both sides of the deep one.
        home = self.home()
        dumps = [self.old(home / f"before{index}" / "old.sql") for index in range(10)]
        (home / "deep" / "/".join("d" * 400)).mkdir(parents=True)
        dumps += [self.old(home / f"after{index}" / "old.sql") for index in range(10)]
        limit = sys.getrecursionlimit()
        sys.setrecursionlimit(len(inspect.stack(0)) + 200)
        try:
            result = self.cleanup()
        finally:
            sys.setrecursionlimit(limit)
        self.assertEqual(result.status, "ERROR")
        self.assertFalse(any(dump.exists() for dump in dumps))

    def test_an_account_that_breaks_the_cleanup_costs_only_itself(self):
        self.home("backup_a_broken")
        home = self.home("backup_web")
        expired = [self.marked_run(home, days * 24) for days in (30, 20, 10)][0]
        self.cfg["cleanup"]["policy_by_user"] = {"backup_a_broken": {"enabled": True, "retention_days": "soon"}}
        result = self.cleanup()
        self.assertEqual(result.status, "ERROR")
        self.assertIn("backup_a_broken", result.detail)
        self.assertFalse(expired.exists())

    def test_a_name_that_is_no_utf8_does_not_end_the_report(self):
        self.old(self.home() / os.fsdecode(b"caf\xe9.sql"))
        with mock.patch.object(os, "unlink", side_effect=PermissionError(13, "denied")):
            result = self.cleanup()
        self.assertEqual(result.status, "ERROR")
        self.assertIn(b"caf", result.detail.encode("utf-8"))

    def test_an_archive_under_ignore_is_left_alone(self):
        self.cfg["monitor"]["ignore"] = ["backup_archive"]
        archive = self.home("backup_archive")
        runs = [self.marked_run(archive, days * 24) for days in (40, 30, 20, 10)]
        dump = self.old(archive / "old.sql")
        self.cleanup()
        self.assertTrue(all(path.exists() for path in [*runs, dump]))

    def test_a_policy_still_applies_to_an_account_that_is_only_not_monitored(self):
        self.cfg["monitor"]["ignore"] = ["backup_web"]
        self.cfg["cleanup"]["policy_by_user"] = {
            "backup_web": {"enabled": True, "retention_days": 7, "minimum_snapshots_to_keep": 1}
        }
        home = self.home()
        expired = self.marked_run(home, 20 * 24)
        self.marked_run(home, 24)
        self.cleanup()
        self.assertFalse(expired.exists())


class MainTestCase(CheckerTestCase):
    def setUp(self):
        super().setUp()
        self.start(mock.patch.object(backup_check, "load_config", side_effect=lambda *_: self.cfg))
        self.start(mock.patch.object(backup_check, "CONFIG_DISPLAY", backup_check.CONFIG_DISPLAY))
        self.start(mock.patch.object(backup_check.socket, "getfqdn", return_value="target.test"))
        self.start(mock.patch.object(backup_check.socket, "gethostname", return_value="target"))
        self.send_mail = self.start(mock.patch.object(backup_check, "send_mail"))

    def check(self, *flags):
        argv = ["backup_check.py", "--config", "backup-check.toml", *flags]
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
            return backup_check.main()

    def state(self):
        return json.loads(self.state_path.read_text(encoding="utf-8"))["users"]

    def subjects(self):
        return [call.args[1] for call in self.send_mail.call_args_list]

    def bodies(self):
        return [call.args[2] for call in self.send_mail.call_args_list]


class NotificationTests(MainTestCase):
    def setUp(self):
        super().setUp()
        self.marked_run(self.home(), 40)

    def test_the_first_problem_notifies(self):
        self.assertEqual(self.check(), 1)
        self.assertEqual(len(self.subjects()), 1)
        self.assertIn("[Backup-ALARM]", self.subjects()[0])
        self.assertIn("[STALE] backup_web", self.bodies()[0])
        entry = self.state()["backup_web"]
        self.assertEqual(entry["status"], "STALE")
        self.assertEqual(entry["last_notice"], self.now.timestamp())

    def test_a_repeat_within_reminder_hours_stays_silent(self):
        self.check()
        first_notice = self.state()["backup_web"]["last_notice"]
        self.send_mail.reset_mock()
        self.now += timedelta(hours=23)
        self.assertEqual(self.check(), 1)
        self.send_mail.assert_not_called()
        self.assertEqual(self.state()["backup_web"]["last_notice"], first_notice)

    def test_after_reminder_hours_it_notifies_again(self):
        self.check()
        self.send_mail.reset_mock()
        self.now += timedelta(hours=24)
        self.assertEqual(self.check(), 1)
        self.assertEqual(len(self.subjects()), 1)
        self.assertIn("[Backup-ALARM]", self.subjects()[0])
        self.assertEqual(self.state()["backup_web"]["last_notice"], self.now.timestamp())

    def test_recovery_notifies_once(self):
        self.check()
        self.send_mail.reset_mock()
        self.marked_run(self.home(), 1)
        self.assertEqual(self.check(), 0)
        self.assertEqual(len(self.subjects()), 1)
        self.assertIn("wieder aktuell", self.subjects()[0])
        self.assertIn("[OK] backup_web", self.bodies()[0])

        self.send_mail.reset_mock()
        self.assertEqual(self.check(), 0)
        self.send_mail.assert_not_called()


class CleanupHourTests(MainTestCase):
    """The retention runs once a day from its hour on, however rarely the checker runs."""

    def setUp(self):
        super().setUp()
        self.cfg["cleanup"] = {
            "enabled": True, "run_hour": 23, "snapshot_retention_days": 7, "minimum_snapshots_to_keep": 1,
        }
        self.now = self.at(15, 12)
        self.marked_run(self.home(), 1)
        self.cleanup = self.start(mock.patch.object(
            backup_check, "cleanup_backups", side_effect=lambda *_args, **_kwargs: backup_check.Result(
                "BACKUP_TARGET_CLEANUP", "OK", "cleanup", None, 0, "aufgeraeumt")))

    @staticmethod
    def at(day, hour, minute=0):
        return NOW.replace(day=day, hour=hour, minute=minute, second=5)

    def cleaned_at(self, *moments):
        cleaned = []
        for moment in moments:
            self.now = moment
            self.cleanup.reset_mock()
            self.check()
            if self.cleanup.called:
                cleaned.append(moment)
        return cleaned

    def test_an_hourly_checker_cleans_up_in_the_hour(self):
        moments = [self.at(15, hour) for hour in range(12, 24)] + [self.at(16, hour) for hour in range(24)]
        self.assertEqual(self.cleaned_at(*moments), [self.at(15, 23), self.at(16, 23)])

    def test_a_short_interval_cleans_up_once(self):
        moments = [self.at(15, 23, minute) for minute in range(0, 60, 5)]
        self.assertEqual(self.cleaned_at(*moments), [self.at(15, 23)])

    def test_a_missed_hour_is_made_up_for(self):
        moments = (self.at(15, 23), self.at(16, 22, 59), self.at(17, 0), self.at(17, 1))
        self.assertEqual(self.cleaned_at(*moments), [self.at(15, 23), self.at(17, 0)])

    def test_a_checker_that_never_runs_in_the_hour_still_cleans_up(self):
        moments = [self.at(day, 8) for day in range(15, 19)]
        self.assertEqual(self.cleaned_at(*moments), moments[1:])

    def test_a_dry_run_shows_the_cleanup_and_does_not_count(self):
        self.check("--dry-run")
        self.assertTrue(self.cleanup.call_args.kwargs["dry_run"])
        self.assertEqual(self.cleaned_at(self.at(15, 23)), [self.at(15, 23)])


class StateFileTests(unittest.TestCase):
    def test_an_unusable_state_starts_over(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            for text in ("", "[]", "null", "{", '{"users": []}', b"\xff\xfe"):
                with self.subTest(text):
                    path.write_bytes(text if isinstance(text, bytes) else text.encode())
                    self.assertEqual(backup_check.load_state(path), {"users": {}})
            path.write_text("{}")
            self.assertEqual(backup_check.load_state(path).get("users", {}), {})


class RemovedServerTests(MainTestCase):
    """The portal promises to leave the home of a removed server alone until somebody deletes it."""

    def setUp(self):
        super().setUp()
        self.cfg["cleanup"] = {
            "enabled": True, "run_hour": self.now.hour, "snapshot_retention_days": 7,
            "minimum_snapshots_to_keep": 2, "legacy_file_retention_days": 5,
        }
        self.start(mock.patch.object(backup_check, "measure_volume_bytes", return_value=1000))
        self.runs = {
            name: [self.marked_run(self.home(name), days * 24) for days in (40, 30, 20, 1)]
            for name in ("backup_web", "backup_removed")
        }

    def left(self, name):
        return sum(run.exists() for run in self.runs[name])

    def test_the_daily_cleanup_stays_with_the_servers_of_the_portal(self):
        self.cfg["cleanup"]["policy_by_user"] = {
            "backup_web": {"enabled": True, "retention_days": 7, "minimum_snapshots_to_keep": 1}
        }
        self.check("--cleanup-json-file", "cleanup.json")
        self.assertEqual((self.left("backup_web"), self.left("backup_removed")), (1, 4))
        self.assertEqual(self.state()["BACKUP_TARGET_CLEANUP"]["status"], "OK")

    def test_the_last_removed_server_does_not_bring_the_global_values_back(self):
        self.cfg["cleanup"]["policy_by_user"] = {}
        self.check("--cleanup-json-file", "cleanup.json")
        self.assertEqual((self.left("backup_web"), self.left("backup_removed")), (4, 4))

    def test_without_the_portal_the_global_values_apply_to_every_account(self):
        self.check()
        self.assertEqual((self.left("backup_web"), self.left("backup_removed")), (2, 2))


class HostileHomeTests(MainTestCase):
    """A home belongs to its source server; whatever lies there may only cost that account its status."""

    DEEP = b"[" * 200_000

    def setUp(self):
        super().setUp()
        self.cfg["monitor"]["check_volume_change"] = True
        self.start(mock.patch.object(backup_check, "measure_volume_bytes", return_value=1000))
        self.marked_run(self.home("backup_overdue"), 100)
        self.evil = self.home("backup_evil")
        self.previous = self.marked_run(self.evil, 26)
        self.latest = self.marked_run(self.evil, 2)

    @contextlib.contextmanager
    def within(self, seconds):
        """Fail instead of hanging. A BaseException passes every handler of the checker."""
        class Blocked(BaseException):
            pass

        def expired(*_args):
            raise Blocked

        previous = signal.signal(signal.SIGALRM, expired)
        signal.setitimer(signal.ITIMER_REAL, seconds)
        try:
            yield
        except Blocked:
            self.fail(f"the checker still waited after {seconds} s")
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    def assert_the_other_account_still_alarms(self, *, evil):
        self.state_path.unlink(missing_ok=True)
        self.send_mail.reset_mock()
        with self.within(5):
            self.assertEqual(self.check("--verbose"), 1)
        self.assertEqual(self.state()["backup_overdue"]["status"], "STALE")
        self.assertEqual(self.state()["backup_evil"]["status"], evil)
        self.assertEqual(len(self.subjects()), 1)
        self.assertIn("[STALE] backup_overdue", self.bodies()[0])

    def test_a_manifest_that_is_no_report_falls_back_to_the_measured_size(self):
        cases = {
            "a list": b"[]",
            "nested too deep": self.DEEP,
            "size with 400 digits": b'{"protected_logical_bytes": 1' + b"0" * 400 + b"}",
            "size with 5000 digits": b'{"protected_logical_bytes": 1' + b"0" * 5000 + b"}",
            "size is a truth value": b'{"protected_logical_bytes": true}',
        }
        for label, content in cases.items():
            with self.subTest(label):
                for run in (self.previous, self.latest):
                    (run / "manifest.json").write_bytes(content)
                self.assert_the_other_account_still_alarms(evil="OK")
                self.assertEqual(self.state()["backup_evil"]["result"]["volume_bytes"], 1000)

    def test_a_marker_that_is_no_report_does_not_count(self):
        for label, content in {"nested too deep": self.DEEP, "5000 digits": b"1" * 5000}.items():
            with self.subTest(label):
                for run in (self.previous, self.latest):
                    (run / MARKER).write_bytes(content)
                self.assert_the_other_account_still_alarms(evil="STALE")

    def test_a_pipe_holds_neither_marker_nor_manifest(self):
        os.mkfifo(self.latest / "manifest.json")
        self.assert_the_other_account_still_alarms(evil="OK")
        (self.latest / MARKER).unlink()
        os.mkfifo(self.latest / MARKER)
        self.assert_the_other_account_still_alarms(evil="OK")
        self.assertIn(self.previous.name, self.state()["backup_evil"]["result"]["detail"])

    def test_a_link_is_no_marker(self):
        elsewhere = self.temp / "elsewhere.json"
        for run in (self.previous, self.latest):
            elsewhere.write_text(json.dumps({"status": "ok", "run_id": run.name}), encoding="utf-8")
            (run / MARKER).unlink()
            (run / MARKER).symlink_to(elsewhere)
            self.assertFalse(backup_check.valid_ok_marker(run, MARKER))
        self.assert_the_other_account_still_alarms(evil="STALE")

    def test_only_a_bounded_part_of_a_file_is_read(self):
        with mock.patch.object(backup_check, "RUN_FILE_LIMIT", 20):
            with self.assertRaises(backup_check.RunFileTooLarge):
                backup_check.valid_ok_marker(self.latest, MARKER)
        self.assertTrue(backup_check.valid_ok_marker(self.latest, MARKER))

    def test_only_a_sha256_counts_as_a_fingerprint(self):
        manifest = self.latest / "manifest.json"
        for value, expected in {
            "ab" * 32: "ab" * 32, "\ud800" * 64: None, "A" * 64: None, "<b>" * 21 + "x": None,
        }.items():
            with self.subTest(ascii(value)):
                manifest.write_text(json.dumps({"run_content_sha256": value}), encoding="utf-8")
                self.assertEqual(backup_check.run_content_fingerprint(self.latest), expected)

    def test_a_folder_in_place_of_a_file_costs_no_descriptor(self):
        # A thousand of them used up the descriptors of the whole checker.
        for name in (MARKER, "manifest.json"):
            (self.latest / name).unlink(missing_ok=True)
            (self.latest / name).mkdir()
        before = len(os.listdir("/proc/self/fd"))
        for _ in range(20):
            self.assertFalse(backup_check.valid_ok_marker(self.latest, MARKER))
            self.assertIsNone(backup_check.run_content_fingerprint(self.latest))
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)
        self.assert_the_other_account_still_alarms(evil="OK")

    def test_an_unexpected_error_costs_only_its_own_account(self):
        real = backup_check.folder_has_content

        def folder_has_content(path):
            if path.parent == self.evil:
                raise OverflowError("timestamp out of range")
            return real(path)

        self.start(mock.patch.object(backup_check, "folder_has_content", folder_has_content))
        self.assert_the_other_account_still_alarms(evil="ERROR")
        self.assertIn("[ERROR] backup_evil", self.bodies()[0])

    def test_a_home_that_cannot_be_opened_costs_only_its_own_account(self):
        # A dead mount, or one the account made itself, refuses even stat() to root.
        self.cfg["cleanup"] = {"enabled": True, "snapshot_retention_days": 7, "minimum_snapshots_to_keep": 1}
        expired = self.marked_run(self.home_root / "backup_overdue", 50 * 24)
        real_is_dir, real_iterdir = Path.is_dir, Path.iterdir

        def refuse(real):
            def call(path, *args, **kwargs):
                if path == self.evil:
                    raise PermissionError(13, "Permission denied", str(path))
                return real(path, *args, **kwargs)
            return call

        self.start(mock.patch.object(Path, "is_dir", refuse(real_is_dir)))
        self.start(mock.patch.object(Path, "iterdir", refuse(real_iterdir)))
        self.assert_the_other_account_still_alarms(evil="ERROR")
        result = backup_check.cleanup_backups(self.cfg, dry_run=False, ignore_run_hour=True)
        self.assertEqual(result.status, "ERROR")
        self.assertIn("backup_evil", result.detail)
        self.assertFalse(expired.exists())

    def slow_markers(self):
        """Let every marker of the hostile account take 50 s, as a large nested one repeated by hard links does."""
        clock = [0.0]
        real = backup_check.read_run_file

        def read_run_file(path):
            if self.evil in path.parents:
                clock[0] += 50
            return real(path)

        self.start(mock.patch.object(backup_check, "read_run_file", read_run_file))
        self.start(mock.patch.object(backup_check.time, "process_time", lambda: clock[0]))
        for days in range(3, 40):
            self.marked_run(self.evil, days * 24)
        return clock

    def test_markers_that_take_too_long_cost_only_their_own_account(self):
        clock = self.slow_markers()
        self.assert_the_other_account_still_alarms(evil="ERROR")
        self.assertLessEqual(clock[0], backup_check.ACCOUNT_READ_SECONDS + 50)

    def test_a_slow_disk_is_no_reason_to_give_up_an_account(self):
        # Thousands of hourly runs on a cold disk take minutes, but hardly any work.
        clock = iter(range(0, 10**9, 1000))
        self.start(mock.patch.object(backup_check.time, "monotonic", lambda: next(clock)))
        self.assert_the_other_account_still_alarms(evil="OK")

    def test_the_cleanup_removes_nothing_it_had_no_time_to_judge(self):
        self.slow_markers()
        overdue = self.home_root / "backup_overdue"
        expired = self.marked_run(overdue, 50 * 24)
        self.cfg["cleanup"] = {"enabled": True, "snapshot_retention_days": 7, "minimum_snapshots_to_keep": 1}
        before = sorted(self.evil.iterdir())
        result = backup_check.cleanup_backups(self.cfg, dry_run=False, ignore_run_hour=True)
        self.assertEqual(result.status, "ERROR")
        self.assertIn("backup_evil", result.detail)
        self.assertEqual(sorted(self.evil.iterdir()), before)
        self.assertFalse(expired.exists())


class MissingHomeTests(CheckerTestCase):
    """The portal hands over its servers. One whose home is gone must alarm instead of dropping out of the check."""

    def setUp(self):
        super().setUp()
        self.cfg["smtp"] = {"enabled": True, "from_address": "raven@target.test", "to": ["admin@target.test"]}
        self.cfg["storage"] = {"enabled": True, "path": str(self.temp), "minimum_free_percent": 0}
        self.accounts = {"backup_web", "backup_gone"}
        self.home_dirs = {}
        self.getpwnam.side_effect = self.linux_account
        self.send_mail = self.start(mock.patch.object(backup_check, "send_mail"))
        self.start(mock.patch.object(backup_check, "CONFIG_DISPLAY", backup_check.CONFIG_DISPLAY))
        self.marked_run(self.home(), 2)

    def linux_account(self, name):
        if name not in self.accounts:
            raise KeyError(name)
        return types.SimpleNamespace(
            pw_dir=self.home_dirs.get(name, str(self.home_root / name)), pw_uid=os.getuid()
        )

    def check(self, *registered, direct=False, flags=()):
        """Run the checker for the registered servers of the portal, or directly from a shell."""
        config = self.temp / "backup-check.toml"
        # Plain values read the same in JSON and in TOML.
        config.write_text("".join(
            f"[{section}]\n" + "".join(f"{key} = {json.dumps(value)}\n" for key, value in values.items())
            for section, values in self.cfg.items()
        ), encoding="utf-8")
        argv = ["backup_check.py", "--config", str(config), *flags]
        if not direct:
            schedule = self.temp / "schedule.json"
            schedule.write_text(json.dumps(dict.fromkeys(registered, 36.0)), encoding="utf-8")
            argv += ["--schedule-json-file", str(schedule)]
        output = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(output):
            code = backup_check.main()
        self.output = output.getvalue()
        return code

    def state(self):
        users = json.loads(self.state_path.read_text(encoding="utf-8"))["users"]
        return {user: entry["status"] for user, entry in users.items()}

    def detail(self, user):
        return json.loads(self.state_path.read_text(encoding="utf-8"))["users"][user]["result"]["detail"]

    def mails(self):
        sent = [(call.args[1], call.args[2]) for call in self.send_mail.call_args_list]
        self.send_mail.reset_mock()
        return sent

    def test_one_missing_home_alarms_and_leaves_the_others_alone(self):
        self.assertEqual(self.check("backup_web", "backup_gone"), 1)
        self.assertEqual(
            self.state(), {"backup_web": "OK", "backup_gone": "ERROR", "BACKUP_TARGET_STORAGE": "OK"}
        )
        self.assertIn("check complete: 3 checks, 1 problems", self.output)
        self.assertIn(f"{self.home_root / 'backup_gone'} fehlt", self.detail("backup_gone"))
        self.assertNotIn("eingehaengt", self.detail("backup_gone"))
        [(subject, body)] = self.mails()
        self.assertIn("[Backup-ALARM] 1 ", subject)
        self.assertIn("[ERROR] backup_gone", body)

    def test_a_home_that_disappears_does_not_take_its_alarm_along(self):
        overdue = self.marked_run(self.home("backup_gone"), 40)
        self.check("backup_web", "backup_gone")
        self.assertEqual(self.state()["backup_gone"], "STALE")
        self.mails()
        overdue.parent.rename(self.temp / "elsewhere")
        self.now += timedelta(hours=1)
        self.assertEqual(self.check("backup_web", "backup_gone"), 1)
        self.assertEqual(self.state()["backup_gone"], "ERROR")
        self.assertIn("[ERROR] backup_gone", self.mails()[0][1])
        # It is reminded of like every other problem and gives the all-clear once it is back.
        self.now += timedelta(hours=1)
        self.assertEqual(self.check("backup_web", "backup_gone"), 1)
        self.assertEqual(self.mails(), [])
        (self.temp / "elsewhere").rename(self.home_root / "backup_gone")
        self.marked_run(self.home("backup_gone"), 1)
        self.assertEqual(self.check("backup_web", "backup_gone"), 0)
        [(subject, body)] = self.mails()
        self.assertIn("wieder aktuell", subject)
        self.assertIn("[OK] backup_gone", body)

    def test_without_any_home_every_server_alarms_in_one_mail(self):
        for label, prepare in {
            "not mounted": lambda: shutil.rmtree(self.home_root / "backup_web"),
            "no mount point": self.home_root.rmdir,
            "host set up again, so no accounts either": self.accounts.clear,
        }.items():
            with self.subTest(label):
                prepare()
                self.state_path.unlink(missing_ok=True)
                self.assertEqual(self.check("backup_web", "backup_gone"), 1)
                self.assertEqual(
                    self.state(), {"backup_web": "ERROR", "backup_gone": "ERROR", "BACKUP_TARGET_STORAGE": "OK"}
                )
                self.assertIn("nicht eingehaengt", self.detail("backup_web"))
                [(subject, _body)] = self.mails()
                self.assertIn("[Backup-ALARM] 2 ", subject)

    def test_a_home_root_that_cannot_be_read_alarms_for_every_server(self):
        # A broken disk refuses to be listed; the versions of Python differ in whether glob() tells.
        def refuse(real, answer=None):
            def call(path, *args, **kwargs):
                if path == self.home_root or self.home_root in path.parents:
                    if answer is not None:
                        return iter(answer)
                    raise OSError(errno.EIO, "Input/output error", str(path))
                return real(path, *args, **kwargs)
            return call

        for label, answer in {"glob tells": None, "glob is silent": []}.items():
            with self.subTest(label):
                self.state_path.unlink(missing_ok=True)
                with (
                    mock.patch.object(Path, "glob", refuse(Path.glob, answer)),
                    mock.patch.object(Path, "stat", refuse(Path.stat)),
                    mock.patch.object(Path, "is_dir", refuse(Path.is_dir)),
                ):
                    self.assertEqual(self.check("backup_web", "backup_gone"), 1)
                self.assertEqual((self.state()["backup_web"], self.state()["backup_gone"]), ("ERROR", "ERROR"))
                self.assertIn("Input/output error", self.detail("backup_web"))
                self.assertEqual(len(self.mails()), 1)

    def test_a_server_without_home_and_account_points_to_the_portal(self):
        self.accounts.discard("backup_gone")
        self.assertEqual(self.check("backup_web", "backup_gone"), 1)
        self.assertEqual(self.state()["backup_gone"], "ERROR")
        self.assertIn("backup_gone fehlt, der Systembenutzer auch", self.detail("backup_gone"))
        self.assertIn("nur falls der Server stillgelegt ist", self.detail("backup_gone"))
        self.assertNotIn("eingehaengt", self.detail("backup_gone"))

    def test_a_home_moved_elsewhere_is_named_as_such(self):
        # Neither a missing file system nor a retired server: somebody moved the account.
        self.home_dirs["backup_gone"] = "/srv/backup_gone"
        self.assertEqual(self.check("backup_web", "backup_gone"), 1)
        self.assertEqual(self.state()["backup_gone"], "ERROR")
        self.assertIn("Home des Systembenutzers ist /srv/backup_gone", self.detail("backup_gone"))
        self.assertNotIn("stillgelegt", self.detail("backup_gone"))

    def test_a_file_in_place_of_the_home_is_no_home(self):
        (self.home_root / "backup_gone").write_text("", encoding="utf-8")
        self.assertEqual(self.check("backup_web", "backup_gone"), 1)
        self.assertIn("fehlt", self.detail("backup_gone"))

    def test_a_server_removed_from_the_portal_is_not_missed(self):
        self.check("backup_web", "backup_gone")
        self.mails()
        self.assertEqual(self.check("backup_web"), 0)
        self.assertNotIn("backup_gone", self.state())
        self.assertEqual(self.mails(), [])

    def test_a_deadline_in_the_configuration_makes_no_server(self):
        self.cfg["monitor.max_age_hours_by_user"] = {"backup_retired": 192}
        self.assertEqual(self.check("backup_web"), 0)
        self.assertNotIn("backup_retired", self.state())

    def test_an_ignored_server_may_be_missing(self):
        self.cfg["monitor"]["ignore"] = ["backup_gone"]
        self.assertEqual(self.check("backup_web", "backup_gone"), 0)
        self.assertNotIn("backup_gone", self.state())

    def test_a_server_the_pattern_does_not_cover_is_checked_too(self):
        # The prefix for new accounts is a setting of the portal, the pattern stands in the configuration file.
        self.accounts.add("store_shop")
        self.marked_run(self.home("store_shop"), 40)
        self.assertEqual(self.check("backup_web", "store_shop"), 1)
        self.assertEqual(self.state()["store_shop"], "STALE")
        # It also tells a file system that is there from one that is not mounted.
        shutil.rmtree(self.home_root / "backup_web")
        self.assertEqual(self.check("backup_web", "store_shop"), 1)
        self.assertNotIn("eingehaengt", self.detail("backup_web"))

    def test_a_portal_without_servers_has_nothing_to_miss(self):
        shutil.rmtree(self.home_root / "backup_web")
        self.assertEqual(self.check(), 0)
        self.assertEqual(self.state(), {"BACKUP_TARGET_STORAGE": "OK"})

    def test_a_direct_call_that_finds_no_home_at_all_is_no_clean_run(self):
        self.assertEqual(self.check(direct=True), 0)
        shutil.rmtree(self.home_root / "backup_web")
        self.assertEqual(self.check(direct=True), 1)
        self.assertEqual(self.state(), {"BACKUP_TARGET_HOMES": "ERROR", "BACKUP_TARGET_STORAGE": "OK"})
        self.assertIn(str(self.home_root), self.detail("BACKUP_TARGET_HOMES"))
        self.assertIn("[Backup-ALARM] 1 ", self.mails()[0][0])
        # Mounted again: one all-clear, and from then on the entry is gone.
        self.marked_run(self.home(), 1)
        self.assertEqual(self.check(direct=True), 0)
        [(subject, body)] = self.mails()
        self.assertIn("wieder aktuell", subject)
        self.assertIn("[OK] BACKUP_TARGET_HOMES", body)
        self.assertEqual(self.check(direct=True), 0)
        self.assertEqual(self.state(), {"backup_web": "OK", "BACKUP_TARGET_STORAGE": "OK"})
        self.assertEqual(self.mails(), [])

    def test_a_dry_run_reports_the_missing_home_and_changes_nothing(self):
        self.assertEqual(self.check("backup_web", "backup_gone", flags=["--dry-run"]), 1)
        self.assertIn("[ERROR] backup_gone", self.output)
        self.assertFalse(self.state_path.exists())
        self.assertEqual(self.mails(), [])


class CopyFileTests(MainTestCase):
    def setUp(self):
        super().setUp()
        self.marked_run(self.home(), 2)
        self.cfg["storage"] = {"enabled": True, "path": str(self.home_root)}
        self.start(
            mock.patch.object(
                backup_check.shutil, "disk_usage",
                return_value=types.SimpleNamespace(total=100, used=10, free=90),
            )
        )
        self.copies_file = self.temp / "copies.json"

    def write_copy(self, **overrides):
        copy = {
            "name": "box1", "interval_hours": 24, "last_status": "success", "last_message": "",
            "last_success_at": (self.now - timedelta(hours=1)).isoformat(),
        }
        copy.update(overrides)
        self.copies_file.write_text(json.dumps({"copies": [copy]}), encoding="utf-8")

    def check_copies(self, path=None):
        return self.check("--copies-json-file", str(path or self.copies_file))

    def assert_copy_check_error(self, path=None):
        self.state_path.unlink(missing_ok=True)
        self.send_mail.reset_mock()
        self.assertEqual(self.check_copies(path), 1)
        users = self.state()
        self.assertEqual(users["COPY_CHECK"]["status"], "ERROR")
        self.assertEqual(users["COPY_CHECK"]["result"]["mode"], "replica")
        # The rest of the check still ran.
        self.assertEqual(users["backup_web"]["status"], "OK")
        self.assertEqual(users["BACKUP_TARGET_STORAGE"]["status"], "OK")
        self.assertEqual(len(self.subjects()), 1)
        self.assertIn("[ERROR] COPY_CHECK", self.bodies()[0])

    def test_a_failed_copy_alarms_under_its_own_name(self):
        self.write_copy(last_status="failure", last_message="rsync endete mit Status 10")
        self.assertEqual(self.check_copies(), 1)
        self.assertEqual(self.state()["COPY_box1"]["status"], "ERROR")
        self.assertEqual(len(self.subjects()), 1)
        self.assertIn("[Backup-ALARM]", self.subjects()[0])
        self.assertIn("[ERROR] COPY_box1", self.bodies()[0])
        self.assertIn("rsync endete mit Status 10", self.bodies()[0])

    def test_a_healthy_copy_stays_silent(self):
        self.write_copy()
        self.assertEqual(self.check_copies(), 0)
        self.assertEqual(self.state()["COPY_box1"]["status"], "OK")
        self.send_mail.assert_not_called()

    def test_a_missing_file_yields_a_copy_check_error(self):
        self.assert_copy_check_error(self.temp / "missing.json")

    def test_an_unreadable_path_yields_a_copy_check_error(self):
        self.assert_copy_check_error(self.temp)

    def test_invalid_content_yields_a_copy_check_error(self):
        cases = {
            "not json": "{broken",
            "not an object": "[]",
            "oversized": json.dumps({"copies": [], "padding": "x" * 70000}),
            "copy without name": json.dumps({"copies": [{"interval_hours": 24}]}),
            "copies not a list": json.dumps({"copies": None}),
        }
        for label, content in cases.items():
            with self.subTest(label):
                self.copies_file.write_text(content, encoding="utf-8")
                self.assert_copy_check_error()

    @unittest.skipUnless(os.name == "posix", "symlinks need POSIX")
    def test_a_symlink_yields_a_copy_check_error(self):
        self.write_copy()
        link = self.temp / "link.json"
        link.symlink_to(self.copies_file)
        self.assert_copy_check_error(link)


if __name__ == "__main__":
    unittest.main()
