import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "portal"))

import mirror  # noqa: E402


class CommandTests(unittest.TestCase):
    def command(self, **values):
        return mirror.rsync_command(**{
            "source_path": "/home", "username": "raven", "host": "box.example.com", "remote_path": "/srv/raven/",
            "key_path": "/run/key", "known_hosts_path": "/run/known", "port": 2222,
            "selection": {"backup_web": ["20261028020101906"]}, **values,
        })

    def test_rsync_command_pins_the_transport(self):
        command = self.command()
        self.assertEqual(command[0], "/usr/bin/rsync")
        self.assertEqual(command[-2:], ["/home/", "raven@box.example.com:/srv/raven/"])
        transport = command[command.index("-e") + 1]
        self.assertIn("StrictHostKeyChecking=yes", transport)
        self.assertIn("UserKnownHostsFile=/run/known", transport)
        self.assertIn("-p 2222", transport)

    def test_nothing_goes_before_the_new_run_is_complete(self):
        command = self.command()
        self.assertIn("--delete-after", command)
        self.assertIn("--delay-updates", command)
        self.assertNotIn("--inplace", command)

    def test_only_a_target_with_a_limit_is_slowed_down(self):
        self.assertFalse([part for part in self.command() if part.startswith("--bwlimit")])
        self.assertIn("--bwlimit=8M", self.command(bandwidth_mbytes=8))

    def test_disk_usage_parsing(self):
        output = (
            "Filesystem     1B-blocks         Used    Available Capacity Mounted on\n"
            "/dev/sda1   983349825536 703348736000 280001089536      72% /srv\n"
        )
        self.assertEqual(mirror.parse_disk_usage(output), (983349825536, 280001089536))

    def test_used_space_parsing(self):
        self.assertEqual(mirror.parse_used_space("703348736000\t/srv/raven\n"), 703348736000)
        self.assertEqual(mirror.parse_used_space("0\n"), 0)
        with self.assertRaises(ValueError):
            mirror.parse_used_space("du: cannot access '/srv/raven'\n")

    def test_used_space_command_tolerates_a_missing_target(self):
        command = mirror.used_space_command("/srv/raven/")
        self.assertIn("du -s -B1 -- /srv/raven;", command)
        self.assertIn("else echo 0", command)
        with self.assertRaises(ValueError):
            mirror.used_space_command("/srv/$(reboot)")

    def test_quota_in_gb(self):
        gib = 1024**3
        self.assertIsNone(mirror.quota_from_gb(""))
        self.assertIsNone(mirror.quota_from_gb("0"))
        self.assertEqual(mirror.quota_from_gb("900"), 900 * gib)
        self.assertEqual(mirror.quota_from_gb("1,5"), int(1.5 * gib))
        for raw in ("-1", "0.5", "abc", "2000000"):
            with self.assertRaises(ValueError, msg=raw):
                mirror.quota_from_gb(raw)
        self.assertEqual(mirror.quota_in_gb(900 * gib), "900")
        self.assertEqual(mirror.quota_in_gb(int(1.5 * gib)), "1.5")
        self.assertEqual(mirror.quota_in_gb(None), "")

    def test_effective_space_follows_the_tighter_limit(self):
        gib = 1024**3
        # The VM sees 20 TB of host storage, the contract grants 900 GB.
        self.assertEqual(
            mirror.effective_space(20000 * gib, 19000 * gib, 300 * gib, 900 * gib), (900 * gib, 600 * gib)
        )
        # The filesystem itself is tighter than the remaining quota.
        self.assertEqual(
            mirror.effective_space(1000 * gib, 100 * gib, 300 * gib, 900 * gib), (900 * gib, 100 * gib)
        )
        self.assertEqual(mirror.effective_space(1000, 400, 950, 900), (900, 0))
        self.assertEqual(mirror.effective_space(1000, 400, None, None), (1000, 400))
        self.assertEqual(mirror.effective_space(1000, 400, None, 900), (900, None))

    def test_disk_usage_rejects_garbage(self):
        with self.assertRaises(ValueError):
            mirror.parse_disk_usage("df: /srv: No such file or directory\n")

    def test_transferred_bytes_from_stats(self):
        self.assertEqual(
            mirror.parse_transferred_bytes("Total transferred file size: 1,234,567 bytes\n"),
            1234567,
        )
        self.assertEqual(mirror.parse_transferred_bytes("sent 4096 bytes  received 12 bytes\n"), 4096)
        self.assertIsNone(mirror.parse_transferred_bytes("nichts davon"))


class SelectionTests(unittest.TestCase):
    def test_a_name_that_could_escape_is_refused(self):
        bad = [{"backup_web/..": ["20261028020101906"]}, {"backup_web": ["../etc"]}, {"backup web": ["20261028020101906"]}]
        for selection in bad:
            for build in (mirror.copy_filters, lambda value: mirror.seed_command("/srv/raven", value)):
                with self.subTest(selection), self.assertRaises(ValueError):
                    build(selection)
        for account, run in (("backup_web/..", "20261028020101906"), ("backup_web", "..")):
            with self.subTest(run), self.assertRaises(ValueError):
                mirror.remove_runs_command("/srv/raven", [(account, run)])
        for account in ("..", "backup_web/..", "", "-r"):
            with self.subTest(account), self.assertRaises(ValueError):
                mirror.remove_account_command("/srv/raven", account)

    def test_a_folder_that_could_escape_is_refused(self):
        for path in ("srv", "/srv/../etc", "/srv; reboot", ""):
            for build in (lambda value: mirror.seed_command(value, {}), lambda value: mirror.runs_command(value, "backup_"),
                          lambda value: mirror.remove_runs_command(value, []),
                          lambda value: mirror.remove_account_command(value, "backup_web")):
                with self.subTest(path), self.assertRaises(ValueError):
                    build(path)

    def test_an_account_without_a_run_never_gets_this_far(self):
        with self.assertRaises(ValueError):
            mirror.copy_filters({"backup_web": []})

    def test_file_counts_come_from_the_stats(self):
        output = "Number of created files: 0\nNumber of deleted files: 112,602 (reg: 96,054)\n"
        self.assertEqual(mirror.parse_file_counts(output), (0, 112602))
        self.assertEqual(mirror.parse_file_counts("nichts"), (None, None))

    def test_literal_data_counts_as_transferred(self):
        output = "Total transferred file size: 9,000,000 bytes\nLiteral data: 1,024 bytes\n"
        self.assertEqual(mirror.parse_transferred_bytes(output), 1024)


class IntervalTests(unittest.TestCase):
    def test_days_and_hours_describe_the_same_interval(self):
        self.assertEqual(mirror.interval_from_unit(3, "days"), 72)
        self.assertEqual(mirror.interval_from_unit(72, "hours"), 72)
        self.assertEqual(mirror.interval_fields(72), (3, "days"))
        self.assertEqual(mirror.interval_fields(6), (6, "hours"))

    def test_thirty_days_is_the_ceiling(self):
        self.assertEqual(mirror.interval_from_unit(30, "days"), 720)
        self.assertEqual(mirror.interval_from_unit(720, "hours"), 720)
        for value, unit in ((31, "days"), (721, "hours"), (0, "days"), (0, "hours")):
            with self.assertRaises(ValueError, msg=f"{value} {unit}"):
                mirror.interval_from_unit(value, unit)

    def test_unknown_unit_is_refused(self):
        with self.assertRaises(ValueError):
            mirror.interval_from_unit(5, "weeks")

    def test_descriptions_read_naturally(self):
        self.assertEqual(mirror.describe_interval(24), "täglich")
        self.assertEqual(mirror.describe_interval(1), "stündlich")
        self.assertEqual(mirror.describe_interval(72), "alle 3 Tage")
        self.assertEqual(mirror.describe_interval(6), "alle 6 Stunden")


class KeyTests(unittest.TestCase):
    def test_accepts_openssh_key(self):
        raw = "-----BEGIN OPENSSH PRIVATE KEY-----\r\nabc\r\n-----END OPENSSH PRIVATE KEY-----"
        self.assertTrue(mirror.normalized_private_key(raw).endswith("-----\n"))
        self.assertNotIn("\r", mirror.normalized_private_key(raw))

    def test_rejects_anything_else(self):
        for raw in ("ssh-ed25519 AAAA...", "", "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----"):
            with self.assertRaises(ValueError):
                mirror.normalized_private_key(raw)

    def test_host_key_is_pinned_to_the_address(self):
        scanned = "mirror.example.com ssh-ed25519 AAAAC3Nz\n# comment\n"
        self.assertEqual(
            mirror.normalized_host_key(scanned, "mirror.example.com", 2222),
            "[mirror.example.com]:2222 ssh-ed25519 AAAAC3Nz\n",
        )
        self.assertEqual(
            mirror.normalized_host_key(scanned, "mirror.example.com", 22),
            "mirror.example.com ssh-ed25519 AAAAC3Nz\n",
        )

    def test_host_key_requires_content(self):
        with self.assertRaises(ValueError):
            mirror.normalized_host_key("# nur ein Kommentar\n", "mirror.example.com", 22)


OLD, MIDDLE, NEW = "20261221020000000", "20261222020000000", "20261223020000000"


@unittest.skipUnless(shutil.which("rsync"), "needs rsync")
class CopyTests(unittest.TestCase):
    """Run the real rsync, find and sh against local folders: only they decide what a command does."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home, self.target = Path(folder.name, "home"), Path(folder.name, "target")
        self.home.mkdir()
        self.target.mkdir()

    def run_at(self, root, account, run, *, complete=True, content="same"):
        directory = root / account / run
        (directory / "filesystem").mkdir(parents=True)
        (directory / "filesystem" / "data").write_text(content)
        os.utime(directory / "filesystem" / "data", (1_700_000_000, 1_700_000_000))
        if complete:
            (directory / ".backup-ok").write_text(run)
        return directory

    def shell(self, command):
        return subprocess.run(["/bin/sh", "-c", command], check=True, capture_output=True, text=True).stdout

    def copy(self, selection, **values):
        self.seeded = self.shell(mirror.seed_command(str(self.target), selection))
        command = mirror.rsync_command(
            source_path=str(self.home), username="raven", host="box.example.com", remote_path=str(self.target),
            key_path="/run/key", known_hosts_path="/run/known", port=22, selection=selection, **values,
        )
        transport = command.index("-e")
        subprocess.run([*command[:transport], *command[transport + 2:-1], f"{self.target}/"], check=True, capture_output=True)

    def there(self):
        return sorted(str(path.relative_to(self.target)) for path in self.target.glob("*/*"))

    def test_an_older_run_goes_once_the_new_one_is_there(self):
        self.run_at(self.target, "backup_web", OLD)
        self.run_at(self.home, "backup_web", MIDDLE)
        self.run_at(self.home, "backup_web", NEW)
        self.copy({"backup_web": [NEW]})
        self.assertEqual(self.there(), [f"backup_web/{NEW}"])
        self.assertEqual((self.target / "backup_web" / NEW / ".backup-ok").read_text(), NEW)

    def test_everything_that_is_not_asked_for_stays(self):
        for account in ("backup_other", "app-backups", "somebody"):
            self.run_at(self.target, account, OLD)
        (self.target / "notes.txt").write_text("")
        self.run_at(self.home, "backup_web", NEW)
        # Of another policy, which has its own rhythm.
        self.run_at(self.home, "backup_other", NEW)
        self.copy({"backup_web": [NEW]})
        self.assertEqual(
            self.there(), [f"app-backups/{OLD}", f"backup_other/{OLD}", f"backup_web/{NEW}", f"somebody/{OLD}"])
        self.assertTrue((self.target / "notes.txt").exists())

    def test_several_runs_arrive_and_share_what_did_not_change(self):
        for run in (OLD, MIDDLE, NEW):
            self.run_at(self.home, "backup_web", run)
        self.copy({"backup_web": [OLD]})
        self.copy({"backup_web": [OLD, MIDDLE, NEW]})
        self.assertEqual(self.there(), [f"backup_web/{run}" for run in (OLD, MIDDLE, NEW)])
        nodes = {(self.target / "backup_web" / run / "filesystem" / "data").stat().st_ino for run in (OLD, MIDDLE, NEW)}
        self.assertEqual(len(nodes), 1)

    def test_a_changed_file_leaves_the_older_run_as_it_was(self):
        self.run_at(self.home, "backup_web", OLD, content="before")
        self.copy({"backup_web": [OLD]})
        changed = self.run_at(self.home, "backup_web", NEW, content="after!")
        os.utime(changed / "filesystem" / "data", (1_700_000_500, 1_700_000_500))
        self.copy({"backup_web": [OLD, NEW]})
        contents = [(self.target / "backup_web" / run / "filesystem" / "data").read_text() for run in (OLD, NEW)]
        self.assertEqual(contents, ["before", "after!"])

    def test_accounts_with_a_retention_of_their_own_keep_what_this_host_no_longer_has(self):
        for account in ("backup_web", "backup_db"):
            self.run_at(self.target, account, OLD)
            self.run_at(self.home, account, NEW)
        self.copy({"backup_web": [NEW], "backup_db": [NEW]}, keep_others=["backup_db"])
        self.assertEqual(self.there(), [f"backup_db/{OLD}", f"backup_db/{NEW}", f"backup_web/{NEW}"])

    def test_what_vanishes_here_after_it_was_chosen_stays_at_the_target(self):
        """This host cleans up while a transfer is being prepared, or its disk goes away."""
        self.run_at(self.home, "backup_db", NEW)
        for keep_others in ((), ["backup_web"]):
            for gone in (f"backup_web/{OLD}", "backup_web"):
                with self.subTest(keep_others=keep_others, gone=gone):
                    for root in (self.home, self.target):
                        shutil.rmtree(root / "backup_web", ignore_errors=True)
                        for run in (OLD, NEW):
                            self.run_at(root, "backup_web", run)
                    shutil.rmtree(self.home / gone)
                    self.copy({"backup_web": [OLD, NEW], "backup_db": [NEW]}, keep_others=keep_others)
                    self.assertEqual(self.there(), [f"backup_db/{NEW}", f"backup_web/{OLD}", f"backup_web/{NEW}"])
                    self.assertTrue((self.target / "backup_web" / OLD / "filesystem" / "data").exists())

    def test_the_folder_of_the_newest_state_comes_along(self):
        self.run_at(self.home, "backup_web", NEW)
        (self.home / "backup_web" / "current" / "app").mkdir(parents=True)
        (self.home / "backup_web" / ".ssh").mkdir()
        self.copy({"backup_web": [NEW]})
        self.assertEqual(self.there(), [f"backup_web/{NEW}", "backup_web/current"])

    def test_what_an_interrupted_preparation_left_is_cleared(self):
        self.run_at(self.home, "backup_web", NEW)
        for keep_others in ((), ["backup_web"]):
            (self.target / "backup_web" / f".raven-seed-{MIDDLE}").mkdir(parents=True)
            self.copy({"backup_web": [NEW]}, keep_others=keep_others)
            self.assertEqual(self.there(), [f"backup_web/{NEW}"])

    def test_a_prepared_run_does_not_look_complete(self):
        self.run_at(self.target, "backup_web", OLD)
        output = self.shell(mirror.seed_command(str(self.target), {"backup_web": [OLD, NEW]}))
        self.assertEqual(mirror.parse_seed_output(output), ([f"backup_web: {OLD} -> {NEW}"], [f"backup_web: {OLD}"]))
        self.assertFalse((self.target / "backup_web" / NEW / ".backup-ok").exists())
        self.assertTrue((self.target / "backup_web" / OLD / ".backup-ok").exists())

    def test_a_target_lists_its_runs_with_the_time_they_were_finished(self):
        marker = self.run_at(self.target, "backup_web", NEW) / ".backup-ok"
        os.utime(marker, (1_700_000_000, 1_700_000_000))
        self.run_at(self.target, "backup_web", OLD, complete=False)
        self.run_at(self.target, "app-backups", OLD)
        (self.target / "backup_web" / "current").mkdir()
        (self.target / "backup_web" / NEW / "filesystem" / "20261224").mkdir()
        runs = mirror.parse_runs(self.shell(mirror.runs_command(str(self.target), "backup_")))
        self.assertEqual(runs, {("backup_web", NEW): 1_700_000_000.0, ("backup_web", OLD): None})

    @unittest.skipIf(os.geteuid() == 0, "root can read everything")
    def test_a_folder_of_somebody_else_does_not_spoil_the_list(self):
        self.run_at(self.target, "backup_web", NEW)
        locked = self.target / "lost+found"
        locked.mkdir(mode=0)
        self.addCleanup(locked.chmod, 0o700)
        runs = mirror.parse_runs(self.shell(mirror.runs_command(str(self.target), "backup_")))
        self.assertEqual(list(runs), [("backup_web", NEW)])

    def test_an_empty_target_has_no_runs_and_a_cut_answer_is_no_answer(self):
        listing = self.shell(mirror.runs_command(str(self.target), "backup_"))
        self.assertEqual(mirror.parse_runs(listing), {})
        for answer in ("", f"run backup_web/{NEW}\n"):
            with self.assertRaises(ValueError):
                mirror.parse_runs(answer)

    def test_only_the_named_runs_are_removed(self):
        for run in (OLD, MIDDLE, NEW):
            self.run_at(self.target, "backup_web", run)
        output = self.shell(mirror.remove_runs_command(str(self.target), [("backup_web", OLD), ("backup_web", MIDDLE)]))
        self.assertEqual(output.split(), [f"backup_web/{OLD}", f"backup_web/{MIDDLE}"])
        self.assertEqual(self.there(), [f"backup_web/{NEW}"])

    def test_only_the_named_account_is_removed(self):
        for account in ("backup_web", "backup_web2"):
            self.run_at(self.target, account, NEW)
        self.shell(mirror.remove_account_command(str(self.target), "backup_web"))
        self.assertEqual(self.there(), [f"backup_web2/{NEW}"])

    def test_the_runs_of_a_home_are_read_without_following_a_link(self):
        self.run_at(self.home, "backup_web", NEW)
        self.run_at(self.home, "backup_web", MIDDLE, complete=False)
        (self.home / "backup_web" / OLD).symlink_to(self.home / "backup_web" / NEW)
        forged = self.run_at(self.home, "backup_web", "20261220020000000", complete=False)
        (forged / ".backup-ok").symlink_to("/etc/hostname")
        runs = mirror.home_runs(self.home / "backup_web")
        self.assertEqual({run for run, finished in runs.items() if finished}, {NEW})
        self.assertEqual(set(runs), {NEW, MIDDLE, "20261220020000000"})


if __name__ == "__main__":
    unittest.main()
