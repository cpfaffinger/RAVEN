import sys
import tempfile
import unittest
from pathlib import Path


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "portal"))

import mirror  # noqa: E402


class RsyncOptionTests(unittest.TestCase):
    def test_accepts_the_common_transfer_flags(self):
        self.assertEqual(
            mirror.validated_rsync_options("-avz --delete --stats"),
            ["-avz", "--delete", "--stats"],
        )
        self.assertEqual(
            mirror.validated_rsync_options("--archive --bwlimit=50M --exclude=current/"),
            ["--archive", "--bwlimit=50M", "--exclude=current/"],
        )

    def test_rejects_options_that_run_commands(self):
        for raw in (
            "-a -e 'ssh -o ProxyCommand=curl evil'",
            "-a --rsh=/bin/sh",
            "-a --rsync-path='rm -rf /'",
            "-a -M--log-file=/etc/passwd",
            "-a --files-from=/etc/shadow",
        ):
            with self.assertRaises(ValueError, msg=raw):
                mirror.validated_rsync_options(raw)

    def test_accepts_protect_rules_that_keep_history(self):
        self.assertEqual(
            mirror.validated_rsync_options(mirror.HISTORY_RSYNC_OPTIONS),
            ["-a", "--delete", "--stats", "--filter=P backup_*/[0-9]*"],
        )
        self.assertEqual(
            mirror.validated_rsync_options("--filter='- *.tmp'"), ["--filter=- *.tmp"]
        )

    def test_rejects_filter_rules_that_read_files(self):
        for raw in (
            "--filter='merge /etc/shadow'",
            "--filter='. /etc/passwd'",
            "--filter='dir-merge .rules'",
            "--filter='P $(reboot)'",
        ):
            with self.assertRaises(ValueError, msg=raw):
                mirror.validated_rsync_options(raw)

    def test_rejects_unknown_flags_and_bare_paths(self):
        for raw in ("-a --make-it-so", "-a /etc/passwd", "-aQ"):
            with self.assertRaises(ValueError, msg=raw):
                mirror.validated_rsync_options(raw)

    def test_rejects_shell_metacharacters_in_values(self):
        with self.assertRaises(ValueError):
            mirror.validated_rsync_options("--exclude=$(reboot)")


class ScopeTests(unittest.TestCase):
    def test_only_the_backup_accounts_take_part(self):
        self.assertEqual(
            mirror.scope_filters("backup_"), ["--filter=+ /backup_*/", "--filter=- /*"]
        )
        self.assertEqual(
            mirror.scope_filters("raven_"), ["--filter=+ /raven_*/", "--filter=- /*"]
        )

    def test_scope_rules_leave_the_content_of_an_account_alone(self):
        # No rule carries "**", so operator rules still decide inside an account.
        for rule in mirror.scope_filters("backup_"):
            self.assertNotIn("**", rule)

    def test_scope_rejects_an_unusable_prefix(self):
        for prefix in ("Backup_", "back up", "*", ""):
            with self.assertRaises(ValueError, msg=prefix):
                mirror.scope_filters(prefix)

    def test_scope_rules_follow_the_operator_options(self):
        command = mirror.rsync_command(
            source_path="/home", username="m", host="h", remote_path="/srv/x",
            options=["-a", "--exclude=*.tmp"], key_path="/k", known_hosts_path="/kh",
            port=22, account_prefix="backup_",
        )
        self.assertLess(command.index("--exclude=*.tmp"), command.index("--filter=+ /backup_*/"))

    def test_foreign_entries_are_only_listed(self):
        command = mirror.foreign_entries_command("/srv/raven", "backup_")
        self.assertIn("-mindepth 1 -maxdepth 1", command)
        self.assertIn("! -name 'backup_*'", command)
        self.assertNotIn("rm", command)


class CommandTests(unittest.TestCase):
    def test_rsync_command_pins_the_transport(self):
        command = mirror.rsync_command(
            source_path="/home", username="mirror", host="mirror.example.com",
            remote_path="/srv/raven", options=["-a", "--delete"],
            key_path="/run/key", known_hosts_path="/run/known", port=2222,
            account_prefix="backup_",
        )
        self.assertEqual(command[0], "/usr/bin/rsync")
        self.assertEqual(command[-2], "/home/")
        self.assertEqual(command[-1], "mirror@mirror.example.com:/srv/raven/")
        transport = command[command.index("-e") + 1]
        self.assertIn("StrictHostKeyChecking=yes", transport)
        self.assertIn("UserKnownHostsFile=/run/known", transport)
        self.assertIn("-p 2222", transport)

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


class RetentionTests(unittest.TestCase):
    def test_prune_only_matches_run_directories(self):
        command = mirror.retention_command("/srv/raven", 8)
        self.assertIn("-mindepth 2 -maxdepth 2", command)
        self.assertIn("backup_[^/]+/[0-9]{8,20}", command)
        self.assertIn("-mtime +8", command)
        self.assertTrue(command.startswith("find /srv/raven "))

    def test_prune_refuses_unsafe_input(self):
        with self.assertRaises(ValueError):
            mirror.retention_command("/srv/raven", 0)
        with self.assertRaises(ValueError):
            mirror.retention_command("/srv/../etc; rm -rf /", 8)


class LatestStrategyTests(unittest.TestCase):
    def test_picks_the_newest_complete_run_of_every_account(self):
        with tempfile.TemporaryDirectory() as root:
            home = Path(root)
            for account, runs in {
                "backup_web": ["20261027020101631", "20261028020101906", "20261029020104721"],
                "backup_db": ["20261028020101906"],
                "backup_new": [],
            }.items():
                (home / account).mkdir()
                for run in runs:
                    (home / account / run).mkdir()
                    (home / account / run / ".backup-ok").write_text("{}")
            # The newest run of backup_web is still being written.
            (home / "backup_web" / "20261029020104721" / ".backup-ok").unlink()
            (home / "backup_web" / "current_copy").mkdir()
            (home / "backup_db" / "20261029020101480").mkdir()
            (home / "static2").mkdir()
            (home / "backup_file").write_text("")
            self.assertEqual(mirror.latest_runs(home, "backup_"), {
                "backup_db": "20261028020101906",
                "backup_new": None,
                "backup_web": "20261028020101906",
            })

    def test_filters_keep_one_run_and_leave_incomplete_accounts_alone(self):
        rules = mirror.latest_filters({"backup_web": "20261028020101906", "backup_new": None})
        self.assertEqual(rules, [
            "--filter=- /backup_new/",
            "--filter=+ /backup_web/",
            "--filter=+ /backup_web/20261028020101906/",
            "--filter=+ /backup_web/current/",
            "--filter=H /backup_web/*",
            "--filter=R /backup_web/*",
        ])

    def test_filters_refuse_names_that_could_escape(self):
        for selection in ({"backup_web/..": "20261028020101906"}, {"backup_web": "../etc"},
                          {"backup web": "20261028020101906"}):
            with self.assertRaises(ValueError):
                mirror.latest_filters(selection)
            with self.assertRaises(ValueError):
                mirror.seed_command("/srv/raven", selection)

    def test_deletion_waits_for_the_complete_transfer(self):
        options = mirror.latest_options(["-a", "--delete", "--inplace", "--stats", "--bwlimit=5000"])
        self.assertEqual(options, ["-a", "--stats", "--bwlimit=5000", "--delete-after", "--delay-updates"])

    def test_selection_rules_come_before_the_operator_rules(self):
        command = mirror.rsync_command(
            source_path="/home", username="raven", host="mirror.example.com", remote_path="/srv/raven",
            options=["-a", "--delete", "--filter=P backup_*/[0-9]*"], key_path="/run/key",
            known_hosts_path="/run/known", port=22, account_prefix="backup_",
            selection={"backup_web": "20261028020101906"},
        )
        self.assertEqual(command[1], "--filter=+ /backup_web/")
        self.assertLess(command.index("--filter=R /backup_web/*"), command.index("--filter=P backup_*/[0-9]*"))
        self.assertLess(command.index("--filter=P backup_*/[0-9]*"), command.index("--filter=+ /backup_*/"))
        self.assertIn("--delete-after", command)
        self.assertNotIn("--delete", command)

    def test_full_strategy_keeps_the_operator_options(self):
        command = mirror.rsync_command(
            source_path="/home", username="raven", host="mirror.example.com", remote_path="/srv/raven",
            options=["-a", "--delete"], key_path="/run/key", known_hosts_path="/run/known", port=22,
            account_prefix="backup_",
        )
        self.assertEqual(command[1:3], ["-a", "--delete"])
        self.assertNotIn("--delay-updates", command)

    def test_seed_links_the_previous_run_without_its_marker(self):
        command = mirror.seed_command("/srv/raven/", {"backup_web": "20261028020101906", "backup_new": None})
        self.assertTrue(command.startswith("cd /srv/raven || exit 0\n"))
        self.assertIn('cp -al -- "$1/$previous" "$seed"', command)
        self.assertIn('rm -f -- "$seed/.backup-ok"', command)
        self.assertTrue(command.endswith("seed backup_web 20261028020101906"))
        self.assertNotIn("backup_new", command)

    def test_seed_reports_runs_the_mirror_already_holds(self):
        command = mirror.seed_command("/srv/raven", {"backup_web": "20261028020101906"})
        self.assertIn('then echo "present $1: $2"; return 0; fi', command)
        self.assertIn('echo "seeded $1: $previous -> $2"', command)
        self.assertEqual(
            mirror.parse_seed_output(
                "seeded backup_web: 20261027020101906 -> 20261028020101906\n"
                "present backup_db: 20261028030101906\n\nnoise\n"
            ),
            (["backup_web: 20261027020101906 -> 20261028020101906"], ["backup_db: 20261028030101906"]),
        )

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

    def test_a_month_long_interval_passes_validation(self):
        target = mirror.validated_target(
            host="mirror.example.com", username="mirror", remote_path="/srv/raven",
            ssh_port=22, interval_hours=720, retention_days=0, rsync_options="-a --delete",
        )
        self.assertEqual(target["interval_hours"], 720)


class ValidationTests(unittest.TestCase):
    def base(self, **overrides):
        values = {
            "host": "Mirror.Example.COM", "username": "mirror", "remote_path": "/srv/raven/",
            "ssh_port": "2222", "interval_hours": "24", "retention_days": "30",
            "rsync_options": "-a --delete",
        }
        values.update(overrides)
        return mirror.validated_target(**values)

    def test_normalises_and_accepts(self):
        target = self.base()
        self.assertEqual(target["host"], "mirror.example.com")
        self.assertEqual(target["remote_path"], "/srv/raven")
        self.assertEqual(target["ssh_port"], 2222)
        self.assertEqual(target["rsync_options"], "-a --delete")

    def test_quota_is_optional(self):
        self.assertIsNone(self.base()["quota_bytes"])
        self.assertEqual(self.base(quota_gb="900")["quota_bytes"], 900 * 1024**3)

    def test_rejects_impossible_values(self):
        for overrides in (
            {"quota_gb": "-5"},
            {"host": "not a host"},
            {"username": "Root Admin"},
            {"remote_path": "relative/path"},
            {"remote_path": "/"},
            {"ssh_port": "0"},
            {"interval_hours": "0"},
            {"retention_days": "-1"},
        ):
            with self.assertRaises(ValueError, msg=str(overrides)):
                self.base(**overrides)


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


if __name__ == "__main__":
    unittest.main()
