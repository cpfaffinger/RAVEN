import shutil
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))

from portal_harness import PortalTestCase, hours_ahead, portal_core as core, portal_workers as workers  # noqa: E402


GIB = 1024**3
RSYNC_STATS = """Number of files: 12
Literal data: 1,234,567 bytes
Matched data: 42 bytes
Total transferred file size: 9,999,999 bytes
sent 1,300,000 bytes  received 4,000 bytes  2,000.00 bytes/sec
"""
ALREADY_CURRENT_STATS = """Number of files: 730 (reg: 547, dir: 183)
Number of created files: 0
Number of deleted files: 112,602 (reg: 96,054, dir: 11,882, link: 4,635, special: 31)
Number of regular files transferred: 0
Total transferred file size: 0 bytes
Literal data: 0 bytes
Matched data: 0 bytes
sent 25,046 bytes  received 22 bytes  10,027.20 bytes/sec
"""


class FakeRemote:
    """Answer the ssh commands of a replication the way the mirror host would."""

    def __init__(self, *, free=500 * GIB, used=200 * GIB, seed_output="", prune_output="", foreign_output=""):
        self.free = free
        self.used = used
        self.seed_output = seed_output
        self.prune_output = prune_output
        self.foreign_output = foreign_output
        self.commands = []

    def __call__(self, command, **_kwargs):
        remote = command[-1]
        self.commands.append(remote)
        stdout = ""
        if remote.startswith("df "):
            stdout = (
                "Filesystem 1-blocks Used Available Capacity Mounted\n"
                f"/dev/sdb1 {1000 * GIB} {1000 * GIB - self.free} {self.free} 50% /srv\n"
            )
        elif " du -s " in remote:
            used = self.used.pop(0) if isinstance(self.used, list) else self.used
            stdout = f"{used}\t/srv/raven\n"
        elif "seed()" in remote:
            stdout = self.seed_output
        elif "-mtime" in remote:
            stdout = self.prune_output
        elif "-printf" in remote:
            stdout = self.foreign_output
        return subprocess.CompletedProcess(command, 0, stdout, "")

    def ran(self, marker):
        return [command for command in self.commands if marker in command]


class MirrorRunTestCase(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.remote = FakeRemote()
        self.subprocess_run.side_effect = self.remote
        self.streaming = self.patch(workers, "run_streaming", return_value=(0, RSYNC_STATS))
        self.rsync = self.patch(workers.mirror_module, "rsync_command", wraps=workers.mirror_module.rsync_command)
        self.add_backup_run("backup_alpha", "20261030020000", complete=True)
        self.add_backup_run("backup_alpha", "20261031020000", complete=False)
        self.add_backup_run("backup_beta", "20261031020000", complete=False)
        (core.HOME_ROOT / "lost+found").mkdir()

    def add_backup_run(self, account, run, *, complete):
        directory = core.HOME_ROOT / account / run
        directory.mkdir(parents=True)
        if complete:
            (directory / ".backup-ok").touch()

    def replicate(self, **target_columns):
        """Queue a run for a new target and execute it the way the mirror worker does."""
        target_id = self.add_mirror_target(**target_columns)
        run_id = self.add_mirror_run(target_id, "queued")
        run = workers.claim_mirror_run()
        self.assertEqual(run["id"], run_id)
        workers.execute_mirror_run(run)
        return (
            self.row("SELECT * FROM mirror_runs WHERE id=?", run_id),
            self.mirror_target(target_id),
        )


class LatestStrategyTests(MirrorRunTestCase):
    def test_passes_the_newest_complete_run_of_every_account_into_rsync(self):
        run, _target = self.replicate(strategy="latest")
        self.assertEqual(run["status"], "success")
        self.assertEqual(
            self.rsync.call_args.kwargs["selection"],
            {"backup_alpha": "20261030020000", "backup_beta": None},
        )

    def test_the_selection_reaches_the_command_that_is_executed(self):
        self.replicate(strategy="latest")
        command = self.streaming.call_args.args[0]
        self.assertIn("--filter=+ /backup_alpha/20261030020000/", command)
        self.assertIn("--filter=- /backup_beta/", command)
        self.assertIn("--delete-after", command)
        self.assertNotIn("--delete", command)

    def test_skips_retention_pruning_even_with_a_retention_configured(self):
        self.remote.prune_output = "/srv/raven/backup_alpha/20250101000000\n"
        run, _target = self.replicate(strategy="latest", retention_days=30)
        self.assertEqual(self.remote.ran("-mtime"), [])
        self.assertEqual(run["status"], "success")
        self.assertNotIn("Aufbewahrung", run["output"])

    def test_seeds_the_new_run_on_the_mirror_before_the_transfer(self):
        self.remote.seed_output = "seeded backup_alpha: 20261029020000 -> 20261030020000\n"
        run, _target = self.replicate(strategy="latest")
        seeds = self.remote.ran("seed()")
        self.assertEqual(len(seeds), 1)
        self.assertIn("seed backup_alpha 20261030020000", seeds[0])
        self.assertNotIn("seed backup_beta", seeds[0])
        self.assertIn(
            "Als Basis vom vorherigen Stand übernommen (1):\nbackup_alpha: 20261029020000 -> 20261030020000",
            run["output"],
        )

    def test_a_run_already_on_the_mirror_is_named_and_not_called_missing(self):
        self.remote.seed_output = "present backup_alpha: 20261030020000\n"
        self.streaming.return_value = (0, ALREADY_CURRENT_STATS)
        run, target = self.replicate(strategy="latest")
        self.assertEqual(run["status"], "success")
        self.assertIn("Bereits auf dem Ziel vorhanden, wird nur abgeglichen (1):\nbackup_alpha: 20261030020000",
                      run["output"])
        self.assertNotIn("Kein vorheriger Stand", run["output"])
        self.assertTrue(run["summary"].endswith(
            "abgeschlossen, Ziel war bereits aktuell, 112.602 Einträge auf dem Ziel gelöscht"
        ))
        self.assertEqual(run["transferred_bytes"], 0)
        self.assertEqual(target["last_message"], run["summary"])

    def test_names_transferred_volume_and_deletions_of_a_real_transfer(self):
        self.streaming.return_value = (0, RSYNC_STATS + "Number of deleted files: 3 (reg: 3)\n")
        run, _target = self.replicate(strategy="latest")
        self.assertIn("uebertragen, 3 Einträge auf dem Ziel gelöscht", run["summary"])
        self.assertIn("Kein vorheriger Stand als Basis übernommen", run["output"])

    def test_names_an_account_without_a_complete_run_in_the_output(self):
        run, _target = self.replicate(strategy="latest")
        self.assertIn("backup_alpha: 20261030020000", run["output"])
        self.assertIn("backup_beta: kein vollständiger Lauf", run["output"])


class BandwidthTests(MirrorRunTestCase):
    def limits(self, **columns):
        self.replicate(**columns)
        return [part for part in self.streaming.call_args.args[0] if part.startswith("--bwlimit")]

    def test_the_limit_of_the_target_applies_unless_the_options_name_one(self):
        self.assertEqual(self.limits(name="box1"), [])
        self.assertEqual(self.limits(name="box2", bandwidth_mbytes=8), ["--bwlimit=8M"])
        self.assertEqual(self.limits(name="box3", bandwidth_mbytes=8, rsync_options="-a --bwlimit=3M"), ["--bwlimit=3M"])


class FullStrategyTests(MirrorRunTestCase):
    def test_transfers_without_a_selection(self):
        self.replicate(strategy="full")
        self.assertIsNone(self.rsync.call_args.kwargs["selection"])
        self.assertEqual(self.remote.ran("seed()"), [])

    def test_prunes_by_retention_after_a_good_transfer(self):
        self.remote.prune_output = "/srv/raven/backup_alpha/20250101000000\n"
        run, _target = self.replicate(strategy="full", retention_days=30)
        prunes = self.remote.ran("-mtime")
        self.assertEqual(len(prunes), 1)
        self.assertIn("-mtime +30", prunes[0])
        self.assertIn("Aufbewahrung 30 Tage: 1 Laeufe entfernt", run["output"])

    def test_keeps_every_run_without_a_retention(self):
        self.replicate(strategy="full", retention_days=0)
        self.assertEqual(self.remote.ran("-mtime"), [])


class TransferResultTests(MirrorRunTestCase):
    def test_a_non_zero_rsync_status_ends_in_failure(self):
        self.streaming.return_value = (23, "rsync error: some files could not be transferred\n")
        run, target = self.replicate(next_run_at=hours_ahead(216))
        self.assertEqual(run["status"], "failure")
        self.assertEqual(run["exit_code"], 23)
        self.assertEqual(run["summary"], "rsync endete mit Status 23")
        self.assertIn("rsync error", run["output"])
        self.assertIsNotNone(run["finished_at"])
        self.assertEqual(target["last_status"], "failure")
        self.assertEqual(target["last_message"], "rsync endete mit Status 23")

    def test_a_failed_transfer_pulls_the_retry_forward(self):
        self.streaming.return_value = (12, "")
        _run, target = self.replicate(next_run_at=hours_ahead(216))
        retry = datetime.fromisoformat(target["next_run_at"]) - datetime.now(timezone.utc)
        self.assertLess(abs(retry - timedelta(hours=workers.MIRROR_RETRY_HOURS)), timedelta(minutes=1))

    def test_a_failed_transfer_neither_prunes_nor_lists_foreign_entries(self):
        self.streaming.return_value = (12, "")
        self.replicate(strategy="full", retention_days=30)
        self.assertEqual(self.remote.ran("-mtime"), [])
        self.assertEqual(self.remote.ran("-printf"), [])

    def test_a_file_that_vanished_mid_transfer_counts_as_success(self):
        self.streaming.return_value = (24, RSYNC_STATS)
        run, target = self.replicate()
        self.assertEqual(run["status"], "success")
        self.assertEqual(run["exit_code"], 24)
        self.assertEqual(target["last_status"], "success")

    def test_success_records_the_transferred_bytes_from_literal_data(self):
        run, target = self.replicate()
        self.assertEqual(run["status"], "success")
        self.assertEqual(run["exit_code"], 0)
        self.assertEqual(run["transferred_bytes"], 1_234_567)
        self.assertIn(core.format_size(1_234_567), run["summary"])
        self.assertEqual(target["last_message"], run["summary"])

    def test_success_leaves_the_regular_schedule_alone(self):
        next_run_at = hours_ahead(216)
        _run, target = self.replicate(next_run_at=next_run_at)
        self.assertEqual(target["next_run_at"], next_run_at)

    def test_success_records_no_byte_count_without_statistics(self):
        self.streaming.return_value = (0, "")
        run, _target = self.replicate()
        self.assertEqual(run["status"], "success")
        self.assertIsNone(run["transferred_bytes"])

    def test_reports_what_stayed_on_the_mirror_outside_the_accounts(self):
        self.remote.foreign_output = "old-data\nnotes.txt\n"
        run, _target = self.replicate()
        self.assertIn("weiterhin auf dem Ziel vorhanden (2): old-data, notes.txt", run["output"])

    def test_stores_the_disk_usage_of_the_target(self):
        self.remote.free = 123 * GIB
        _run, target = self.replicate()
        self.assertEqual(target["free_bytes"], 123 * GIB)
        self.assertEqual(target["total_bytes"], 1000 * GIB)
        self.assertIsNotNone(target["space_checked_at"])

    def test_publishes_progress_while_the_transfer_runs(self):
        seen = []

        def transfer(_command, _timeout, publish):
            publish("to-chk=5/12")
            seen.append(self.row("SELECT output FROM mirror_runs ORDER BY id DESC LIMIT 1")["output"])
            return 0, RSYNC_STATS

        self.streaming.side_effect = transfer
        self.replicate()
        self.assertIn("to-chk=5/12", seen[0])


class QuotaTests(MirrorRunTestCase):
    def test_measures_the_used_space_after_every_run_without_a_quota(self):
        self.remote.used = 321 * GIB
        run, target = self.replicate()
        self.assertEqual(len(self.remote.ran(" du -s ")), 1)
        self.assertEqual(target["used_bytes"], 321 * GIB)
        self.assertIsNotNone(target["used_checked_at"])
        self.assertIn("Von RAVEN belegt: 321.00 GB", run["output"])
        self.assertEqual(run["status"], "success")

    def test_a_quota_is_checked_before_the_transfer(self):
        self.remote.used = [200 * GIB, 250 * GIB]
        run, target = self.replicate(quota_bytes=900 * GIB)
        self.assertEqual(len(self.remote.ran(" du -s ")), 2)
        self.assertEqual(run["status"], "success")
        self.assertEqual(target["used_bytes"], 250 * GIB)
        self.assertIn("von 900.00 GB Kontingent", run["output"])

    def test_an_exhausted_quota_stops_the_run_although_the_disk_has_room(self):
        self.remote.free = 5000 * GIB
        self.remote.used = 900 * GIB - workers.MIRROR_MIN_FREE_BYTES // 2
        run, target = self.replicate(quota_bytes=900 * GIB)
        self.streaming.assert_not_called()
        self.assertEqual(run["status"], "failure")
        self.assertIn("Speicherkontingent", run["summary"])
        self.assertIn("ausgeschöpft", run["summary"])
        self.assertEqual(target["last_status"], "failure")

    def test_a_full_disk_still_wins_over_a_roomy_quota(self):
        self.remote.free = workers.MIRROR_MIN_FREE_BYTES - 1
        self.remote.used = 10 * GIB
        run, _target = self.replicate(quota_bytes=900 * GIB)
        self.streaming.assert_not_called()
        self.assertIn("ist voll", run["summary"])

    def test_a_run_that_overshoots_the_quota_alarms(self):
        self.remote.used = [800 * GIB, 950 * GIB]
        run, target = self.replicate(quota_bytes=900 * GIB, next_run_at=hours_ahead(216))
        self.streaming.assert_called_once()
        self.assertEqual(run["status"], "failure")
        self.assertIn("Speicherkontingent überschritten", run["summary"])
        self.assertEqual(target["used_bytes"], 950 * GIB)

    def test_an_unmeasurable_usage_does_not_stop_the_transfer(self):
        def remote(command, **kwargs):
            if " du -s " in command[-1]:
                return subprocess.CompletedProcess(command, 1, "", "du: cannot read")
            return self.remote(command, **kwargs)

        self.subprocess_run.side_effect = remote
        run, target = self.replicate(quota_bytes=900 * GIB)
        self.assertEqual(run["status"], "success")
        self.assertIn("Belegter Platz konnte nicht gemessen werden: du: cannot read", run["output"])
        self.assertIsNone(target["used_bytes"])


class MeasurementTests(MirrorRunTestCase):
    def setUp(self):
        super().setUp()
        workers.MIRROR_MEASURING.clear()
        workers.MIRROR_MEASURE_RESULTS.clear()
        self.addCleanup(workers.MIRROR_MEASURING.clear)
        self.addCleanup(workers.MIRROR_MEASURE_RESULTS.clear)

    def test_stores_free_space_and_usage_without_a_transfer(self):
        self.remote.free = 123 * GIB
        self.remote.used = 456 * GIB
        target_id = self.add_mirror_target(quota_bytes=900 * GIB)
        workers.MIRROR_MEASURING.add(target_id)
        workers.measure_mirror_space(target_id)
        target = self.mirror_target(target_id)
        self.assertEqual(target["free_bytes"], 123 * GIB)
        self.assertEqual(target["used_bytes"], 456 * GIB)
        self.streaming.assert_not_called()
        self.assertEqual(self.remote.ran("seed()"), [])
        self.assertNotIn(target_id, workers.MIRROR_MEASURING)
        self.assertIn("Von RAVEN belegt: 456.00 GB von 900.00 GB Kontingent", workers.MIRROR_MEASURE_RESULTS[target_id])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_a_failed_measurement_is_reported_and_releases_the_target(self):
        target_id = self.add_mirror_target()
        workers.MIRROR_MEASURING.add(target_id)
        self.subprocess_run.side_effect = OSError("unreachable")
        workers.measure_mirror_space(target_id)
        self.assertNotIn(target_id, workers.MIRROR_MEASURING)
        note = workers.MIRROR_MEASURE_RESULTS[target_id]
        self.assertIn("Zielspeicher konnte nicht gelesen werden: unreachable", note)
        self.assertIn("Belegter Platz konnte nicht gemessen werden: unreachable", note)
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_a_target_is_measured_only_once_at_a_time(self):
        target_id = self.add_mirror_target()
        thread = self.patch(workers.threading, "Thread")
        self.assertTrue(workers.start_mirror_measurement(target_id))
        self.assertFalse(workers.start_mirror_measurement(target_id))
        thread.assert_called_once()
        self.assertEqual(thread.call_args.kwargs["args"], (target_id,))

    def test_measurement_credentials_stay_apart_from_a_replication(self):
        target_id = self.add_mirror_target()
        target = self.mirror_target(target_id)
        run_key, _ = self.scratch_credentials(target)
        measure_key, _ = self.scratch_credentials(target, "measure")
        self.assertNotEqual(run_key, measure_key)


class RefusedRunTests(MirrorRunTestCase):
    def test_a_full_target_is_not_replicated_to(self):
        self.remote.free = workers.MIRROR_MIN_FREE_BYTES - 1
        run, target = self.replicate()
        self.streaming.assert_not_called()
        self.assertEqual(run["status"], "failure")
        self.assertIn("ist voll", run["summary"])
        self.assertEqual(target["last_status"], "failure")

    def test_an_unreadable_disk_usage_does_not_stop_the_transfer(self):
        def remote(command, **kwargs):
            if command[-1].startswith("df "):
                return subprocess.CompletedProcess(command, 1, "", "permission denied")
            return self.remote(command, **kwargs)

        self.subprocess_run.side_effect = remote
        run, _target = self.replicate()
        self.assertEqual(run["status"], "success")
        self.assertIn("Zielspeicher konnte nicht gelesen werden: permission denied", run["output"])

    def test_forbidden_rsync_options_fail_before_any_credential_is_written(self):
        run, _target = self.replicate(rsync_options="-a --rsh=/bin/sh")
        self.assertEqual(run["status"], "failure")
        self.assertEqual(run["exit_code"], 2)
        self.assertEqual(self.remote.commands, [])
        self.streaming.assert_not_called()
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_a_target_deleted_after_the_claim_ends_quietly(self):
        target_id = self.add_mirror_target()
        self.add_mirror_run(target_id, "queued")
        run = workers.claim_mirror_run()
        self.execute("DELETE FROM mirror_targets WHERE id=?", target_id)
        workers.execute_mirror_run(run)
        self.streaming.assert_not_called()
        self.assertEqual(self.count("mirror_runs"), 0)


class MissingSourceTests(MirrorRunTestCase):
    """To rsync a home that is missing looks like a deleted one, and the mirror may hold its only copy."""

    def setUp(self):
        super().setUp()
        self.linux_accounts = {"backup_alpha", "backup_beta"}
        self.patch(core.pwd, "getpwnam", side_effect=self.linux_account)
        self.add_client("alpha")
        self.add_client("beta")
        self.targets = 0

    def linux_account(self, name):
        if name not in self.linux_accounts:
            raise KeyError(name)
        return SimpleNamespace(pw_dir=str(core.HOME_ROOT / name))

    def replicate_as(self, strategy, **columns):
        self.targets += 1
        return self.replicate(name=f"box{self.targets}", strategy=strategy, **columns)

    def remove_home(self, account):
        shutil.rmtree(core.HOME_ROOT / account)

    def assert_refused(self, strategy, *, naming):
        run, target = self.replicate_as(strategy, next_run_at=hours_ahead(216))
        self.streaming.assert_not_called()
        self.assertEqual(self.remote.ran("seed()"), [])
        self.assertEqual(run["status"], "failure")
        self.assertIn(naming, run["summary"])
        self.assertIn("Spiegel bleibt unverändert", run["summary"])
        self.assertEqual(target["last_status"], "failure")

    def assert_kept(self, account, *, reason):
        for strategy in ("latest", "full"):
            with self.subTest(strategy):
                run, _target = self.replicate_as(strategy)
                self.assertEqual(run["status"], "success")
                self.assertIn(f"--filter=P /{account}/", self.streaming.call_args.args[0])
                self.assertRegex(run["output"], f"{account}: .*{reason}.*, Spiegel bleibt unverändert")
                self.assertIn(f"nicht abgeglichen: {account}", run["summary"])

    def report_success(self, slug, run_id):
        client = self.row("SELECT id FROM clients WHERE slug=?", slug)["id"]
        self.insert("status_events", client_id=client, event="success", run_id=run_id, payload="{}",
                    created_at=core.now_iso())

    def test_a_first_run_that_is_not_finished_does_not_give_up_the_copy(self):
        self.remove_home("backup_beta")
        self.add_backup_run("backup_beta", "20261223020000000", complete=False)
        self.assert_kept("backup_beta", reason="kein vollständiger Lauf")

    def test_a_home_behind_the_last_reported_run_keeps_the_newer_copy(self):
        # Old data below the mount point of /home, or a restore that is still going on.
        self.report_success("alpha", "20261029020000000")
        self.report_success("alpha", "20261222020000000")
        self.assert_kept("backup_alpha", reason="20261222020000000")

    def test_a_home_with_the_last_reported_run_is_replicated(self):
        self.add_backup_run("backup_alpha", "20261222020000000", complete=True)
        self.report_success("alpha", "20261222020000000")
        for strategy in ("latest", "full"):
            self.replicate_as(strategy)
            self.assertNotIn("--filter=P /backup_alpha/", self.streaming.call_args.args[0])

    def test_an_entry_that_cannot_be_read_costs_only_its_own_account(self):
        # A link to an overlong name makes is_dir() raise, and every source may create one.
        (core.HOME_ROOT / "backup_beta" / "20261223").symlink_to("a" * 300)
        self.assert_kept("backup_beta", reason="nicht lesbar")
        self.assertNotIn("--filter=P /backup_alpha/", self.streaming.call_args.args[0])

    def test_a_home_that_cannot_be_opened_costs_only_its_own_account(self):
        beta = core.HOME_ROOT / "backup_beta"
        real_is_dir, real_iterdir = Path.is_dir, Path.iterdir

        def refuse(real):
            def call(path, *args, **kwargs):
                if path == beta:
                    raise PermissionError(13, "Permission denied", str(path))
                return real(path, *args, **kwargs)
            return call

        self.patch(Path, "is_dir", new=refuse(real_is_dir))
        self.patch(Path, "iterdir", new=refuse(real_iterdir))
        self.assert_kept("backup_beta", reason="nicht lesbar")
        self.assertNotIn("--filter=P /backup_alpha/", self.streaming.call_args.args[0])

    def test_a_home_that_is_a_link_keeps_its_copy(self):
        elsewhere = self.scratch / "disk2"
        (core.HOME_ROOT / "backup_alpha").rename(elsewhere)
        (core.HOME_ROOT / "backup_alpha").symlink_to(elsewhere)
        self.addCleanup((core.HOME_ROOT / "backup_alpha").unlink)
        self.assert_kept("backup_alpha", reason="Link")

    def test_a_name_with_capital_letters_does_not_stop_the_others(self):
        self.add_client("DC01")
        self.assert_kept("backup_DC01", reason="fehlen")

    def test_accounts_with_capital_letters_alone_are_accounts_too(self):
        self.execute("DELETE FROM clients")
        self.remove_home("backup_alpha")
        self.remove_home("backup_beta")
        self.add_backup_run("backup_DC01", "20261222020000000", complete=True)
        self.assertEqual(self.replicate_as("full")[0]["status"], "success")

    def test_the_mount_is_only_suspected_if_servers_are_registered(self):
        self.execute("DELETE FROM clients")
        self.remove_home("backup_alpha")
        self.remove_home("backup_beta")
        run, _target = self.replicate_as("latest")
        self.assertIn("Präfix backup_", run["summary"])
        self.assertNotIn("eingehängt", run["summary"])

    def test_a_home_root_without_any_account_is_not_replicated(self):
        # /home on its own disk that is not mounted: an empty folder.
        self.remove_home("backup_alpha")
        self.remove_home("backup_beta")
        for strategy in ("latest", "full"):
            with self.subTest(strategy):
                self.assert_refused(strategy, naming="eingehängt")

    def test_it_is_not_replicated_without_a_registered_server_either(self):
        self.execute("DELETE FROM clients")
        self.remove_home("backup_alpha")
        self.remove_home("backup_beta")
        self.assert_refused("full", naming="backup_")

    def test_a_missing_home_of_an_existing_linux_account_stops_the_run(self):
        self.remove_home("backup_beta")
        for strategy in ("latest", "full"):
            with self.subTest(strategy):
                self.assert_refused(strategy, naming="backup_beta")

    def test_the_checker_alarms_about_a_refused_run(self):
        self.remove_home("backup_beta")
        self.replicate_as("latest")
        states = workers.checker_mirror_states()["mirrors"]
        self.assertEqual(states[0]["last_status"], "failure")
        self.assertIn("backup_beta", states[0]["last_message"])

    def test_a_server_without_home_and_linux_account_keeps_its_copy(self):
        # A target server that was set up again gets its accounts back one by one.
        self.remove_home("backup_beta")
        self.linux_accounts.discard("backup_beta")
        self.assert_kept("backup_beta", reason="fehlen")
        self.assertNotIn("--filter=P /backup_alpha/", self.streaming.call_args.args[0])

    def test_a_home_without_any_backup_keeps_its_copy(self):
        self.remove_home("backup_beta")
        (core.HOME_ROOT / "backup_beta" / ".ssh").mkdir(parents=True)
        self.assert_kept("backup_beta", reason="kein vollständiger Lauf")

    def test_the_retention_of_the_mirror_passes_over_a_kept_account(self):
        self.remove_home("backup_beta")
        self.linux_accounts.discard("backup_beta")
        self.replicate_as("full", retention_days=30)
        prune = self.remote.ran("-mtime")[0]
        self.assertIn("backup_beta", prune)
        self.assertNotIn("backup_alpha", prune)

    def test_a_server_removed_from_the_portal_leaves_the_mirror_as_before(self):
        self.remove_home("backup_beta")
        self.execute("DELETE FROM clients WHERE slug='beta'")
        run, _target = self.replicate_as("full")
        self.assertEqual(run["status"], "success")
        self.assertNotIn("--filter=P /backup_beta/", self.streaming.call_args.args[0])

    def test_an_account_outside_the_configured_prefix_is_not_missed(self):
        self.linux_accounts.add("legacy_web")
        self.add_client("web", username="legacy_web")
        self.assertEqual(self.replicate_as("full")[0]["status"], "success")


class FailedRunTests(MirrorRunTestCase):
    def test_a_timeout_is_recorded_with_the_partial_output(self):
        self.streaming.side_effect = subprocess.TimeoutExpired("rsync", 1, output=b"partial transfer")
        run, target = self.replicate(next_run_at=hours_ahead(216))
        self.assertEqual(run["status"], "failure")
        self.assertEqual(run["exit_code"], 124)
        self.assertIn("Zeitlimit", run["summary"])
        self.assertIn("partial transfer", run["output"])
        self.assertEqual(target["last_status"], "failure")

    def test_an_unexpected_error_does_not_leave_the_run_running(self):
        self.streaming.side_effect = OSError("rsync is gone")
        run, _target = self.replicate()
        self.assertEqual(run["status"], "failure")
        self.assertEqual(run["exit_code"], 2)
        self.assertEqual(run["summary"], "OSError: rsync is gone")

    def test_credentials_are_removed_after_every_outcome(self):
        outcomes = {
            "success": lambda: None,
            "rsync failure": lambda: setattr(self.streaming, "return_value", (23, "")),
            "exception": lambda: setattr(self.streaming, "side_effect", OSError("gone")),
        }
        for index, (name, arrange) in enumerate(outcomes.items()):
            with self.subTest(name):
                arrange()
                self.replicate(name=f"box{index}")
                self.assertEqual(list(self.scratch.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
