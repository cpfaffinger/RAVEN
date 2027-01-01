import json
import os
import shutil
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))

from portal_harness import PortalTestCase, hours_ago, hours_ahead, portal_copies as copies, portal_core as core  # noqa: E402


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
    """Answer the ssh commands of a copy the way the target would."""

    def __init__(self):
        self.free, self.used = 500 * GIB, 200 * GIB
        self.seed_output = ""
        # What the target holds after the transfer; None: everything that was sent.
        self.runs = None
        self.sent = {}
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
        elif "echo end" in remote:
            runs = self.runs if self.runs is not None else {
                (account, run): 1_700_000_000 for account, found in self.sent.items() for run in found}
            stdout = "".join(
                f"run {account}/{run}\n" + (f"done ./{account}/{run} {finished}.5\n" if finished else "")
                for (account, run), finished in runs.items()) + "end\n"
        elif "rm -rf" in remote:
            stdout = "\n".join(line.rsplit("echo ", 1)[1] for line in remote.splitlines() if "echo " in line)
        return subprocess.CompletedProcess(command, 0, stdout, "")

    def ran(self, marker):
        return [command for command in self.commands if marker in command]


class CopyTestCase(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.remote = FakeRemote()
        self.subprocess_run.side_effect = self.remote
        self.streaming = self.patch(copies, "run_streaming", return_value=(0, RSYNC_STATS))
        build = copies.mirror.rsync_command

        def sent(**values):
            self.remote.sent = values["selection"]
            return build(**values)

        self.rsync = self.patch(copies.mirror, "rsync_command", side_effect=sent)
        self.linux_accounts = {"backup_alpha", "backup_beta"}
        self.patch(core.pwd, "getpwnam", side_effect=self.linux_account)
        self.add_client("alpha")
        self.add_client("beta")
        self.add_backup_run("backup_alpha", "20261030020000", complete=True)
        self.add_backup_run("backup_alpha", "20261031020000", complete=False)
        self.add_backup_run("backup_beta", "20261031020000", complete=False)
        (core.HOME_ROOT / "lost+found").mkdir()

    def add_backup_run(self, account, run, *, complete):
        directory = core.HOME_ROOT / account / run
        directory.mkdir(parents=True)
        if complete:
            (directory / ".backup-ok").touch()

    def linux_account(self, name):
        if name not in self.linux_accounts:
            raise KeyError(name)
        return SimpleNamespace(pw_dir=str(core.HOME_ROOT / name))

    def copy(self, name="box1", *, values=None, target=None, **columns):
        """Queue a job for a new target and execute it the way the worker does; return the job, the copy and the target."""
        target_id = self.add_storage_target(name, values=values, **(target or {}))
        copy_id = self.add_server_copy(target_id, **columns)
        return self.run_job(target_id, copy_id)

    def run_job(self, target_id, *copy_ids):
        job_id = self.add_storage_job(target_id, copies=copy_ids)
        job = copies.claim_job()
        self.assertEqual(job["id"], job_id)
        copies.execute_job(job)
        return (
            self.row("SELECT * FROM storage_jobs WHERE id=?", job_id),
            self.row("SELECT * FROM backup_policy_copies WHERE id=?", copy_ids[0]),
            self.row("SELECT * FROM storage_targets WHERE id=?", target_id),
        )

    def selection(self):
        return self.rsync.call_args.kwargs["selection"]


class SelectionTests(CopyTestCase):
    def setUp(self):
        super().setUp()
        for run in ("20261028020000", "20261029020000"):
            self.add_backup_run("backup_alpha", run, complete=True)

    def finished(self, run, days):
        marker = core.HOME_ROOT / "backup_alpha" / run / ".backup-ok"
        moment = (datetime.now(timezone.utc) - timedelta(days=days)).timestamp()
        os.utime(marker, (moment, moment))

    def test_the_newest_complete_run_of_every_server_goes(self):
        job, _copy, _target = self.copy(keep="latest")
        self.assertEqual(job["status"], "success")
        self.assertEqual(self.selection(), {"backup_alpha": ["20261030020000"]})
        self.assertIn("backup_beta: kein vollständiger Lauf", job["output"])

    def test_the_same_as_at_the_main_place_goes(self):
        self.copy(keep="same")
        self.assertEqual(self.selection(), {"backup_alpha": ["20261028020000", "20261029020000", "20261030020000"]})
        self.assertEqual(self.rsync.call_args.kwargs["keep_others"], [])

    def test_a_retention_of_its_own_picks_by_age_and_keeps_a_minimum(self):
        for run, days in (("20261028020000", 90), ("20261029020000", 60), ("20261030020000", 50)):
            self.finished(run, days)
        self.copy(keep="days", keep_days=55, keep_minimum=1)
        self.assertEqual(self.selection(), {"backup_alpha": ["20261030020000"]})
        self.assertEqual(self.rsync.call_args.kwargs["keep_others"], ["backup_alpha"])
        self.copy("box2", keep="days", keep_days=55, keep_minimum=2)
        self.assertEqual(self.selection(), {"backup_alpha": ["20261029020000", "20261030020000"]})

    def test_a_retention_of_its_own_removes_only_what_outlived_it(self):
        now = int(datetime.now(timezone.utc).timestamp())
        self.remote.runs = {
            ("backup_alpha", "20261001020000"): now - 90 * 86400, ("backup_alpha", "20261015020000"): now - 20 * 86400,
            ("backup_alpha", "20261016020000"): 0, ("backup_alpha", "20261030020000"): now,
            ("backup_beta", "20261001020000"): now - 90 * 86400, ("backup_gone", "20261001020000"): now - 90 * 86400,
        }
        self.remote.runs |= {("backup_alpha", run): now for run in ("20261028020000", "20261029020000")}
        job, _copy, target = self.copy(keep="days", keep_days=30, keep_minimum=1)
        self.assertEqual(job["status"], "success", job["output"])
        removal = self.remote.ran("rm -rf")[-1]
        for run in ("backup_alpha/20261001020000", "backup_alpha/20261016020000"):
            self.assertIn(run, removal)
        # The one is not copied at the moment, the other one not at all: nobody knows whether they are needed.
        for account in ("backup_beta", "backup_gone", "backup_alpha/20261015020000", "backup_alpha/20261030020000"):
            self.assertNotIn(account, removal)
        left = {(row["slug"], row["run_id"]) for row in self.rows("SELECT * FROM backups WHERE target_id=?", target["id"])}
        self.assertEqual(left, {
            *(("backup_alpha", run) for run in ("20261015020000", "20261028020000", "20261029020000", "20261030020000")),
            ("backup_beta", "20261001020000"), ("backup_gone", "20261001020000"),
        })

    def test_what_is_complete_there_is_left_alone_until_a_copy_failed(self):
        """The main place may remove an old run at any moment, and its copy shall outlive that."""
        runs = ["20261028020000", "20261029020000", "20261030020000"]
        _job, copy, target = self.copy(keep="days", keep_days=3650)
        self.assertEqual(self.selection(), {"backup_alpha": runs})
        self.add_backup_run("backup_alpha", "20261101020000", complete=True)
        self.streaming.return_value = (23, "")
        self.run_job(target["id"], copy["id"])
        self.assertEqual(self.selection(), {"backup_alpha": ["20261101020000"]})
        self.streaming.return_value = (0, RSYNC_STATS)
        self.run_job(target["id"], copy["id"])
        self.assertEqual(self.selection(), {"backup_alpha": [*runs, "20261101020000"]})

    def test_one_job_covers_policies_with_different_rules(self):
        other = self.add_policy("Lange")
        self.add_client("gamma", policy_id=other)
        self.add_client("delta", policy_id=self.add_policy("Ohne Kopie"))
        self.linux_accounts |= {"backup_gamma", "backup_delta"}
        for account in ("backup_gamma", "backup_delta"):
            for run in ("20261029020000", "20261030020000"):
                self.add_backup_run(account, run, complete=True)
        target = self.add_storage_target()
        both = self.add_server_copy(target, keep="latest"), self.add_server_copy(target, other, keep="same")
        self.run_job(target, *both)
        self.assertEqual(self.selection(), {
            "backup_alpha": ["20261030020000"], "backup_gamma": ["20261029020000", "20261030020000"]})
        # The other policy is not due yet, so its servers are none of this job's business.
        self.run_job(target, both[0])
        self.assertEqual(self.selection(), {"backup_alpha": ["20261030020000"]})

    def test_a_home_without_a_server_in_the_portal_is_left_out(self):
        self.add_backup_run("backup_stranger", "20261030020000", complete=True)
        self.copy(keep="same")
        self.assertNotIn("backup_stranger", self.selection())

    def test_runs_are_prepared_from_what_the_target_has(self):
        self.remote.seed_output = "seeded backup_alpha: 20261029020000 -> 20261030020000\n"
        job, _copy, _target = self.copy(keep="latest")
        self.assertIn("seed backup_alpha 20261030020000", self.remote.ran("seed()")[0])
        self.assertIn(
            "Als Basis vom vorherigen Stand übernommen (1):\nbackup_alpha: 20261029020000 -> 20261030020000", job["output"])

    def test_a_run_that_is_there_already_is_named_and_not_called_missing(self):
        self.remote.seed_output = "present backup_alpha: 20261030020000\n"
        self.streaming.return_value = (0, ALREADY_CURRENT_STATS)
        job, copy, _target = self.copy(keep="latest")
        self.assertEqual(job["status"], "success")
        self.assertIn("Bereits auf dem Ziel vorhanden, wird nur abgeglichen (1):\nbackup_alpha: 20261030020000", job["output"])
        self.assertNotIn("Kein vorheriger Stand", job["output"])
        self.assertIn("abgeschlossen, Ziel war bereits aktuell, 112.602 Einträge auf dem Ziel gelöscht", job["summary"])
        self.assertEqual(copy["last_message"], job["summary"])


class InventoryTests(CopyTestCase):
    def stored(self, target_id=None):
        return {(row["slug"], row["run_id"]): row["state"] for row in self.rows(
            "SELECT * FROM backups WHERE kind='server' AND target_id IS ?", target_id)}

    def test_this_host_knows_its_runs_and_their_sizes(self):
        self.insert("status_events", client_id=self.row("SELECT id FROM clients WHERE slug='alpha'")["id"], event="success",
                    run_id="20261030020000", payload='{"logical_run_bytes": 4096}', created_at=core.now_iso())
        copies.index_homes()
        self.assertEqual(self.stored(), {
            ("backup_alpha", "20261030020000"): "stored", ("backup_alpha", "20261031020000"): "incomplete",
            ("backup_beta", "20261031020000"): "incomplete",
        })
        self.assertEqual(self.row("SELECT size_bytes FROM backups WHERE run_id='20261030020000'")["size_bytes"], 4096)
        shutil.rmtree(core.HOME_ROOT / "backup_alpha" / "20261030020000")
        copies.index_homes()
        self.assertNotIn(("backup_alpha", "20261030020000"), self.stored())

    def test_a_disk_that_is_not_there_empties_no_inventory(self):
        copies.index_homes()
        before = self.stored()
        shutil.rmtree(core.HOME_ROOT / "backup_alpha")
        copies.index_homes()
        self.assertEqual(self.stored(), before)

    def test_a_copy_enters_what_it_finds_and_forgets_what_it_rotated_away(self):
        _job, copy, target = self.copy(keep="latest")
        self.assertEqual(self.stored(target["id"]), {("backup_alpha", "20261030020000"): "stored"})
        self.assertIsNotNone(copy["last_success_at"])
        self.add_backup_run("backup_alpha", "20261101020000", complete=True)
        self.run_job(target["id"], copy["id"])
        self.assertEqual(self.stored(target["id"]), {("backup_alpha", "20261101020000"): "stored"})

    def test_a_run_that_vanished_between_the_copies_shows_up(self):
        _job, _copy, target = self.copy(keep="latest")
        self.remote.runs = {}
        row = self.row("SELECT * FROM storage_targets WHERE id=?", target["id"])
        self.assertEqual(copies.index_target(row), 0)
        self.assertEqual(self.stored(target["id"]), {("backup_alpha", "20261030020000"): "missing"})
        self.assertEqual(copies.checker_copy_states()["copies"][0]["missing"], 1)

    def test_a_loss_stays_visible_after_the_next_copy(self):
        for run in ("20261028020000", "20261029020000"):
            self.add_backup_run("backup_alpha", run, complete=True)
        _job, copy, target = self.copy(keep="days", keep_days=3650)
        # Beside it lies what a server left behind that is gone from the portal.
        finished = int(datetime.now(timezone.utc).timestamp())
        everything = {("backup_alpha", run): finished for run in ("20261028020000", "20261029020000", "20261030020000")}
        self.remote.runs = {**everything, ("backup_gone", "20261001020000"): finished}
        self.run_job(target["id"], copy["id"])
        shutil.rmtree(core.HOME_ROOT / "backup_alpha" / "20261028020000")
        self.remote.runs = {key: value for key, value in everything.items() if key[1] != "20261028020000"}
        self.run_job(target["id"], copy["id"])
        self.assertEqual({key for key, state in self.stored(target["id"]).items() if state == "missing"},
                         {("backup_alpha", "20261028020000"), ("backup_gone", "20261001020000")})
        self.assertEqual(copies.checker_copy_states()["copies"][0]["missing"], 2)
        # Once it would have expired there anyway, nobody misses it any more.
        self.execute("UPDATE backup_policy_copies SET keep_days=30")
        self.execute("UPDATE backups SET completed_at=? WHERE state='missing' AND slug='backup_alpha'", hours_ago(24 * 40))
        self.run_job(target["id"], copy["id"])
        self.assertNotIn(("backup_alpha", "20261028020000"), self.stored(target["id"]))

    def test_an_answer_that_is_cut_short_changes_nothing(self):
        _job, _copy, target = self.copy(keep="latest")
        before = self.stored(target["id"])
        self.subprocess_run.side_effect = lambda command, **_kwargs: subprocess.CompletedProcess(command, 0, "", "")
        with self.assertRaises(ValueError):
            copies.index_target(self.row("SELECT * FROM storage_targets WHERE id=?", target["id"]))
        self.assertEqual(self.stored(target["id"]), before)

    def test_a_target_is_not_read_while_a_job_rearranges_it(self):
        _job, copy, target = self.copy(keep="latest")
        self.add_storage_job(target["id"], "running", (copy["id"],))
        self.remote.commands.clear()
        self.assertIsNone(copies.index_target(self.row("SELECT * FROM storage_targets WHERE id=?", target["id"])))
        self.assertEqual(self.remote.commands, [])

    def test_a_run_that_did_not_arrive_fails_the_job(self):
        self.remote.runs = {("backup_alpha", "20261030020000"): 0}
        job, copy, _target = self.copy(keep="latest")
        self.assertEqual((job["status"], copy["last_status"]), ("failure", "failure"))
        self.assertIn("backup_alpha/20261030020000", job["summary"])

    def test_a_run_this_host_rotated_away_meanwhile_is_no_failure(self):
        def transfer(*_args):
            shutil.rmtree(core.HOME_ROOT / "backup_alpha" / "20261030020000")
            self.remote.runs = {}
            return 24, RSYNC_STATS

        self.streaming.side_effect = transfer
        self.assertEqual(self.copy(keep="latest")[0]["status"], "success")


class ScheduleTests(CopyTestCase):
    def queued(self):
        copies.enqueue_due()
        return [(row["target_id"], json.loads(row["copy_ids"])) for row in self.rows(
            "SELECT * FROM storage_jobs WHERE status='queued' ORDER BY id")]

    def next_run(self, copy_id):
        return self.row("SELECT next_run_at FROM backup_policy_copies WHERE id=?", copy_id)["next_run_at"]

    def test_everything_due_at_a_target_is_one_job(self):
        target = self.add_storage_target()
        other = self.add_policy("Zweite")
        self.add_client("gamma", policy_id=other)
        empty = self.add_policy("Ohne Server")
        due = [self.add_server_copy(target), self.add_server_copy(target, other, next_run_at=hours_ago(1))]
        self.add_server_copy(target, empty)
        self.assertEqual(self.queued(), [(target, due)])
        self.assertEqual(self.queued(), [(target, due)])
        self.assertGreater(self.next_run(due[0]), hours_ahead(23))

    def test_what_is_not_due_or_held_waits(self):
        later, held = self.add_storage_target("later"), self.add_storage_target("held", paused=1)
        self.add_server_copy(later, next_run_at=hours_ahead(5))
        self.add_server_copy(held)
        self.assertEqual(self.queued(), [])
        self.execute("UPDATE storage_targets SET paused=0")
        self.assertEqual([target for target, _ids in self.queued()], [held])

    def test_a_job_that_runs_already_covers_its_copies_only(self):
        target = self.add_storage_target()
        other = self.add_policy("Zweite")
        self.add_client("gamma", policy_id=other)
        covered, waiting = self.add_server_copy(target), self.add_server_copy(target, other)
        self.add_storage_job(target, "running", (covered,))
        self.assertEqual(self.queued(), [])
        self.assertIsNotNone(self.next_run(covered))
        self.assertIsNone(self.next_run(waiting))

    def test_a_copy_after_every_backup_runs_only_for_something_new(self):
        target = self.add_storage_target()
        copy = self.add_server_copy(target, every_hours=0, keep="same")
        self.assertEqual(self.queued(), [(target, [copy])])
        copies.execute_job(copies.claim_job())
        self.execute("UPDATE backup_policy_copies SET next_run_at=?", hours_ago(1))
        self.assertEqual(self.queued(), [])
        self.add_backup_run("backup_beta", "20261101020000", complete=True)
        self.assertEqual(self.queued(), [(target, [copy])])

    def test_a_copy_after_every_backup_waits_after_a_failure(self):
        self.streaming.return_value = (12, "")
        target = self.add_storage_target()
        copy = self.add_server_copy(target, every_hours=0)
        self.queued()
        copies.execute_job(copies.claim_job())
        self.assertGreater(self.next_run(copy), hours_ahead(copies.RETRY_HOURS - 1))
        self.assertEqual(self.queued(), [])

    def test_a_partly_failed_copy_after_every_backup_is_repeated(self):
        """One file could not be read, and the marker arrived all the same."""
        self.streaming.return_value = (23, "")
        target = self.add_storage_target()
        copy = self.add_server_copy(target, every_hours=0)
        self.queued()
        copies.execute_job(copies.claim_job())
        self.insert("backups", kind="server", slug="backup_alpha", run_id="20261030020000", target_id=target, state="stored",
                    first_seen_at="x", seen_at="x")
        self.execute("UPDATE backup_policy_copies SET next_run_at=?", hours_ago(1))
        self.assertEqual(self.queued(), [(target, [copy])])

    def test_a_target_held_after_its_job_was_queued_is_left_alone(self):
        first, second = self.add_storage_target("box1"), self.add_storage_target("box2")
        for target in (first, second):
            self.add_server_copy(target)
        self.queued()
        self.execute("UPDATE storage_targets SET paused=1 WHERE id=?", first)
        self.assertEqual(copies.claim_job()["target_id"], second)
        self.execute("UPDATE storage_jobs SET status='success' WHERE status='running'")
        self.assertIsNone(copies.claim_job())
        self.execute("UPDATE storage_targets SET paused=0")
        self.assertEqual(copies.claim_job()["target_id"], first)

    def test_the_result_of_a_removed_copy_reaches_no_later_one(self):
        target = self.add_storage_target("box1")
        copy = self.add_server_copy(target)
        self.add_storage_job(target, copies=(copy,))
        job = copies.claim_job()
        self.execute("DELETE FROM backup_policy_copies")
        later = self.add_server_copy(self.add_storage_target("box2"))
        copies.execute_job(job)
        self.assertIsNone(self.row("SELECT last_status FROM backup_policy_copies WHERE id=?", later)["last_status"])

    def test_servers_that_are_switched_off_miss_no_copy(self):
        self.add_server_copy(self.add_storage_target(), last_status="success", last_success_at=hours_ago(900))
        self.assertEqual(len(copies.checker_copy_states()["copies"]), 1)
        self.execute("UPDATE clients SET active=0")
        self.assertEqual(copies.checker_copy_states()["copies"], [])

    def test_a_target_that_is_still_being_set_up_is_left_alone(self):
        target = self.add_storage_target(pin="")
        copy = self.add_server_copy(target)
        self.assertEqual(self.queued(), [])
        self.execute("UPDATE backup_policy_copies SET last_status='success' WHERE id=?", copy)
        self.assertEqual(self.queued(), [(target, [copy])])

    def test_one_job_runs_at_a_time(self):
        for name in ("box1", "box2"):
            self.add_server_copy(self.add_storage_target(name))
        self.queued()
        self.assertIsNotNone(copies.claim_job())
        self.assertIsNone(copies.claim_job())

    def test_the_history_of_a_target_is_cut(self):
        target = self.add_storage_target()
        copy = self.add_server_copy(target)
        for _ in range(copies.JOBS_KEPT + 5):
            self.add_storage_job(target, "success")
        self.run_job(target, copy)
        self.assertEqual(self.count("storage_jobs"), copies.JOBS_KEPT)


class RemovalTests(CopyTestCase):
    def remove(self, account, target_id):
        self.add_storage_job(target_id, kind="remove", account=account)
        copies.execute_job(copies.claim_job())
        return self.row("SELECT * FROM storage_jobs ORDER BY id DESC LIMIT 1")

    def test_what_a_server_left_behind_can_be_deleted(self):
        target = self.add_storage_target()
        self.insert("backups", kind="server", slug="backup_gone", run_id="20261001020000", target_id=target, state="stored",
                    first_seen_at=core.now_iso(), seen_at=core.now_iso())
        job = self.remove("backup_gone", target)
        self.assertEqual(job["status"], "success")
        self.assertEqual(self.remote.ran("rm -rf"), ["cd /srv/raven && rm -rf -- backup_gone"])
        self.assertEqual(self.count("backups"), 0)

    def test_a_server_that_is_copied_there_is_safe_even_if_it_was_assigned_since(self):
        target = self.add_storage_target()
        self.add_server_copy(target)
        job = self.remove("backup_alpha", target)
        self.assertEqual(job["status"], "failure")
        self.assertEqual(self.remote.ran("rm -rf"), [])

    def test_nothing_but_an_account_can_be_deleted(self):
        target = self.add_storage_target()
        for account in ("app-backups", "backup_x/..", "somebody"):
            self.assertEqual(self.remove(account, target)["status"], "failure")
        self.assertEqual(self.remote.ran("rm -rf"), [])


class BandwidthTests(CopyTestCase):
    def test_the_limit_of_the_target_applies(self):
        self.copy(target={"bandwidth_mbytes": 8})
        self.assertIn("--bwlimit=8M", self.streaming.call_args.args[0])


class TransferResultTests(CopyTestCase):
    def test_a_non_zero_rsync_status_ends_in_failure(self):
        self.streaming.return_value = (23, "rsync error: some files could not be transferred\n")
        job, copy, _target = self.copy(next_run_at=hours_ahead(216))
        self.assertEqual(job["status"], "failure")
        self.assertEqual(job["exit_code"], 23)
        self.assertEqual(job["summary"], "rsync endete mit Status 23")
        self.assertIn("rsync error", job["output"])
        self.assertIsNotNone(job["finished_at"])
        self.assertEqual(copy["last_status"], "failure")
        self.assertEqual(copy["last_message"], "rsync endete mit Status 23")

    def test_a_failed_transfer_pulls_the_retry_forward(self):
        self.streaming.return_value = (12, "")
        _job, copy, _target = self.copy(next_run_at=hours_ahead(216))
        retry = datetime.fromisoformat(copy["next_run_at"]) - datetime.now(timezone.utc)
        self.assertLess(abs(retry - timedelta(hours=copies.RETRY_HOURS)), timedelta(minutes=1))

    def test_a_failed_transfer_removes_nothing(self):
        self.streaming.return_value = (12, "")
        self.copy(keep="days", keep_days=1)
        self.assertEqual(self.remote.ran("echo end"), [])
        self.assertEqual([command for command in self.remote.ran("rm -rf") if "seed()" not in command], [])

    def test_a_file_that_vanished_mid_transfer_counts_as_success(self):
        self.streaming.return_value = (24, RSYNC_STATS)
        job, copy, _target = self.copy()
        self.assertEqual(job["status"], "success")
        self.assertEqual(job["exit_code"], 24)
        self.assertEqual(copy["last_status"], "success")

    def test_success_records_the_transferred_bytes_from_literal_data(self):
        job, copy, _target = self.copy()
        self.assertEqual(job["status"], "success")
        self.assertEqual(job["exit_code"], 0)
        self.assertEqual(job["transferred_bytes"], 1_234_567)
        self.assertIn(core.format_size(1_234_567), job["summary"])
        self.assertEqual(copy["last_message"], job["summary"])

    def test_success_leaves_the_regular_schedule_alone(self):
        next_run_at = hours_ahead(216)
        _job, copy, _target = self.copy(next_run_at=next_run_at)
        self.assertEqual(copy["next_run_at"], next_run_at)

    def test_success_records_no_byte_count_without_statistics(self):
        self.streaming.return_value = (0, "")
        job, _copy, _target = self.copy()
        self.assertEqual(job["status"], "success")
        self.assertIsNone(job["transferred_bytes"])

    def test_stores_the_disk_usage_of_the_target(self):
        self.remote.free = 123 * GIB
        _job, copy, target = self.copy()
        self.assertEqual(target["free_bytes"], 123 * GIB)
        self.assertEqual(target["total_bytes"], 1000 * GIB)
        self.assertIsNotNone(target["space_checked_at"])

    def test_publishes_progress_while_the_transfer_runs(self):
        seen = []

        def transfer(_command, _timeout, publish):
            publish("to-chk=5/12")
            seen.append(self.row("SELECT output FROM storage_jobs ORDER BY id DESC LIMIT 1")["output"])
            return 0, RSYNC_STATS

        self.streaming.side_effect = transfer
        self.copy()
        self.assertIn("to-chk=5/12", seen[0])


class QuotaTests(CopyTestCase):
    def test_measures_the_used_space_after_every_run_without_a_quota(self):
        self.remote.used = 321 * GIB
        job, copy, target = self.copy()
        self.assertEqual(len(self.remote.ran(" du -s ")), 1)
        self.assertEqual(target["used_bytes"], 321 * GIB)
        self.assertIsNotNone(target["used_checked_at"])
        self.assertIn("Von RAVEN belegt: 321.00 GB", job["output"])
        self.assertEqual(job["status"], "success")

    def test_a_quota_is_checked_before_the_transfer(self):
        self.remote.used = [200 * GIB, 250 * GIB]
        job, copy, target = self.copy(target={"quota_bytes": 900 * GIB})
        self.assertEqual(len(self.remote.ran(" du -s ")), 2)
        self.assertEqual(job["status"], "success")
        self.assertEqual(target["used_bytes"], 250 * GIB)
        self.assertIn("von 900.00 GB Kontingent", job["output"])

    def test_an_exhausted_quota_stops_the_run_although_the_disk_has_room(self):
        self.remote.free = 5000 * GIB
        self.remote.used = 900 * GIB - copies.MIN_FREE_BYTES // 2
        job, copy, _target = self.copy(target={"quota_bytes": 900 * GIB})
        self.streaming.assert_not_called()
        self.assertEqual(job["status"], "failure")
        self.assertIn("Speicherkontingent", job["summary"])
        self.assertIn("ausgeschöpft", job["summary"])
        self.assertEqual(copy["last_status"], "failure")

    def test_a_full_disk_still_wins_over_a_roomy_quota(self):
        self.remote.free = copies.MIN_FREE_BYTES - 1
        self.remote.used = 10 * GIB
        job, _copy, _target = self.copy(target={"quota_bytes": 900 * GIB})
        self.streaming.assert_not_called()
        self.assertIn("ist voll", job["summary"])

    def test_a_run_that_overshoots_the_quota_alarms(self):
        self.remote.used = [800 * GIB, 950 * GIB]
        job, copy, target = self.copy(target={"quota_bytes": 900 * GIB}, next_run_at=hours_ahead(216))
        self.streaming.assert_called_once()
        self.assertEqual(job["status"], "failure")
        self.assertIn("Speicherkontingent überschritten", job["summary"])
        self.assertEqual(target["used_bytes"], 950 * GIB)

    def test_an_unmeasurable_usage_does_not_stop_the_transfer(self):
        def remote(command, **kwargs):
            if " du -s " in command[-1]:
                return subprocess.CompletedProcess(command, 1, "", "du: cannot read")
            return self.remote(command, **kwargs)

        self.subprocess_run.side_effect = remote
        job, copy, target = self.copy(target={"quota_bytes": 900 * GIB})
        self.assertEqual(job["status"], "success")
        self.assertIn("Belegter Platz konnte nicht gemessen werden: du: cannot read", job["output"])
        self.assertIsNone(target["used_bytes"])


class RefusedRunTests(CopyTestCase):
    def test_a_full_target_is_not_replicated_to(self):
        self.remote.free = copies.MIN_FREE_BYTES - 1
        job, copy, _target = self.copy()
        self.streaming.assert_not_called()
        self.assertEqual(job["status"], "failure")
        self.assertIn("ist voll", job["summary"])
        self.assertEqual(copy["last_status"], "failure")

    def test_an_unreadable_disk_usage_does_not_stop_the_transfer(self):
        def remote(command, **kwargs):
            if command[-1].startswith("df "):
                return subprocess.CompletedProcess(command, 1, "", "permission denied")
            return self.remote(command, **kwargs)

        self.subprocess_run.side_effect = remote
        job, _copy, _target = self.copy()
        self.assertEqual(job["status"], "success")
        self.assertIn("Zielspeicher konnte nicht gelesen werden: permission denied", job["output"])

    def test_a_target_without_its_pin_is_not_talked_to(self):
        job, _copy, _target = self.copy(target={"pin": ""})
        self.assertEqual(job["status"], "failure")
        self.assertIn("Hostschlüssel", job["summary"])
        self.assertEqual(self.remote.commands, [])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_a_copy_removed_after_the_claim_ends_without_a_transfer(self):
        target = self.add_storage_target()
        self.add_storage_job(target, copies=(self.add_server_copy(target),))
        job = copies.claim_job()
        self.execute("DELETE FROM backup_policy_copies")
        copies.execute_job(job)
        self.streaming.assert_not_called()
        self.assertEqual(self.row("SELECT status FROM storage_jobs")["status"], "failure")

    def test_a_target_deleted_after_the_claim_ends_quietly(self):
        target = self.add_storage_target()
        self.add_storage_job(target)
        job = copies.claim_job()
        self.execute("DELETE FROM storage_targets WHERE id=?", target)
        copies.execute_job(job)
        self.assertEqual(self.count("storage_jobs"), 0)


class MissingSourceTests(CopyTestCase):
    """To rsync a home that is missing looks like a deleted one, and the copy may be the only one left."""

    RULES = ("latest", "same", "days")

    def setUp(self):
        super().setUp()
        self.targets = 0
        self.add_backup_run("backup_beta", "20261030020000", complete=True)

    def copy_as(self, keep, **columns):
        self.targets += 1
        return self.copy(f"box{self.targets}", keep=keep, **columns)

    def remove_home(self, account):
        shutil.rmtree(core.HOME_ROOT / account)

    def assert_refused(self, *, naming):
        for keep in self.RULES:
            with self.subTest(keep):
                job, copy, _target = self.copy_as(keep, next_run_at=hours_ahead(216))
                self.streaming.assert_not_called()
                self.assertEqual(self.remote.ran("seed()"), [])
                self.assertEqual((job["status"], copy["last_status"]), ("failure", "failure"))
                self.assertIn(naming, job["summary"])
                self.assertIn("die Kopien bleiben unverändert", job["summary"])

    def assert_kept(self, account, *, reason):
        for keep in self.RULES:
            with self.subTest(keep):
                job, _copy, _target = self.copy_as(keep)
                self.assertEqual(job["status"], "success")
                self.assertNotIn(account, self.selection())
                self.assertRegex(job["output"], f"{account}: .*{reason}.*, Kopie bleibt unverändert")
                self.assertIn(f"nicht abgeglichen: {account}", job["summary"])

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

    def test_a_home_with_the_last_reported_run_is_copied(self):
        self.add_backup_run("backup_alpha", "20261222020000000", complete=True)
        self.report_success("alpha", "20261222020000000")
        for keep in self.RULES:
            self.copy_as(keep)
            self.assertIn("20261222020000000", self.selection()["backup_alpha"])

    def test_an_entry_that_leads_nowhere_is_no_run(self):
        # Every source may create one.
        (core.HOME_ROOT / "backup_beta" / "20261223").symlink_to("a" * 300)
        self.copy_as("same")
        self.assertEqual(self.selection()["backup_beta"], ["20261030020000"])

    def test_a_home_that_cannot_be_opened_costs_only_its_own_account(self):
        beta = core.HOME_ROOT / "backup_beta"
        real_is_dir, real_scandir = Path.is_dir, os.scandir

        def refuse(real):
            def call(path, *args, **kwargs):
                if Path(path) == beta:
                    raise PermissionError(13, "Permission denied", str(path))
                return real(path, *args, **kwargs)
            return call

        self.patch(Path, "is_dir", new=refuse(real_is_dir))
        self.patch(copies.mirror.os, "scandir", new=refuse(real_scandir))
        self.assert_kept("backup_beta", reason="nicht lesbar")
        self.assertIn("backup_alpha", self.selection())

    def test_a_home_that_is_a_link_keeps_its_copy(self):
        elsewhere = self.scratch / "disk2"
        (core.HOME_ROOT / "backup_alpha").rename(elsewhere)
        (core.HOME_ROOT / "backup_alpha").symlink_to(elsewhere)
        self.addCleanup((core.HOME_ROOT / "backup_alpha").unlink)
        self.assert_kept("backup_alpha", reason="Link")

    def test_a_name_with_capital_letters_does_not_stop_the_others(self):
        self.add_client("DC01")
        self.assert_kept("backup_DC01", reason="fehlen")

    def test_a_name_with_capital_letters_is_copied_too(self):
        self.add_client("DC01")
        self.add_backup_run("backup_DC01", "20261222020000000", complete=True)
        self.copy_as("same")
        self.assertIn("backup_DC01", self.selection())

    def test_a_home_root_without_any_account_is_not_followed(self):
        # /home on its own disk that is not mounted: an empty folder.
        self.remove_home("backup_alpha")
        self.remove_home("backup_beta")
        self.assert_refused(naming="eingehängt")

    def test_a_missing_home_of_an_existing_linux_account_stops_the_job(self):
        self.remove_home("backup_beta")
        self.assert_refused(naming="backup_beta")

    def test_the_checker_alarms_about_a_refused_job(self):
        self.remove_home("backup_beta")
        self.copy_as("latest")
        state = copies.checker_copy_states()["copies"][0]
        self.assertEqual(state["last_status"], "failure")
        self.assertIn("backup_beta", state["last_message"])

    def test_a_server_without_home_and_linux_account_keeps_its_copy(self):
        # A target server that was set up again gets its accounts back one by one.
        self.remove_home("backup_beta")
        self.linux_accounts.discard("backup_beta")
        self.assert_kept("backup_beta", reason="fehlen")
        self.assertIn("backup_alpha", self.selection())

    def test_a_home_without_any_backup_keeps_its_copy(self):
        self.remove_home("backup_beta")
        (core.HOME_ROOT / "backup_beta" / ".ssh").mkdir(parents=True)
        self.assert_kept("backup_beta", reason="kein vollständiger Lauf")

    def test_a_retention_of_its_own_passes_over_a_kept_account(self):
        self.remove_home("backup_beta")
        self.linux_accounts.discard("backup_beta")
        old = int((datetime.now(timezone.utc) - timedelta(days=99)).timestamp())
        self.remote.runs = {("backup_alpha", "20261030020000"): old + 1, **{
            (account, f"2026010{day}020000"): old for account in ("backup_alpha", "backup_beta") for day in (1, 2, 3)}}
        self.copy_as("days", keep_days=30)
        removal = self.remote.ran("rm -rf")[-1]
        self.assertIn("backup_alpha", removal)
        self.assertNotIn("backup_beta", removal)

    def test_a_server_removed_from_the_portal_leaves_its_copy_alone(self):
        self.remove_home("backup_beta")
        self.execute("DELETE FROM clients WHERE slug='beta'")
        job, _copy, _target = self.copy_as("same")
        self.assertEqual(job["status"], "success")
        self.assertNotIn("backup_beta", self.selection())
        self.assertNotIn("backup_beta", job["summary"])

    def test_an_account_outside_the_configured_prefix_is_not_missed(self):
        self.linux_accounts.add("legacy_web")
        self.add_client("web", username="legacy_web")
        self.assertEqual(self.copy_as("same")[0]["status"], "success")


class FailedRunTests(CopyTestCase):
    def test_a_timeout_is_recorded_with_the_partial_output(self):
        self.streaming.side_effect = subprocess.TimeoutExpired("rsync", 1, output=b"partial transfer")
        job, copy, _target = self.copy(next_run_at=hours_ahead(216))
        self.assertEqual(job["status"], "failure")
        self.assertEqual(job["exit_code"], 124)
        self.assertIn("Zeitlimit", job["summary"])
        self.assertIn("partial transfer", job["output"])
        self.assertEqual(copy["last_status"], "failure")

    def test_an_unexpected_error_does_not_leave_the_run_running(self):
        self.streaming.side_effect = OSError("rsync is gone")
        job, _copy, _target = self.copy()
        self.assertEqual(job["status"], "failure")
        self.assertEqual(job["exit_code"], 2)
        self.assertEqual(job["summary"], "OSError: rsync is gone")

    def test_credentials_are_removed_after_every_outcome(self):
        outcomes = {
            "success": lambda: None,
            "rsync failure": lambda: setattr(self.streaming, "return_value", (23, "")),
            "exception": lambda: setattr(self.streaming, "side_effect", OSError("gone")),
        }
        for index, (name, arrange) in enumerate(outcomes.items()):
            with self.subTest(name):
                arrange()
                self.copy(name=f"box{index}")
                self.assertEqual(list(self.scratch.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
