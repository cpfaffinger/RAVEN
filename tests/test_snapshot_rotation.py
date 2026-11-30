import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "portal"))

import backup_check  # noqa: E402
import snapshots  # noqa: E402


NOW = datetime(2026, 12, 1, 4, 0, tzinfo=timezone.utc)
NEW = "raven-20261201-040000"
OLD = "raven-20261130-040000"
OLDER = "raven-20261129-040000"


class FakeProvider:
    """An instance as any provider shows it; records every call in order."""

    def __init__(self, *names):
        self.names = list(names)
        self.calls = []
        self.create_error = None
        self.create_works = True
        self.delete_works = True
        self.delete_error = None
        self.list_errors = []
        self.unfinished_listings = 0

    def snapshots(self, _instance_id):
        self.calls.append("list")
        if self.list_errors:
            error = self.list_errors.pop(0)
            if error:
                raise error
        ready = self.unfinished_listings <= 0 or NEW not in self.names
        if not ready:
            self.unfinished_listings -= 1
        return [snapshots.Snapshot(f"snap-{name}", name, ready=ready or name != NEW) for name in self.names]

    def create_snapshot(self, _instance_id, name):
        self.calls.append(f"create {name}")
        if self.create_works:
            self.names.append(name)
        if self.create_error:
            raise self.create_error

    def delete_snapshot(self, _instance_id, snapshot_id):
        self.calls.append(f"delete {snapshot_id}")
        if self.delete_works:
            self.names.remove(snapshot_id.removeprefix("snap-"))
        if self.delete_error:
            raise self.delete_error

    def changes(self):
        return [call for call in self.calls if call != "list"]


class RotateTests(unittest.TestCase):
    def rotate(self, client):
        self.time = 0.0
        self.log = []

        def wait(seconds):
            self.time += seconds

        return snapshots.rotate(
            client, "1", log=self.log.append, wait=wait, now=NOW, clock=lambda: self.time
        )

    def test_the_first_run_only_creates(self):
        client = FakeProvider()
        self.assertIn(NEW, self.rotate(client))
        self.assertEqual(client.changes(), [f"create {NEW}"])

    def test_the_new_snapshot_is_confirmed_twice_before_the_old_one_goes(self):
        client = FakeProvider(OLD)
        self.rotate(client)
        self.assertEqual(
            client.calls, ["list", f"create {NEW}", "list", "list", f"delete snap-{OLD}", "list"]
        )
        self.assertEqual(client.names, [NEW])

    def test_foreign_snapshots_are_never_deleted(self):
        foreign = ["Vor Update", "raven-manuell", f"{OLD}-kopie", "raven-2026-1"]
        client = FakeProvider(*foreign)
        self.rotate(client)
        self.assertEqual(client.names, [*foreign, NEW])

    def test_a_refused_creation_keeps_the_old_snapshot(self):
        client = FakeProvider(OLD, "Vor Update")
        client.create_works = False
        client.create_error = snapshots.SnapshotError("Snapshot anlegen: HTTP 409", 409)
        with self.assertRaisesRegex(snapshots.SnapshotError, "Vor Update"):
            self.rotate(client)
        self.assertEqual(client.names, [OLD, "Vor Update"])

    def test_a_creation_without_answer_that_worked_is_completed(self):
        client = FakeProvider(OLD)
        client.create_error = snapshots.SnapshotUnavailable("Snapshot anlegen: keine Antwort")
        self.rotate(client)
        self.assertEqual(client.names, [NEW])

    def test_a_snapshot_that_never_shows_up_keeps_the_old_one(self):
        client = FakeProvider(OLD)
        client.create_works = False
        with self.assertRaisesRegex(snapshots.SnapshotError, "nicht fertig gemeldet"):
            self.rotate(client)
        self.assertEqual(client.names, [OLD])
        self.assertGreaterEqual(self.time, snapshots.CREATE_WAIT_SECONDS)

    def test_a_leftover_of_an_aborted_run_frees_its_slot_first(self):
        client = FakeProvider(OLD, OLDER)
        self.rotate(client)
        self.assertEqual(client.changes(), [f"delete snap-{OLDER}", f"create {NEW}", f"delete snap-{OLD}"])
        self.assertEqual(client.names, [NEW])

    def test_a_stuck_deletion_is_reported_and_names_both_snapshots(self):
        client = FakeProvider(OLD)
        client.delete_works = False
        with self.assertRaisesRegex(snapshots.SnapshotError, f"{NEW} ist angelegt, aber {OLD}"):
            self.rotate(client)

    def test_a_deletion_without_answer_is_judged_by_the_list(self):
        client = FakeProvider(OLD)
        client.delete_error = snapshots.SnapshotUnavailable("Snapshot löschen: HTTP 504", 504)
        self.rotate(client)
        self.assertEqual(client.names, [NEW])

    def test_an_unfinished_snapshot_does_not_replace_the_old_one(self):
        client = FakeProvider(OLD)
        client.unfinished_listings = 3
        self.rotate(client)
        before_delete = client.calls[:client.calls.index(f"delete snap-{OLD}")]
        self.assertEqual(before_delete.count("list"), 1 + 3 + snapshots.CONFIRMATIONS)

    def test_an_unreadable_list_does_not_count_as_confirmation(self):
        client = FakeProvider(OLD)
        client.list_errors = [None, snapshots.SnapshotUnavailable("x"), snapshots.SnapshotError("x", 429)]
        self.rotate(client)
        self.assertEqual(client.calls[:6], ["list", f"create {NEW}", "list", "list", "list", "list"])

    def test_nothing_changes_when_the_first_list_fails(self):
        client = FakeProvider(OLD)
        client.list_errors = [snapshots.SnapshotUnavailable("x")]
        with self.assertRaises(snapshots.SnapshotUnavailable):
            self.rotate(client)
        self.assertEqual(client.changes(), [])

    def test_the_generated_name_fits_the_api_and_the_ownership_pattern(self):
        name = snapshots.snapshot_name(NOW)
        self.assertLessEqual(len(name), 30)
        self.assertRegex(name, snapshots.SNAPSHOT_NAME_RE)


class SnapshotResultTests(unittest.TestCase):
    def judge(self, **overrides):
        state = {
            "name": "host0", "last_status": "success", "last_message": "",
            "created_at": (NOW - timedelta(days=30)).isoformat(),
            "last_success_at": (NOW - timedelta(hours=10)).isoformat(),
        }
        state.update(overrides)
        return backup_check.snapshot_results([state], NOW)[0]

    def test_a_recent_snapshot_is_fine(self):
        result = self.judge()
        self.assertEqual((result.user, result.status), ("SNAPSHOT_host0", "OK"))
        self.assertAlmostEqual(result.age_hours, 10)

    def test_a_failed_run_alarms_with_its_message(self):
        result = self.judge(last_status="failure", last_message="HTTP 409")
        self.assertEqual(result.status, "ERROR")
        self.assertIn("HTTP 409", result.detail)

    def test_an_old_snapshot_alarms(self):
        limit = backup_check.SNAPSHOT_MAX_AGE_HOURS
        for hours, status in ((limit - 1, "OK"), (limit + 1, "ERROR")):
            with self.subTest(hours):
                success = (NOW - timedelta(hours=hours)).isoformat()
                self.assertEqual(self.judge(last_success_at=success).status, status)

    def test_a_target_that_never_ran_alarms_once_it_should_have(self):
        for hours, status in ((1, "OK"), (40, "ERROR")):
            with self.subTest(hours):
                created = (NOW - timedelta(hours=hours)).isoformat()
                result = self.judge(last_status=None, last_success_at=None, created_at=created)
                self.assertEqual(result.status, status)


if __name__ == "__main__":
    unittest.main()
