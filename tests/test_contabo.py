import io
import json
import sys
import unittest
from datetime import datetime, timedelta, timezone
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "portal"))

import backup_check  # noqa: E402
import contabo  # noqa: E402


NOW = datetime(2026, 12, 1, 4, 0, tzinfo=timezone.utc)
NEW = "raven-20261201-040000"
OLD = "raven-20261130-040000"
OLDER = "raven-20261129-040000"


def snapshot(name):
    return {"snapshotId": f"snap-{name}", "name": name, "createdDate": "2026-11-30T04:00:00.000Z"}


class FakeContabo:
    """The instance as the API shows it; records every call in order."""

    def __init__(self, *names):
        self.names = list(names)
        self.calls = []
        self.create_error = None
        self.create_works = True
        self.delete_works = True
        self.delete_error = None
        self.list_errors = []

    def snapshots(self, _instance_id):
        self.calls.append("list")
        if self.list_errors:
            error = self.list_errors.pop(0)
            if error:
                raise error
        return [snapshot(name) for name in self.names]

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

        return contabo.rotate(
            client, 1, log=self.log.append, wait=wait, now=NOW, clock=lambda: self.time
        )

    def test_the_first_run_only_creates(self):
        client = FakeContabo()
        self.assertIn(NEW, self.rotate(client))
        self.assertEqual(client.changes(), [f"create {NEW}"])

    def test_the_new_snapshot_is_confirmed_twice_before_the_old_one_goes(self):
        client = FakeContabo(OLD)
        self.rotate(client)
        self.assertEqual(
            client.calls, ["list", f"create {NEW}", "list", "list", f"delete snap-{OLD}", "list"]
        )
        self.assertEqual(client.names, [NEW])

    def test_foreign_snapshots_are_never_deleted(self):
        foreign = ["Vor Update", "raven-manuell", f"{OLD}-kopie", "raven-2026-1"]
        client = FakeContabo(*foreign)
        self.rotate(client)
        self.assertEqual(client.names, [*foreign, NEW])

    def test_a_refused_creation_keeps_the_old_snapshot(self):
        client = FakeContabo(OLD, "Vor Update")
        client.create_works = False
        client.create_error = contabo.ContaboError("Snapshot anlegen: HTTP 409", 409)
        with self.assertRaisesRegex(contabo.ContaboError, "Vor Update"):
            self.rotate(client)
        self.assertEqual(client.names, [OLD, "Vor Update"])

    def test_a_creation_without_answer_that_worked_is_completed(self):
        client = FakeContabo(OLD)
        client.create_error = contabo.ContaboUnavailable("Snapshot anlegen: keine Antwort")
        self.rotate(client)
        self.assertEqual(client.names, [NEW])

    def test_a_snapshot_that_never_shows_up_keeps_the_old_one(self):
        client = FakeContabo(OLD)
        client.create_works = False
        with self.assertRaisesRegex(contabo.ContaboError, "erscheint nicht"):
            self.rotate(client)
        self.assertEqual(client.names, [OLD])
        self.assertGreaterEqual(self.time, contabo.CREATE_WAIT_SECONDS)

    def test_a_leftover_of_an_aborted_run_frees_its_slot_first(self):
        client = FakeContabo(OLD, OLDER)
        self.rotate(client)
        self.assertEqual(client.changes(), [f"delete snap-{OLDER}", f"create {NEW}", f"delete snap-{OLD}"])
        self.assertEqual(client.names, [NEW])

    def test_a_stuck_deletion_is_reported_and_names_both_snapshots(self):
        client = FakeContabo(OLD)
        client.delete_works = False
        with self.assertRaisesRegex(contabo.ContaboError, f"{NEW} ist angelegt, aber {OLD}"):
            self.rotate(client)

    def test_a_deletion_without_answer_is_judged_by_the_list(self):
        client = FakeContabo(OLD)
        client.delete_error = contabo.ContaboUnavailable("Snapshot löschen: HTTP 504", 504)
        self.rotate(client)
        self.assertEqual(client.names, [NEW])

    def test_an_unreadable_list_does_not_count_as_confirmation(self):
        client = FakeContabo(OLD)
        client.list_errors = [None, contabo.ContaboUnavailable("x"), contabo.ContaboError("x", 429)]
        self.rotate(client)
        self.assertEqual(client.calls[:6], ["list", f"create {NEW}", "list", "list", "list", "list"])

    def test_nothing_changes_when_the_first_list_fails(self):
        client = FakeContabo(OLD)
        client.list_errors = [contabo.ContaboUnavailable("x")]
        with self.assertRaises(contabo.ContaboUnavailable):
            self.rotate(client)
        self.assertEqual(client.changes(), [])

    def test_the_generated_name_fits_the_api_and_the_ownership_pattern(self):
        name = contabo.snapshot_name(NOW)
        self.assertLessEqual(len(name), 30)
        self.assertRegex(name, contabo.SNAPSHOT_NAME_RE)


class FakeHttp:
    """Answer requests from a list of payloads or errors."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, request, _timeout):
        self.requests.append(request)
        if request.full_url == contabo.TOKEN_URL:
            return io.BytesIO(b'{"access_token": "tok", "expires_in": 300}')
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(answer if isinstance(answer, bytes) else json.dumps(answer).encode())


def http_error(code, body=b""):
    return HTTPError("https://api.contabo.com", code, "x", Message(), io.BytesIO(body))


class ClientTests(unittest.TestCase):
    def client(self, *answers):
        self.http = FakeHttp(*answers)
        return contabo.ContaboClient("id", "geheim", "user@raven.test", "p&ss", opener=self.http)

    def test_it_signs_in_with_the_password_grant_and_reuses_the_token(self):
        client = self.client({"data": []}, {"data": []})
        client.snapshots(7)
        client.snapshots(7)
        token, first, second = self.http.requests
        self.assertEqual(parse_qs(token.data.decode()), {
            "grant_type": ["password"], "client_id": ["id"], "client_secret": ["geheim"],
            "username": ["user@raven.test"], "password": ["p&ss"],
        })
        self.assertEqual(first.get_header("Authorization"), "Bearer tok")
        self.assertNotEqual(first.get_header("X-request-id"), second.get_header("X-request-id"))
        self.assertTrue(first.full_url.startswith(f"{contabo.API_URL}/v1/compute/instances/7/snapshots?"))

    def test_it_reads_every_page(self):
        client = self.client(
            {"data": [{"name": "a"}], "_pagination": {"totalPages": 2}},
            {"data": [{"name": "b"}], "_pagination": {"totalPages": 2}},
        )
        self.assertEqual([item["name"] for item in client.snapshots(7)], ["a", "b"])

    def test_an_answer_without_a_list_is_not_an_empty_list(self):
        for answer in ({}, {"data": None}, b"", b"<html>"):
            with self.subTest(answer), self.assertRaises(contabo.ContaboUnavailable):
                self.client(answer).snapshots(7)

    def test_errors_are_told_apart_by_whether_the_outcome_is_known(self):
        for answer, kind in (
            (http_error(409, b'{"message": "limit"}'), contabo.ContaboError),
            (http_error(503), contabo.ContaboUnavailable),
            (URLError("timed out"), contabo.ContaboUnavailable),
            (TimeoutError("timed out"), contabo.ContaboUnavailable),
        ):
            with self.subTest(answer), self.assertRaises(contabo.ContaboError) as raised:
                self.client(answer).create_snapshot(7, NEW)
            self.assertIs(type(raised.exception), kind)

    def test_the_message_of_the_api_is_shown_without_credentials(self):
        with self.assertRaises(contabo.ContaboError) as raised:
            self.client(http_error(409, b'{"message": "limit reached"}')).create_snapshot(7, NEW)
        self.assertIn("limit reached", str(raised.exception))
        self.assertNotIn("geheim", str(raised.exception))

    def test_a_snapshot_that_is_already_gone_counts_as_deleted(self):
        self.client(http_error(404)).delete_snapshot(7, "snap1")
        with self.assertRaises(contabo.ContaboError):
            self.client(http_error(403)).delete_snapshot(7, "snap1")

    def test_a_snapshot_id_cannot_change_the_path(self):
        for value in ("", "../1", "a/b", "a?b"):
            client = self.client()
            with self.subTest(value), self.assertRaises(contabo.ContaboError):
                client.delete_snapshot(7, value)
            self.assertEqual(self.http.requests, [])

    def test_the_summary_survives_missing_fields(self):
        self.assertEqual(
            contabo.instance_summary({"instanceId": 5}), {"id": 5, "name": "5", "ip": "", "region": ""}
        )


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
