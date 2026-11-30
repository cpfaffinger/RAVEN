import io
import json
import sys
import unittest
from email.message import Message
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "portal"))

import contabo  # noqa: E402
import snapshots  # noqa: E402


NEW = "raven-20261201-040000"
ACCESS = {"client_id": "id", "client_secret": "geheim", "username": "user@raven.test", "password": "p&ss"}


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
        return contabo.ContaboProvider(ACCESS, opener=self.http)

    def test_it_signs_in_with_the_password_grant_and_reuses_the_token(self):
        client = self.client({"data": []}, {"data": []})
        client.snapshots("7")
        client.snapshots("7")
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
        self.assertEqual([item.name for item in client.snapshots("7")], ["a", "b"])

    def test_an_answer_without_a_list_is_not_an_empty_list(self):
        for answer in ({}, {"data": None}, b"", b"<html>"):
            with self.subTest(answer), self.assertRaises(snapshots.SnapshotUnavailable):
                self.client(answer).snapshots("7")

    def test_errors_are_told_apart_by_whether_the_outcome_is_known(self):
        for answer, kind in (
            (http_error(409, b'{"message": "limit"}'), snapshots.SnapshotError),
            (http_error(503), snapshots.SnapshotUnavailable),
            (URLError("timed out"), snapshots.SnapshotUnavailable),
            (TimeoutError("timed out"), snapshots.SnapshotUnavailable),
        ):
            with self.subTest(answer), self.assertRaises(snapshots.SnapshotError) as raised:
                self.client(answer).create_snapshot("7", NEW)
            self.assertIs(type(raised.exception), kind)

    def test_the_message_of_the_api_is_shown_without_credentials(self):
        with self.assertRaises(snapshots.SnapshotError) as raised:
            self.client(http_error(409, b'{"message": "limit reached"}')).create_snapshot("7", NEW)
        self.assertIn("limit reached", str(raised.exception))
        self.assertNotIn("geheim", str(raised.exception))

    def test_a_json_content_type_never_comes_without_a_body(self):
        client = self.client({"data": []}, {}, b"")
        client.snapshots("7")
        client.create_snapshot("7", NEW)
        client.delete_snapshot("7", "snap1")
        _token, listing, create, delete = self.http.requests
        self.assertEqual((listing.get_method(), listing.data, listing.get_header("Content-type")), ("GET", None, None))
        self.assertEqual(json.loads(create.data)["name"], NEW)
        self.assertEqual((delete.get_method(), delete.data), ("DELETE", b"{}"))
        self.assertEqual(delete.get_header("Content-type"), "application/json")

    def test_a_snapshot_that_is_already_gone_counts_as_deleted(self):
        self.client(http_error(404)).delete_snapshot("7", "snap1")
        with self.assertRaises(snapshots.SnapshotError):
            self.client(http_error(403)).delete_snapshot("7", "snap1")

    def test_a_snapshot_id_cannot_change_the_path(self):
        for value in ("", "../1", "a/b", "a?b"):
            client = self.client()
            with self.subTest(value), self.assertRaises(snapshots.SnapshotError):
                client.snapshots(value)
            with self.subTest(value), self.assertRaises(snapshots.SnapshotError):
                client.delete_snapshot("7", value)
            self.assertEqual(self.http.requests, [])

    def test_the_instances_survive_missing_fields(self):
        client = self.client({"data": [
            {"instanceId": 5}, {"name": "ohne ID"},
            {"instanceId": 7, "displayName": "host0", "ipConfig": {"v4": {"ip": "192.0.2.1"}}, "regionName": "EU"},
        ]})
        self.assertEqual(client.instances(), [
            snapshots.Instance("5", "5"), snapshots.Instance("7", "host0", "192.0.2.1", "EU"),
        ])

    def test_the_access_declares_every_value_the_client_uses(self):
        self.assertEqual({field.key for field in contabo.ContaboProvider.fields}, set(ACCESS))
        self.assertEqual(
            {field.key for field in contabo.ContaboProvider.fields if field.secret}, {"client_secret", "password"}
        )


if __name__ == "__main__":
    unittest.main()
