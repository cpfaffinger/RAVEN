"""Browsing and downloading backups: odd names and transfers that end early."""

from __future__ import annotations

import asyncio
import os
import subprocess
import unittest

from portal_harness import PortalTestCase, portal_core as core, portal_routes_explorer as explorer


class ListingTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha")
        self.home = core.HOME_ROOT / "backup_alpha"
        self.folder = self.home / "20261204035501846"
        self.folder.mkdir(parents=True, exist_ok=True)
        self.admin = self.session("admin")
        self.url = f"/clients/{self.agent.id}/explorer"

    def test_a_name_that_is_no_utf8_does_not_break_the_listing(self):
        os.mkdir(os.fsencode(self.folder) + b"/k\xfcche")
        (self.folder / "manifest.json").write_text("{}")
        self.patch(explorer.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "0\n0\n", ""))
        response = self.admin.get(self.url + "?path=20261204035501846")
        self.assertEqual(response.status_code, 200)
        self.assertIn("manifest.json", response.text)
        self.assertIn("k\ufffdche", response.text)
        self.assertIn("<span>Ordner</span>", response.text)
        self.assertNotIn("k%", response.text)

    def test_birth_times_are_never_given_to_the_wrong_entry(self):
        # stat prints no line for an entry that vanished, so the rest would move up.
        self.patch(explorer.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "100\n300\n", ""))
        self.assertEqual(explorer.birth_times(0, ["a", "b", "c"]), {})
        self.patch(explorer.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, "100\n0\n300\n", ""))
        self.assertEqual(explorer.birth_times(0, ["a", "b", "c"]), {"a": 100, "c": 300})

    def test_a_download_delivers_the_file(self):
        (self.folder / "manifest.json").write_bytes(b"x" * 3_000_000)
        response = self.admin.get(self.url + "/download?path=20261204035501846/manifest.json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.content), 3_000_000)

    def test_a_growing_file_is_sent_up_to_the_announced_length(self):
        path = self.folder / "log"
        path.write_bytes(b"x" * 10)
        descriptor = os.open(path, os.O_RDONLY)
        self.addCleanup(os.close, descriptor)
        with path.open("ab") as handle:
            handle.write(b"y" * 10)
        self.assertEqual(b"".join(explorer.stream_open_file(descriptor, 10)), b"x" * 10)


class DescriptorResponseTests(unittest.TestCase):
    """The descriptor is closed and the producer ended, however the transfer ends."""

    def transfer(self, *, spec, failing_send=False, disconnect=False, failing_read=False):
        descriptor = os.open(os.devnull, os.O_RDONLY)
        ended = []

        def chunks():
            try:
                for _ in range(1000):
                    yield b"x"
                    if failing_read:
                        raise OSError("disk")
            finally:
                ended.append(True)

        async def receive():
            if not disconnect:
                await asyncio.sleep(60)
            return {"type": "http.disconnect"}

        async def send(message):
            if failing_send and message["type"] == "http.response.body":
                raise OSError("gone")

        response = explorer.DescriptorResponse(descriptor, chunks())
        scope = {"type": "http", "asgi": {"spec_version": spec}}
        try:
            asyncio.run(response(scope, receive, send))
        except BaseException:  # how it is reported does not matter here
            pass
        with self.assertRaises(OSError):
            os.fstat(descriptor)
        return ended

    def test_every_way_a_transfer_can_end(self):
        for spec in ("2.3", "2.4"):
            for case in ({}, {"failing_send": True}, {"failing_read": True}):
                with self.subTest(spec=spec, **case):
                    self.assertEqual(self.transfer(spec=spec, **case), [True])

    def test_a_client_that_left_before_the_first_byte(self):
        self.transfer(spec="2.3", disconnect=True)


if __name__ == "__main__":
    unittest.main()
