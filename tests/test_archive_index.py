"""The explorer builds a tar archive's table of contents once, in the background, and keeps it."""

from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import threading
import time
import unittest
import unittest.mock

from portal_harness import PortalTestCase, portal_archive_index as archive_index, portal_core as core

# The harness refuses subprocesses during a test; these were taken before it does.
REAL_POPEN = subprocess.Popen


def subprocess_run_real(command, data):
    with REAL_POPEN(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        return process.communicate(data)[0]


class FakeTar:
    """Stands in for ``tar -tf``; ``gate`` holds the listing back until a test opens it."""

    def __init__(self, members, return_code=0, gate=None):
        self.members = members
        self.return_code = return_code
        self.gate = gate
        self.calls = []

    @staticmethod
    def process(text):
        """A finished process that printed ``text``."""
        tar = FakeTar([])
        tar.members = None
        tar.text = text
        return tar([])

    def __call__(self, command, **kwargs):
        self.calls.append(command)
        tar = self

        class Process:
            def __init__(self):
                self.returncode = None
                if tar.gate:
                    tar.gate.wait(10)
                text = tar.text if tar.members is None else "".join(f"{member}\n" for member in tar.members)
                self.stdout = io.StringIO(text)
                self.stderr = io.StringIO("tar: kaputt\n" if tar.return_code else "")

            def wait(self, timeout=None):
                self.returncode = tar.return_code
                return self.returncode

            def poll(self):
                return self.returncode

            def kill(self):
                self.returncode = -9

            terminate = kill

        return Process()


class ArchiveIndexTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha")
        self.admin = self.session("admin")
        folder = core.HOME_ROOT / "backup_alpha" / "20261204035501846" / "filesystem"
        folder.mkdir(parents=True)
        self.archive = folder / "etc.tar.zst"
        self.archive.write_bytes(b"x" * 1000)
        self.url = f"/clients/{self.agent.id}/explorer/archive?path=20261204035501846/filesystem/etc.tar.zst"

    def use_tar(self, tar):
        self.subprocess_popen.side_effect = tar
        return tar

    def open_built(self):
        first = self.admin.get(self.url)
        archive_index.wait_for_builds()
        return first, self.admin.get(self.url)

    def test_the_first_visit_builds_the_list_in_the_background(self):
        tar = self.use_tar(FakeTar(["./etc/", "./etc/hosts", "./etc/ssh/sshd_config"]))
        first, second = self.open_built()
        self.assertEqual(first.status_code, 202)
        self.assertIn("Inhaltsverzeichnis wird erstellt", first.text)
        self.assertIn('<meta http-equiv="refresh" content="10">', first.text)
        self.assertEqual(second.status_code, 200)
        self.assertIn(">etc</a>", second.text)
        self.assertNotIn("http-equiv", second.text)
        self.assertEqual(len(tar.calls), 1)
        command = tar.calls[0]
        self.assertEqual(command[-3:-1], ["--zstd", "-tf"])
        self.assertTrue(command[-1].startswith("/proc/self/fd/"))
        inside = self.admin.get(self.url + "&prefix=etc")
        self.assertIn("hosts", inside.text)
        self.assertIn(">ssh</a>", inside.text)

    def test_a_stored_list_survives_a_restart_without_reading_the_archive_again(self):
        self.use_tar(FakeTar(["etc/hosts"]))
        self.open_built()
        stored = list(archive_index.INDEX_DIR.glob("*.json.gz"))
        self.assertEqual(len(stored), 1)
        self.assertEqual(stat_mode(stored[0]), 0o600)
        archive_index.MEMORY.clear()  # what a restart forgets
        self.subprocess_popen.side_effect = AssertionError("tar must not run again")
        response = self.admin.get(self.url)
        self.assertEqual(response.status_code, 200)
        self.assertIn(">etc</a>", response.text)

    def test_a_rewritten_archive_gets_a_new_list(self):
        tar = self.use_tar(FakeTar(["etc/hosts"]))
        self.open_built()
        self.archive.write_bytes(b"y" * 2000)
        tar.members = ["etc/passwd"]
        _first, second = self.open_built()
        self.assertEqual(len(tar.calls), 2)
        self.assertIn("passwd", self.admin.get(self.url + "&prefix=etc").text)
        self.assertEqual(second.status_code, 200)

    def test_a_flood_of_warnings_does_not_block_the_listing(self):
        # tar stops as soon as nobody reads its messages, 64 KiB later.
        script = "head -c 300000 /dev/zero | tr '\\0' w >&2; echo etc/hosts"
        self.patch(archive_index, "list_command", return_value=["/bin/sh", "-c", script])
        limit = unittest.mock.patch.object(archive_index, "BUILD_TIMEOUT_SECONDS", 5)
        limit.start()
        self.addCleanup(limit.stop)
        self.subprocess_popen.side_effect = REAL_POPEN
        with open(self.archive, "rb") as handle:
            self.assertEqual(archive_index.read_members(self.archive, handle.fileno()), (["etc/hosts"], False))

    def test_visitors_during_a_build_share_it(self):
        gate = threading.Event()
        tar = self.use_tar(FakeTar(["etc/hosts"], gate=gate))
        for _ in range(3):
            self.assertEqual(self.admin.get(self.url).status_code, 202)
        gate.set()
        archive_index.wait_for_builds()
        self.assertEqual(len(tar.calls), 1)
        self.assertEqual(self.admin.get(self.url).status_code, 200)

    def test_a_download_waits_for_the_list(self):
        gate = threading.Event()
        self.use_tar(FakeTar(["etc/hosts"], gate=gate))
        download = self.admin.get(
            f"/clients/{self.agent.id}/explorer/archive/download?path=20261204035501846/filesystem/etc.tar.zst&member=etc/hosts"
        )
        self.assertEqual(download.status_code, 409)
        gate.set()

    def test_an_unreadable_archive_says_so_and_is_not_read_on_every_reload(self):
        tar = self.use_tar(FakeTar([], return_code=2))
        _first, second = self.open_built()
        self.assertEqual(second.status_code, 422)
        self.assertIn("Das Archiv konnte nicht gelesen werden", second.text)
        self.admin.get(self.url)
        self.assertEqual(len(tar.calls), 1)
        self.assertEqual(list(archive_index.INDEX_DIR.glob("*.json.gz")), [])

    def deliver(self, header, names):
        sidecar = self.archive.with_name(self.archive.name + ".index.zst")
        sidecar.write_bytes(b"zstd")
        text = json.dumps(header) + "\n" + "".join(f"{name}\n" for name in names)
        # The fake zstd passes through what it reads on stdin, so the list must reach it there:
        # the real zstd skips a /proc/self/fd path because it is a symlink.
        sidecar.write_text(text, encoding="utf-8")
        tar = FakeTar(["etc/from-tar"])

        def tools(command, **kwargs):
            if command[0] == archive_index.ZSTD:
                tools.zstd_calls.append(command)
                with os.fdopen(os.dup(kwargs["stdin"]), "rb") as handle:
                    return FakeTar.process(handle.read().decode("utf-8"))
            return tar(command, **kwargs)

        tools.zstd_calls = []
        self.subprocess_popen.side_effect = tools
        return tar, tools

    def test_a_list_delivered_with_the_backup_opens_at_once(self):
        tar, tools = self.deliver(
            {"raven_archive_index": 1, "archive_bytes": 1000, "archive_sha256": ""},
            ["etc/", "etc/hosts", "etc/umlaut-ä"],
        )
        response = self.admin.get(self.url + "&prefix=etc")
        self.assertEqual(response.status_code, 200)
        self.assertIn("hosts", response.text)
        self.assertIn("umlaut-ä", response.text)
        self.assertEqual(tar.calls, [])
        self.assertEqual(tools.zstd_calls, [[archive_index.ZSTD, "-dcq"]])

    @unittest.skipUnless(shutil.which("zstd"), "zstd is not installed")
    def test_the_real_zstd_reads_a_delivered_list(self):
        header = {"raven_archive_index": 1, "archive_bytes": 1000, "archive_sha256": ""}
        text = json.dumps(header) + "\netc/\netc/hosts\n"
        sidecar = self.archive.with_name(self.archive.name + ".index.zst")
        sidecar.write_bytes(subprocess_run_real(["zstd", "-q", "-c"], text.encode()))
        self.subprocess_popen.side_effect = REAL_POPEN
        with open(self.archive, "rb") as archive, open(sidecar, "rb") as delivered:
            index = archive_index.lookup(self.archive, archive.fileno(), os.fstat(archive.fileno()), delivered.fileno())
        self.assertEqual((index.state, index.members), ("ready", ["etc/", "etc/hosts"]))

    def test_a_delivered_list_of_another_archive_is_ignored(self):
        tar, _tools = self.deliver(
            {"raven_archive_index": 1, "archive_bytes": 999, "archive_sha256": ""}, ["etc/stale"],
        )
        with self.assertLogs("backup-portal", level="WARNING"):
            first, second = self.open_built()
        self.assertEqual(first.status_code, 202)
        self.assertEqual(len(tar.calls), 1)
        self.assertIn("from-tar", self.admin.get(self.url + "&prefix=etc").text)

    def test_old_lists_are_removed(self):
        archive_index.INDEX_DIR.mkdir(parents=True, exist_ok=True)
        old = archive_index.INDEX_DIR / ("a" * 64 + ".json.gz")
        fresh = archive_index.INDEX_DIR / ("b" * 64 + ".json.gz")
        for path in (old, fresh):
            path.write_bytes(b"")
        past = time.time() - (archive_index.KEEP_DAYS + 1) * 86400
        os.utime(old, (past, past))
        archive_index.prune()
        self.assertFalse(old.exists())
        self.assertTrue(fresh.exists())


def stat_mode(path):
    return path.stat().st_mode & 0o777


if __name__ == "__main__":
    unittest.main()
