"""The receiver at a storage target: what the key of one run can do there, and above all what it cannot."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

RECEIVER = Path(__file__).resolve().parents[1] / "portal" / "receive.py"
TICKET = "0123456789abcdef" * 2
RUN = "app-backups/shop/20270101060000000"


@unittest.skipUnless(os.name == "posix" and shutil.which("zstd"), "needs POSIX and zstd")
class ReceiverTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "raven"
        (self.root / ".raven" / "tickets").mkdir(parents=True)
        self.receiver = self.root / ".raven" / "receive"
        shutil.copy(RECEIVER, self.receiver)
        self.run_dir = self.root / RUN
        self.run_dir.mkdir(parents=True)
        self.other = self.root / "backup_web" / "20270101020000000"
        self.other.mkdir(parents=True)
        (self.other / "data").write_text("fremd")
        self.grant()

    def grant(self, **columns):
        (self.root / ".raven" / "tickets" / TICKET).write_text(
            json.dumps({"run": RUN, "expires": time.time() + 600, "room": None, **columns}))

    def call(self, command, data=b"", ticket=TICKET):
        return subprocess.run(
            [sys.executable, "-I", str(self.receiver), *([ticket] if ticket is not None else [])], input=data,
            env={"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": command}, capture_output=True, check=False)

    def accepted(self, command, data=b""):
        result = self.call(command, data)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout.decode().split()

    def refused(self, command, data=b"", **options):
        before = self.tree()
        result = self.call(command, data, **options)
        self.assertNotEqual(result.returncode, 0, command)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(b"Traceback", result.stderr)
        self.assertNotIn(str(self.root).encode(), result.stderr)
        self.assertEqual(self.tree(), before, command)
        return result.stderr.decode()

    def tree(self):
        return sorted((str(path.relative_to(self.root)), path.read_bytes() if path.is_file() and not path.is_symlink() else None)
                      for path in self.root.rglob("*") if path.parent.name != "tickets")

    @staticmethod
    def packed(content=b"inhalt" * 1000):
        return subprocess.run(["zstd", "-qc"], input=content, capture_output=True, check=True).stdout

    def test_a_file_arrives_with_its_checksum(self):
        data = self.packed()
        answer = self.accepted("put 'database/my shop/data.sql.zst'", data)
        self.assertEqual(answer, ["stored", hashlib.sha256(data).hexdigest(), str(len(data))])
        path = self.run_dir / "database" / "my shop" / "data.sql.zst"
        self.assertEqual(path.read_bytes(), data)
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
        self.accepted("put 'database/my shop/data.sql.zst'", self.packed(b"neu"))
        self.accepted("put restore.sh 2", b"ls")
        self.assertEqual((self.run_dir / "restore.sh").stat().st_mode & 0o777, 0o700)

    def test_what_is_cut_short_is_dropped(self):
        data = self.packed(os.urandom(100_000))
        self.assertIn("unvollständig", self.refused("put a.zst", data[:-5]))
        self.assertIn("unvollständig", self.refused("put a.zst", b""))
        self.assertIn("3 von 9", self.refused("put manifest.json 9", b"abc"))
        self.refused("put manifest.json", b"abc")

    def test_only_the_own_run_can_be_reached(self):
        for path in ("../20270101050000000/x", "/etc/x", "a/../../x", "a//b", "./a", "a/", "", "..", "a/\tb", "x" * 241):
            for command in (f"put '{path}' 1", f"remove '{path}'"):
                with self.subTest(command):
                    self.refused(command, b"x")

    def test_a_link_leads_nowhere(self):
        (self.run_dir / "link").symlink_to(self.other)
        (self.run_dir / "file").symlink_to(self.other / "data")
        self.refused("put link/data 1", b"x")
        self.refused("remove link/data")
        self.accepted("put file 1", b"x")
        self.assertFalse((self.run_dir / "file").is_symlink())
        self.accepted("remove link")
        self.assertEqual((self.other / "data").read_text(), "fremd")

    def test_the_run_folder_itself_may_not_be_a_link(self):
        self.run_dir.rmdir()
        self.run_dir.symlink_to(self.other)
        self.refused("put data 1", b"x")

    def test_it_never_finishes_a_run(self):
        for name in (".backup-ok", "a/.backup-ok", ".backup-ok/x", "a.partial"):
            with self.subTest(name):
                self.refused(f"put '{name}' 1", b"x")
        (self.run_dir / ".backup-ok").write_text("{}")
        for command in ("put a 1", "remove a", "space", "remove .backup-ok"):
            with self.subTest(command):
                self.refused(command, b"x")

    def test_nothing_else_is_possible(self):
        for command in ("", "ls", "cat data", "put", "put a 1; id", "put a -1", "put a 1 2", "put a " + "9" * 5000, "remove", "space 1", "sh -c id",
                        "rsync --server . /", "put 'a", "internal-sftp", "scp -t ."):
            with self.subTest(command):
                self.refused(command, b"x")

    def test_without_a_valid_ticket_nothing_happens(self):
        for ticket in (None, "", "../receive", "f" * 32, TICKET.upper()):
            with self.subTest(ticket):
                self.refused("put a 1", b"x", ticket=ticket)
        self.grant(expires=time.time() - 1)
        self.assertIn("abgelaufen", self.refused("put a 1", b"x"))

    def test_a_ticket_that_is_withdrawn_stops_a_transfer_under_way(self):
        process = subprocess.Popen(
            [sys.executable, "-I", str(self.receiver), TICKET], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env={"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": "put a 2"})
        process.stdin.write(b"x")
        process.stdin.flush()
        deadline = time.monotonic() + 10
        while not list(self.run_dir.glob("*.partial")) and time.monotonic() < deadline:
            time.sleep(0.01)
        (self.root / ".raven" / "tickets" / TICKET).unlink()
        _output, errors = process.communicate(b"y", timeout=20)
        self.assertNotEqual(process.returncode, 0)
        self.assertIn("gilt nicht mehr", errors.decode())
        self.assertEqual(list(self.run_dir.iterdir()), [])

    def sending(self, command, looks=0.05):
        """Start a transfer that looks at its ticket again and again, and wait until it writes."""
        text = self.receiver.read_text().replace("LOOK_SECONDS = 5\n", f"LOOK_SECONDS = {looks}\n")
        self.receiver.write_text(text)
        before = set(self.run_dir.glob("*.partial"))
        process = subprocess.Popen(
            [sys.executable, "-I", str(self.receiver), TICKET], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env={"PATH": os.environ["PATH"], "SSH_ORIGINAL_COMMAND": command})
        self.addCleanup(process.communicate)
        self.addCleanup(process.kill)
        deadline = time.monotonic() + 10
        while set(self.run_dir.glob("*.partial")) <= before and time.monotonic() < deadline:
            time.sleep(0.01)
        return process

    def test_a_transfer_without_a_ticket_ends_by_itself(self):
        process = self.sending("put a 2")
        (self.root / ".raven" / "tickets" / TICKET).unlink()
        # Nothing is sent and the connection stays open.
        self.assertNotEqual(process.wait(10), 0)
        self.assertEqual(list(self.run_dir.iterdir()), [])

    def test_a_late_first_attempt_does_not_harm_the_second(self):
        data = self.packed()
        first = self.sending("put a.zst", looks=60)
        first.stdin.write(data[:50])
        first.stdin.flush()
        self.accepted("remove a.zst")
        second = self.sending("put a.zst", looks=60)
        second.stdin.write(data[:50])
        second.stdin.flush()
        first.communicate(data[50:], timeout=20)
        self.assertNotEqual(first.returncode, 0)
        output, errors = second.communicate(data[50:], timeout=20)
        self.assertEqual(second.returncode, 0, errors)
        self.assertEqual(output.split()[1].decode(), hashlib.sha256(data).hexdigest())
        self.assertEqual([path.name for path in self.run_dir.iterdir()], ["a.zst"])

    def test_a_file_that_was_removed_is_not_written_any_further(self):
        process = self.sending("put a 2")
        self.accepted("remove a")
        self.assertNotEqual(process.wait(10), 0)

    def test_several_files_at_once_share_the_room(self):
        self.grant(room=1000)
        transfers = [self.sending(f"put {name} 600", looks=60) for name in "abc"]
        for process in transfers:
            process.stdin.write(b"x" * 599)
            process.stdin.flush()
        deadline = time.monotonic() + 10
        while sum(path.stat().st_size for path in self.run_dir.iterdir()) < 3 * 599 and time.monotonic() < deadline:
            time.sleep(0.01)
        for process in transfers:
            process.communicate(b"x", timeout=20)
        self.assertLessEqual(sum(path.stat().st_size for path in self.run_dir.iterdir()), 1000)

    def test_the_number_of_files_has_an_end(self):
        self.receiver.write_text(self.receiver.read_text().replace("MAX_ENTRIES = 200_000", "MAX_ENTRIES = 3"))
        for name in ("a", "b/c"):
            self.accepted(f"put {name} 1", b"x")
        self.assertIn("zu viele", self.refused("put d 1", b"x"))

    def test_the_room_counts_everything_the_run_holds(self):
        self.grant(room=1000)
        self.assertEqual(self.accepted("space"), ["space", "1000"])
        self.accepted("put a 600", b"x" * 600)
        self.assertEqual(self.accepted("space"), ["space", "400"])
        self.assertIn("nicht genug Platz", self.refused("put b 401", b"x" * 401))
        self.accepted("remove a")
        self.assertEqual(self.accepted("space"), ["space", "1000"])

    def test_a_part_is_removed_with_all_it_holds(self):
        for name in ("volumes/a/x", "volumes/a/b/y", "volumes/c"):
            self.accepted(f"put {name} 1", b"x")
        self.accepted("remove volumes/a")
        self.assertEqual([path.name for path in (self.run_dir / "volumes").iterdir()], ["c"])
        self.accepted("remove volumes/none")
        self.accepted("remove none/at/all")


if __name__ == "__main__":
    unittest.main()
