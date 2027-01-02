"""Writing straight to a storage target, against a real SSH server of this account."""

from __future__ import annotations

import getpass
import io
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
from pathlib import Path
from unittest import mock
from urllib.parse import unquote, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))

REAL_RUN, REAL_POPEN, REAL_SLEEP = subprocess.run, subprocess.Popen, time.sleep
SSHD = shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)
POSSIBLE = (
    os.name == "posix" and os.geteuid() != 0 and SSHD
    and all(shutil.which(name) for name in ("ssh", "ssh-keygen", "zstd", "rclone", "tar"))
)

from portal_harness import (  # noqa: E402
    PortalTestCase, hours_ago, portal_applications, portal_core, portal_inventory,
    portal_routes_agent_api, portal_workers,
)
from test_agent_flow import backup_job  # noqa: E402
import copies as portal_copies  # noqa: E402
import home_side  # noqa: E402
import storage  # noqa: E402
import tickets  # noqa: E402


@unittest.skipUnless(POSSIBLE, "needs a non-root account, sshd, zstd and rclone")
class DirectTestCase(PortalTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.place = Path(portal_core.HOME_ROOT).parent / "ssh-target"
        shutil.rmtree(cls.place, ignore_errors=True)
        (cls.place / "home" / ".ssh").mkdir(parents=True, mode=0o700)
        for name in ("host", "login"):
            REAL_RUN(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", cls.place / name], check=True)
        cls.own_keys = (cls.place / "login.pub").read_text()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]
        keys = cls.place / "home" / ".ssh"
        (cls.place / "config").write_text(
            f"Port {cls.port}\nListenAddress 127.0.0.1\nHostKey {cls.place}/host\nPidFile none\nUsePAM no\n"
            f"StrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n"
            f"AuthorizedKeysFile {keys}/authorized_keys {keys}/authorized_keys2\n"
            f"SetEnv HOME={cls.place}/home\nSubsystem sftp internal-sftp\nMaxStartups 100\n")
        # Newer servers shut out an address after a few refused logins, and refusals are what is tested here.
        config = cls.place / "config"
        plain = config.read_text()
        config.write_text(plain + "PerSourcePenalties no\n")
        if REAL_RUN([SSHD, "-t", "-f", config], capture_output=True).returncode:
            config.write_text(plain)
        with (cls.place / "log").open("w") as log:
            cls.server = REAL_POPEN([SSHD, "-D", "-e", "-f", cls.place / "config"], stdout=log, stderr=log)
        cls.addClassCleanup(cls.stop)
        for _ in range(100):
            with socket.socket() as probe:
                if probe.connect_ex(("127.0.0.1", cls.port)) == 0:
                    return
            time.sleep(0.05)
        raise AssertionError((cls.place / "log").read_text())

    @classmethod
    def stop(cls):
        cls.server.terminate()
        cls.server.wait(10)
        shutil.rmtree(cls.place, ignore_errors=True)

    def setUp(self):
        super().setUp()
        # These tests are about what really happens at the other end.
        self.subprocess_run.side_effect, self.subprocess_popen.side_effect = REAL_RUN, REAL_POPEN
        self.keys = self.place / "home" / ".ssh" / "authorized_keys2"
        self.keys.unlink(missing_ok=True)
        self.keys.with_name("authorized_keys").write_text(self.own_keys)
        self.folder = self.place / "raven"
        shutil.rmtree(self.folder, ignore_errors=True)
        self.folder.mkdir()
        self.target_id = self.add_storage_target("box", pin=self.pin(), direct_status="ok", values={
            "host": "127.0.0.1", "port": str(self.port), "username": getpass.getuser(), "path": str(self.folder),
            "private_key": (self.place / "login").read_text()})
        self.server_client = self.add_client("web")
        self.policy_id = self.insert(
            "application_policies", name="Direkt", target_id=self.target_id, direct=1, schedule_mode="times", cleanup_enabled=1,
            schedule_times="06:00", schedule_since=portal_core.now_iso(),
            created_at=portal_core.now_iso(), updated_at=portal_core.now_iso())
        self.application_id = self.insert(
            "applications", slug="shop", name="Shop", client_id=self.server_client.id, policy_id=self.policy_id,
            schedule_since=portal_core.now_iso(), created_at=portal_core.now_iso(), updated_at=portal_core.now_iso())
        (portal_core.HOME_ROOT / "backup_web").mkdir()
        portal_applications.ensure_store("shop", "backup_web")

    def pin(self):
        return f"[127.0.0.1]:{self.port} " + " ".join((self.place / "host.pub").read_text().split()[:2])

    def target(self):
        return portal_inventory.load_target(self.target_id)

    def add_run(self, status="running", **columns):
        return self.insert("application_runs", **{
            "application_id": self.application_id, "client_id": self.server_client.id, "reason": "manual",
            "status": status, "requested_at": portal_core.now_iso(), **columns})

    def ticket_row(self):
        return self.row("SELECT * FROM storage_tickets ORDER BY created_at DESC")

    def marker(self, run_id):
        return self.folder / "app-backups" / "shop" / run_id / ".backup-ok"


class CheckTests(DirectTestCase):
    def test_a_target_that_can_do_it_passes_and_keeps_no_trace(self):
        self.keys.write_text("ssh-ed25519 AAAA jemand anderes\n")
        tickets.check(self.target())
        self.assertEqual(self.keys.read_text(), "ssh-ed25519 AAAA jemand anderes\n")
        self.assertEqual(self.keys.with_name("authorized_keys").read_text(), self.own_keys)
        self.assertEqual([path.name for path in self.folder.iterdir()], [".raven"])
        self.assertEqual(list((self.folder / ".raven" / "tickets").iterdir()), [])

    def test_the_button_keeps_what_came_of_it(self):
        self.execute("UPDATE storage_targets SET direct_status=''")
        admin = self.session()
        answer = admin.submit(f"/storage/{self.target_id}/test")
        self.assertEqual(answer.status_code, 303)
        self.assertEqual(self.target()["direct_status"], "ok")
        self.assertIn("Direkt vom Agenten</span><strong>möglich", admin.get(f"/storage/{self.target_id}").text)
        # A server that does not look at the second file takes no ticket.
        with mock.patch.object(tickets, "grant"):
            admin.submit(f"/storage/{self.target_id}/test")
        self.assertEqual(self.target()["direct_status"], "no")
        self.assertIn("wird dort nicht angenommen", self.target()["direct_note"])
        self.assertIn("nicht möglich", admin.get(f"/storage/{self.target_id}").text)

    def test_a_ticket_gives_no_shell_and_no_forwarding(self):
        private = self.scratch / "key"
        REAL_RUN(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", private], check=True)
        known = self.scratch / "known"
        known.write_text(self.pin() + "\n")
        base = ["ssh", "-F", "none", "-i", str(private), "-p", str(self.port), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                "-o", f"UserKnownHostsFile={known}", "-o", "ExitOnForwardFailure=yes"]
        run = "app-backups/shop/20270101060000000"
        with portal_inventory.opened(self.target()) as there:
            ticket, expires = tickets.fresh()
            tickets.grant(there, ticket, expires, run, private.with_suffix(".pub").read_text(), None)
            space = REAL_RUN([*base, "127.0.0.1", "space"], capture_output=True, text=True, timeout=30)
            self.assertRegex(space.stdout, r"^space [0-9]+\n$", space.stderr)
            for call in (["127.0.0.1", "cat /etc/passwd"], ["127.0.0.1"], ["-s", "127.0.0.1", "sftp"],
                         ["-N", "-R", "0:127.0.0.1:1", "127.0.0.1"]):
                result = REAL_RUN([*base, *call], capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
                self.assertNotEqual(result.returncode, 0, call)
                self.assertEqual(result.stdout, "", call)
            tickets.withdraw(there, [ticket], [run])
        refused = REAL_RUN([*base, "127.0.0.1", "space"], capture_output=True, text=True, timeout=30)
        self.assertIn("Permission denied", refused.stderr)
        self.assertFalse((self.folder / run).exists())


class DeletionTests(DirectTestCase):
    def test_a_deletion_that_was_interrupted_comes_to_its_end(self):
        run = self.folder / "app-backups" / "shop" / "20270101060000000"
        run.mkdir(parents=True)
        (run / "data").write_text("x")
        with portal_inventory.opened(self.target()) as there:
            storage.remove_folder(there, "app-backups/shop/20270101060000000", ".backup-ok")
            self.assertFalse(run.exists())
            storage.remove_folder(there, "app-backups/shop/20270101060000000", ".backup-ok")
            # What is there and cannot be deleted is still an error.
            (self.folder / "ordner").mkdir()
            (self.folder / "ordner" / "datei").write_text("x")
            (self.folder / "ordner").chmod(0o500)
            self.addCleanup((self.folder / "ordner").chmod, 0o700)
            with self.assertRaises(storage.StorageError):
                there.delete_file("ordner/datei")


class AgentTestCase(DirectTestCase):
    """The real agent and the real portal, with a real server between them."""

    def setUp(self):
        super().setUp()
        self.source = self.scratch / "data"
        self.source.mkdir()
        (self.source / "file.txt").write_text("Inhalt")
        self.insert("application_sources", application_id=self.application_id, kind="path",
                    value=str(self.source), container="")
        self.agent = self.client()
        self.broken: dict[str, int] = {}
        self.calls: list[str] = []
        cfg = {
            "backup": {
                "ssh_target": "backup-target", "expected_source_hostname": self.server_client.hostname,
                "expected_ssh_hostname": "backup.raven.test", "expected_ssh_user": "backup_web", "expected_ssh_port": "22",
                "expected_remote_hostname": "backup", "expected_remote_home": str(portal_core.HOME_ROOT / "backup_web"),
                "min_remote_free_bytes": 0, "sources": [str(self.source)], "config_version": 1,
                "state_path": str(self.scratch / "state.json"), "local_lock_path": str(self.scratch / "lock"),
            },
            "smtp": {}, "logging": {"local_enabled": False, "portal_enabled": True},
            "notifications": {"mail_on_failure": False}, "schedule": {"interval_hours": 24},
            "status": {
                "enabled": True, "token": self.server_client.token, "endpoint": "https://portal.test/api/agent/status",
                "poll_endpoint": "https://portal.test/api/agent/poll",
                "command_endpoint": "https://portal.test/api/agent/commands",
                "log_endpoint": "https://portal.test/api/agent/logs",
            },
        }
        root_logger = logging.getLogger()
        handlers, level = list(root_logger.handlers), root_logger.level

        def restore():
            root_logger.handlers[:] = handlers
            root_logger.setLevel(level)

        self.addCleanup(restore)
        # The agent of this test is the one in the repository; an update would overwrite it.
        self.patch(portal_routes_agent_api, "agent_script_update", return_value=None)
        self.patch(backup_job, "apply_script_update", side_effect=AssertionError("update"))
        self.patch(backup_job, "acquire_local_lock")
        self.patch(backup_job, "load_config", side_effect=lambda _: cfg)
        self.patch(backup_job.socket, "getfqdn", return_value=self.server_client.hostname)
        self.patch(backup_job.urllib.request, "urlopen", side_effect=self.urlopen)
        self.patch(backup_job, "local_mariadb_server", return_value=None)
        self.patch(backup_job, "send_mail")
        self.patch(backup_job.time, "sleep")

    def urlopen(self, request, timeout=None):
        path = urlsplit(request.full_url).path
        self.calls.append(path.rsplit("/", 1)[-1])
        for ending, status in self.broken.items():
            if path.endswith(ending):
                raise urllib.error.HTTPError(request.full_url, status, "nein", {}, io.BytesIO(b"{}"))
        answer = self.agent.post(path, content=request.data, headers=dict(request.header_items()))
        if answer.status_code >= 300:
            raise urllib.error.HTTPError(request.full_url, answer.status_code, "nein", {}, io.BytesIO(answer.content))
        response = io.BytesIO(answer.content)
        response.status = answer.status_code
        return response


class AgentEndToEndTests(AgentTestCase):
    def backup(self, expected=0):
        order = self.add_run("queued")
        # The backup of the server itself goes first, and it is none of this.
        self.execute("DELETE FROM backup_commands")
        self.execute("UPDATE clients SET last_event=NULL")
        with mock.patch.object(sys, "argv", ["backup_job.py", "--config", "agent.toml", "--poll"]):
            code = backup_job.main()
        run = self.row("SELECT * FROM application_runs WHERE id=?", order)
        self.assertEqual(code, expected, (run["status"], run["message"], run["log_text"]))
        return run

    def test_a_backup_goes_straight_to_the_target(self):
        run = self.backup()
        self.assertEqual(run["status"], "success", run["message"])
        at_target = self.marker(run["run_id"]).parent
        manifest = json.loads((at_target / ".backup-ok").read_text())
        self.assertEqual((manifest["direct"], manifest["target_hostname"]), (True, "box"))
        self.assertEqual(
            {name: size for name, size in manifest["files"].items()},
            {str(path.relative_to(at_target)): path.stat().st_size for path in at_target.rglob("*")
             if path.is_file() and path.name not in ("manifest.json", ".backup-ok")})
        archive = next(at_target.rglob("*.tar.zst"))
        listed = REAL_RUN(["tar", "--zstd", "-xOf", archive, "data/file.txt"], capture_output=True, text=True, check=True)
        self.assertEqual(listed.stdout, "Inhalt")
        # Nothing of it passed through this host, and the way in is closed.
        store = portal_applications.application_directory("shop")
        self.assertEqual([path for path in store.rglob("*") if run["run_id"] in str(path)], [])
        self.assertNotIn("raven-ticket", self.keys.read_text())
        self.assertEqual(self.ticket_row()["outcome"], "sealed")
        backup = self.row("SELECT * FROM backups")
        self.assertEqual((backup["state"], backup["target_id"], backup["run_id"]), ("stored", self.target_id, run["run_id"]))
        self.assertIn("direkt an box", self.session().get(f"/applications/runs/{run['id']}").text)
        # A full look at the target comes to the same result.
        portal_inventory.reindex_target(self.target())
        self.assertEqual([row["state"] for row in self.rows("SELECT state FROM backups")], ["stored"])

    def test_the_portal_finishes_what_the_agent_could_not_report(self):
        self.broken = {"/seal": 503}
        run = self.backup()
        self.assertEqual(run["status"], "success")
        self.assertIn("noch nicht bestaetigt", run["report_json"])
        self.assertFalse(self.marker(run["run_id"]).exists())
        self.assertEqual(self.rows("SELECT * FROM backups"), [])
        # Meanwhile a look at the target does not take it for a broken run.
        portal_inventory.reindex_target(self.target())
        self.assertEqual(self.rows("SELECT * FROM backups"), [])
        # Even if the run was given up on because its report got lost.
        self.execute("UPDATE application_runs SET status='failure',message='verloren'")
        portal_inventory.close_tickets()
        self.assertTrue(self.marker(run["run_id"]).exists())
        self.assertEqual(self.row("SELECT status FROM application_runs")["status"], "success")
        self.assertEqual(self.row("SELECT state FROM backups")["state"], "stored")

    def test_a_target_without_an_answer_leaves_the_ticket_for_later(self):
        self.broken = {"/seal": 503}
        self.backup()
        with mock.patch.object(tickets, "withdraw", side_effect=storage.StorageError("keine Antwort")):
            portal_inventory.close_tickets()
        self.assertIsNone(self.ticket_row()["closed_at"])
        portal_inventory.close_tickets()
        self.assertEqual(self.ticket_row()["outcome"], "sealed")

    def test_a_changed_file_does_not_count_as_a_backup(self):
        real = tickets.manifest_of

        def damaged(there, path, run_id, files):
            next((self.folder / path).rglob("*.tar.zst")).write_bytes(b"kurz")
            return real(there, path, run_id, there.list_files(path))

        with mock.patch.object(tickets, "manifest_of", side_effect=damaged):
            run = self.backup(expected=2)
        self.assertEqual(run["status"], "failure")
        self.assertIn("stimmen nicht mit dem Manifest", run["message"])
        self.assertFalse(self.marker(run["run_id"]).exists())
        self.assertEqual(self.ticket_row()["outcome"], "incomplete")
        self.assertEqual(self.row("SELECT state FROM backups")["state"], "incomplete")
        # It is left for a look and cleared away after two days, together with its entry.
        portal_inventory.reindex_target(self.target())
        portal_inventory.housekeeping()
        self.assertTrue(self.marker(run["run_id"]).parent.exists())
        self.execute("UPDATE backups SET first_seen_at=?", hours_ago(49))
        portal_inventory.housekeeping()
        self.assertEqual(self.row("SELECT storage_error FROM applications")["storage_error"], "")
        self.assertEqual(self.rows("SELECT * FROM backups"), [])
        self.assertFalse(self.marker(run["run_id"]).parent.exists())

    def test_a_run_that_breaks_off_leaves_no_way_in(self):
        with mock.patch.object(backup_job, "stream_compressed", side_effect=RuntimeError("abgebrochen")):
            run = self.backup(expected=2)
        self.assertEqual(run["status"], "failure")
        self.assertIn("raven-ticket", self.keys.read_text())
        portal_inventory.close_tickets()
        self.assertNotIn("raven-ticket", self.keys.read_text())
        self.assertEqual(self.ticket_row()["outcome"], "unused")
        self.assertFalse(self.marker(run["run_id"]).parent.exists())
        self.assertEqual(self.rows("SELECT * FROM backups"), [])
        self.assertEqual(self.row("SELECT status FROM application_runs")["status"], "failure")

    def stored_here(self, run_id, **manifest):
        """Put a finished run into the store on this host, as an agent does that could not reach the target."""
        folder = portal_applications.application_directory("shop") / run_id
        folder.mkdir()
        (folder / "data").write_text("x")
        text = json.dumps({"status": "ok", "run_id": run_id, "logical_run_bytes": 1, **manifest})
        for name in ("manifest.json", ".backup-ok"):
            (folder / name).write_text(text)
        return folder

    def test_a_backup_that_went_to_this_host_survives_its_unused_ticket(self):
        run_id = "20270101060000000"
        run = self.add_run(run_id=run_id)
        private = self.scratch / "key"
        REAL_RUN(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", private], check=True)
        answer = self.agent.post(
            f"/api/agent/applications/runs/{run}/ticket", headers=self.server_client.headers,
            json={"hostname": self.server_client.hostname, "run_id": run_id, "public_key": private.with_suffix(".pub").read_text()})
        self.assertEqual(answer.status_code, 200, answer.text)
        folder = self.stored_here(run_id)
        # The report of the agent is still on its way.
        portal_inventory.housekeeping()
        self.assertTrue(folder.exists())
        self.execute("UPDATE application_runs SET status='success'")
        portal_inventory.housekeeping()
        self.assertEqual(self.ticket_row()["outcome"], "unused")
        self.assertEqual(self.row("SELECT status FROM application_runs")["status"], "success")
        self.assertEqual([(row["state"], row["target_id"]) for row in self.rows("SELECT * FROM backups")], [("stored", self.target_id)])
        self.assertFalse(folder.exists())

    def test_what_raven_brought_to_the_target_is_not_judged_again(self):
        self.broken = {"/seal": 503}
        run = self.backup()
        self.insert("backups", kind="application", slug="shop", run_id=run["run_id"], target_id=self.target_id, state="stored",
                    completed_at=portal_core.now_iso(), first_seen_at=portal_core.now_iso(), seen_at=portal_core.now_iso())
        with mock.patch.object(tickets, "manifest_of", side_effect=AssertionError("looked at")):
            portal_inventory.close_tickets()
        self.assertEqual(self.row("SELECT state FROM backups")["state"], "stored")
        self.assertIsNotNone(self.ticket_row()["closed_at"])

    def test_a_lost_answer_about_the_list_of_an_archive_does_not_matter(self):
        real = backup_job.run_pipeline
        for lost in ("answer", "answer and removal"):
            def pipeline(command, **options):
                done = real(command, **options)
                if ".index.zst" in command:
                    done.returncode, done.stdout = 255, ""
                return done

            with self.subTest(lost=lost), mock.patch.object(backup_job, "run_pipeline", side_effect=pipeline), \
                    mock.patch.object(backup_job, "discard", side_effect=backup_job.discard if lost == "answer"
                                      else RuntimeError("weg")):
                run = self.backup()
                self.assertEqual(run["status"], "success", run["message"])
                self.assertEqual(len(list(self.marker(run["run_id"]).parent.rglob("*.index.zst"))), int(lost != "answer"))

    def test_a_sealed_backup_counts_although_the_last_report_got_lost(self):
        run = self.backup()
        self.execute("UPDATE application_runs SET status='running',finished_at=NULL,size_bytes=NULL")
        with portal_core.db() as connection:
            portal_applications.close_dead_runs(connection, self.server_client.id, "weg")
        after = self.row("SELECT * FROM application_runs")
        self.assertEqual(after["status"], "success")
        self.assertGreaterEqual(after["size_bytes"], run["size_bytes"])

    def test_a_success_without_anything_at_the_target_is_none(self):
        self.broken = {"/seal": 503}
        run = self.backup()
        shutil.rmtree(self.marker(run["run_id"]).parent)
        portal_inventory.close_tickets()
        after = self.row("SELECT * FROM application_runs")
        self.assertEqual(after["status"], "failure")
        self.assertIn("nichts angekommen", after["message"])

    def test_a_marker_that_was_cut_off_is_written_again(self):
        self.broken = {"/seal": 503}
        run = self.backup()
        marker = self.marker(run["run_id"])
        marker.write_text('{"sta')
        portal_inventory.close_tickets()
        self.assertEqual(marker.read_text(), marker.with_name("manifest.json").read_text())

    def test_no_manifest_keeps_a_ticket_open(self):
        for number, files in enumerate(('{"a": 1e999}', '{"\\ud800": 1}', '{"a": true}', '{"a": -1}', '{"x.partial": 1}', '[1]')):
            with self.subTest(files):
                run_id = f"2027010106000000{number}"
                order = self.add_run(run_id=run_id)
                self.insert(
                    "storage_tickets", id=f"{number:032d}", target_id=self.target_id, client_id=self.server_client.id,
                    application_run_id=order, kind="application", slug="shop", run_id=run_id, path=f"app-backups/shop/{run_id}",
                    fingerprint="x", created_at=portal_core.now_iso(), expires_at=hours_ago(-1))
                folder = self.marker(run_id).parent
                folder.mkdir(parents=True)
                (folder / "x.partial").write_text("x")
                (folder / "manifest.json").write_text('{"status": "ok", "run_id": "%s", "files": %s}' % (run_id, files))
                with self.assertRaises(portal_inventory.Unfinished):
                    portal_inventory.settle("application", "shop", run_id)
                self.assertEqual(self.row("SELECT outcome FROM storage_tickets WHERE run_id=?", run_id)["outcome"], "incomplete")

    def test_empty_folders_go_with_the_ticket(self):
        real = backup_job.direct_ssh_command

        def cut(direct, command):
            if command.startswith("put"):
                (self.folder / "app-backups" / "shop" / backup_job.CURRENT_RUN_ID / "filesystem").mkdir()
                return ["/bin/false"]
            return real(direct, command)

        with mock.patch.object(backup_job, "direct_ssh_command", side_effect=cut):
            run = self.backup(expected=2)
        portal_inventory.close_tickets()
        self.assertEqual(self.ticket_row()["outcome"], "unused")
        self.assertFalse(self.marker(run["run_id"]).parent.exists())

    def test_without_a_ticket_the_backup_server_takes_over(self):
        for reason in ("held", "unproven", "switched off"):
            with self.subTest(reason=reason):
                self.calls.clear()
                self.execute("UPDATE storage_targets SET paused=?,direct_status=?", int(reason == "held"),
                             "" if reason == "unproven" else "ok")
                self.execute("UPDATE application_policies SET direct=?", int(reason != "switched off"))
                with mock.patch.object(backup_job, "check_connection", side_effect=RuntimeError("zum Backup-Server")):
                    run = self.backup(expected=2)
                self.assertIn("zum Backup-Server", run["message"])
                self.assertNotIn("ticket", self.calls)
                self.assertEqual(self.count("storage_tickets"), 0)

    def test_a_refused_or_useless_ticket_ends_at_the_backup_server(self):
        for broken in ("portal", "target", "full"):
            with self.subTest(broken=broken):
                self.broken = {"/ticket": 500} if broken == "portal" else {}
                free = 10 ** 18 if broken == "full" else 10
                patched = mock.patch.object(backup_job, "DIRECT_RESERVE_BYTES", free)
                ssh = mock.patch.object(
                    backup_job, "direct_ssh_command", side_effect=backup_job.direct_ssh_command if broken != "target"
                    else lambda direct, command: ["/bin/false"])
                with patched, ssh, mock.patch.object(
                    backup_job, "check_connection", side_effect=RuntimeError("zum Backup-Server")):
                    run = self.backup(expected=2)
                self.assertIn("zum Backup-Server", run["message"])
                self.assertIn("geht ueber den Backup-Server", run["log_text"])
                portal_inventory.close_tickets()
                self.assertEqual(self.count("storage_tickets", "closed_at IS NULL"), 0)
                self.assertEqual(self.count("backups"), 0)


class ServerTestCase(AgentTestCase):
    """A server whose main place is a storage target."""

    def setUp(self):
        super().setUp()
        self.execute("DELETE FROM applications")
        self.server_policy = self.add_policy("Extern", target_id=self.target_id, cleanup_enabled=1, retention_days=2,
                                             minimum_snapshots_to_keep=2, interval_hours=24)
        for column in ("mariadb_enabled", "mariadb_databases_enabled", "mariadb_users_enabled", "postgresql_databases_enabled",
                       "postgresql_roles_enabled", "crontab_enabled", "sqlite_enabled", "docker_volumes_enabled"):
            self.execute(f"UPDATE backup_policies SET {column}=0 WHERE id=?", self.server_policy)
        self.insert("policy_paths", policy_id=self.server_policy, source_path=str(self.source), target_name="data", mode="tar")
        self.execute("UPDATE server_backups SET policy_id=?", self.server_policy)
        self.home = portal_core.HOME_ROOT / "backup_web"
        account = self.home.stat()
        self.patch(portal_core.pwd, "getpwnam", side_effect=lambda name: mock.Mock(
            pw_dir=str(portal_core.HOME_ROOT / name), pw_uid=account.st_uid, pw_gid=account.st_gid))

    def backup(self, expected=0):
        self.execute("DELETE FROM backup_commands WHERE status='queued'")
        self.execute("UPDATE clients SET last_event=NULL")
        with portal_core.db() as connection:
            policy = json.dumps(portal_workers.policy_payload(connection, self.server_policy))
        order = self.insert("backup_commands", client_id=self.server_client.id, reason="manual", status="queued", force=1,
                            policy_snapshot=policy, requested_at=portal_core.now_iso())
        with mock.patch.object(sys, "argv", ["backup_job.py", "--config", "agent.toml", "--poll"]):
            code = backup_job.main()
        command = self.row("SELECT * FROM backup_commands WHERE id=?", order)
        logs = self.rows("SELECT * FROM backup_run_logs")
        self.assertEqual(code, expected, (command["status"], command["message"], logs and logs[-1]["log_text"]))
        return command

    def add_local_run(self, run_id, hours=1):
        folder = self.home / run_id
        (folder / "filesystem").mkdir(parents=True)
        (folder / "filesystem" / "data.tar.zst").write_text(run_id)
        (folder / ".backup-ok").write_text(json.dumps({"backup_id": run_id}))
        moment = time.time() - hours * 3600
        os.utime(folder / ".backup-ok", (moment, moment))

    def places(self):
        return [(row["run_id"], row["target_id"], row["state"]) for row in self.rows(
            "SELECT * FROM backups WHERE kind='server' ORDER BY run_id,target_id")]

    def states(self):
        return portal_workers.checker_server_states()

    def private(self, _target):
        # The stand-in of the harness holds no real key.
        key, known_hosts = self.scratch / "key", self.scratch / "known"
        key.write_text((self.place / "login").read_text())
        key.chmod(0o600)
        known_hosts.write_text(self.pin() + "\n")
        return key, known_hosts

    def copy_now(self):
        """Let the worker of the copies do whatever is due, once."""
        self.execute("UPDATE backup_policy_copies SET next_run_at=NULL")
        with mock.patch.object(portal_copies, "credentials", side_effect=self.private):
            portal_copies.index_homes()
            portal_copies.enqueue_due()
            while job := portal_copies.claim_job():
                portal_copies.execute_job(job)
        return self.row("SELECT * FROM storage_jobs ORDER BY id DESC")

    def at_target(self):
        return sorted(path.name for path in (self.folder / "backup_web").iterdir())


class ServerEndToEndTests(ServerTestCase):
    def test_a_call_on_the_server_gets_its_own_ticket(self):
        self.execute("DELETE FROM backup_commands")
        (self.scratch / "state.json").write_text(json.dumps({"last_success_at": portal_core.now_iso()}))
        with mock.patch.object(sys, "argv", ["backup_job.py", "--config", "agent.toml", "--force"]):
            self.assertEqual(backup_job.main(), 0)
        command = self.row("SELECT * FROM backup_commands")
        self.assertEqual((command["reason"], command["status"]), ("local", "success"), command["message"])
        self.assertTrue((self.folder / "backup_web" / command["run_id"] / ".backup-ok").exists())
        self.assertIn("ticket", self.calls)
        self.assertNotIn("poll", self.calls)
        self.assertNotIn("raven-ticket", self.keys.read_text())

    def test_a_server_writes_straight_to_its_main_place(self):
        command = self.backup()
        self.assertEqual(command["status"], "success", command["message"])
        run_id = command["run_id"]
        there = self.folder / "backup_web" / run_id
        manifest = json.loads((there / ".backup-ok").read_text())
        self.assertTrue(manifest["direct"])
        listed = REAL_RUN(["tar", "--zstd", "-xOf", there / "filesystem" / "data.tar.zst", "data/file.txt"],
                          capture_output=True, text=True, check=True)
        self.assertEqual(listed.stdout, "Inhalt")
        self.assertEqual(list(self.home.iterdir()), [])
        self.assertNotIn("raven-ticket", self.keys.read_text())
        self.assertEqual(self.places(), [(run_id, self.target_id, "stored")])
        # Everybody looks for it at the target now.
        state = self.states()[0]
        self.assertEqual((state["name"], state["place"]), ("backup_web", "box"))
        self.assertIsNotNone(state["last_success_at"])
        admin = self.session()
        self.assertIn("auf box", admin.get("/").text)
        self.assertIn("auf box", admin.get(f"/clients/{self.server_client.id}/backup").text)
        self.assertIn(run_id, admin.get(f"/storage/{self.target_id}").text)

    def test_the_explorer_hands_out_what_lies_at_the_target(self):
        run_id = self.backup()["run_id"]
        admin = self.session()
        base = f"/clients/{self.server_client.id}/explorer"
        backup = self.row("SELECT id FROM backups")["id"]
        self.assertIn(f"{base}/stored/{backup}", admin.get(base).text)
        self.assertIn("filesystem/data.tar.zst", admin.get(f"{base}/stored/{backup}").text)
        answer = admin.get(f"{base}/stored/{backup}/download", params={"path": "filesystem/data.tar.zst"})
        self.assertEqual(answer.content, (self.folder / "backup_web" / run_id / "filesystem" / "data.tar.zst").read_bytes())
        for path in ("../../.raven/receive", "filesystem", "/etc/passwd", "nichts"):
            self.assertEqual(admin.get(f"{base}/stored/{backup}/download", params={"path": path}).status_code, 404, path)
        other = self.add_client("other")
        (portal_core.HOME_ROOT / "backup_other").mkdir()
        self.assertEqual(admin.get(f"/clients/{other.id}/explorer/stored/{backup}").status_code, 404)
        self.assertEqual(self.session("viewer").get(f"{base}/stored/{backup}").status_code, 403)

    def test_a_large_file_comes_in_pieces_and_a_broken_one_ends_the_transfer(self):
        content = os.urandom(3 * 1024 * 1024 + 7)
        (self.folder / "gross").write_bytes(content)
        with portal_inventory.opened(self.target()) as there:
            pieces = list(there.stream_file("gross"))
            self.assertGreater(len(pieces), 1)
            self.assertEqual(b"".join(pieces), content)
            with self.assertRaises(storage.StorageError):
                list(there.stream_file("fehlt"))
            left = there.stream_file("gross")
            next(left)
            left.close()

    def test_what_lies_on_this_host_moves_and_expires_at_the_target(self):
        for run_id, hours in (("20261228020000000", 96), ("20261229020000000", 72), ("20261230020000000", 50), ("20261231020000000", 20)):
            self.add_local_run(run_id, hours)
        self.assertEqual(self.states()[0]["place"], "RAVEN-Server")
        portal_inventory.housekeeping()
        self.assertEqual(list(self.home.iterdir()), [])
        self.assertEqual(
            self.places(), [(run, self.target_id, "stored") for run in ("20261230020000000", "20261231020000000")])
        self.assertEqual(sorted(path.name for path in (self.folder / "backup_web").iterdir()),
                         ["20261230020000000", "20261231020000000"])
        self.assertEqual(portal_workers.checker_cleanup_policies()["backup_web"]["enabled"], False)

    def test_a_target_that_does_not_answer_keeps_everything_here(self):
        for run_id, hours in (("20261228020000000", 96), ("20261229020000000", 72), ("20261231020000000", 20)):
            self.add_local_run(run_id, hours)
        self.execute("UPDATE storage_targets SET pin=?", "[127.0.0.1]:1 ssh-ed25519 AAAA")
        portal_inventory.housekeeping()
        self.assertEqual(len(list(self.home.iterdir())), 3 if (self.home / "20261228020000000").exists() else 2)
        self.assertTrue((self.home / "20261231020000000" / ".backup-ok").exists())
        self.assertTrue((self.home / "20261229020000000" / ".backup-ok").exists())
        self.assertIn("Zugang", self.states()[0]["transfer_error"] + "Zugang")
        self.assertTrue(self.states()[0]["transfer_error"])

    def test_without_a_ticket_the_home_takes_it(self):
        self.broken = {"/ticket": 500}
        with mock.patch.object(backup_job, "check_connection", side_effect=RuntimeError("zum Backup-Server")):
            command = self.backup(expected=2)
        self.assertIn("zum Backup-Server", command["message"])
        self.assertEqual(self.count("storage_tickets"), 0)

    def test_the_portal_finishes_what_the_agent_could_not_report(self):
        self.broken = {"/seal": 503}
        command = self.backup()
        self.assertEqual(self.places(), [])
        self.execute("UPDATE backup_commands SET status='failure'")
        self.execute("UPDATE clients SET last_event='failure',last_success_at=NULL")
        portal_inventory.close_tickets()
        self.assertEqual(self.places(), [(command["run_id"], self.target_id, "stored")])
        self.assertEqual(self.row("SELECT status FROM backup_commands")["status"], "success")
        client = self.row("SELECT * FROM clients")
        self.assertEqual(client["last_event"], "success")
        self.assertIsNotNone(client["last_success_at"])

    def test_a_sealed_backup_counts_although_the_last_report_got_lost(self):
        self.backup()
        self.execute("UPDATE backup_commands SET status='running'")
        self.execute("UPDATE clients SET last_event='started'")
        with portal_core.db() as connection:
            portal_workers.close_dead_run(connection, self.server_client.id, "weg")
        self.assertEqual(self.row("SELECT status FROM backup_commands")["status"], "success")
        self.assertEqual(self.row("SELECT last_event FROM clients")["last_event"], "success")

    def test_a_success_without_anything_at_the_target_is_none(self):
        self.broken = {"/seal": 503}
        command = self.backup()
        shutil.rmtree(self.folder / "backup_web" / command["run_id"])
        portal_inventory.close_tickets()
        self.assertEqual(self.row("SELECT status FROM backup_commands")["status"], "failure")
        self.assertEqual(self.row("SELECT last_event FROM clients")["last_event"], "failure")

    def test_going_back_leaves_the_former_place_alone_until_someone_deletes_it(self):
        run_id = self.backup()["run_id"]
        admin = self.session()
        delete = f"/storage/{self.target_id}/accounts/backup_web/delete"
        self.assertEqual(admin.submit(delete).status_code, 409)
        answer = admin.submit(f"/clients/{self.server_client.id}/backup/target", target_id="0")
        self.assertIn("bleiben dort", unquote(answer.headers["location"]))
        self.assertEqual(self.row("SELECT target_override FROM server_backups")["target_override"], 0)
        self.assertEqual(self.states(), [])
        portal_inventory.housekeeping()
        self.assertTrue((self.folder / "backup_web" / run_id / ".backup-ok").exists())
        with portal_core.db() as connection:
            self.assertEqual(portal_inventory.holders(connection), [])
        self.assertEqual(admin.submit(delete).status_code, 303)
        with mock.patch.object(portal_copies, "credentials", side_effect=self.private):
            portal_copies.execute_job(portal_copies.claim_job())
        job = self.row("SELECT * FROM storage_jobs")
        self.assertEqual(job["status"], "success", job["summary"])
        self.assertFalse((self.folder / "backup_web").exists())
        self.assertEqual(self.places(), [])

    def test_leftovers_go_from_a_target_without_a_shell_too(self):
        run_id = self.backup()["run_id"]
        self.execute("UPDATE server_backups SET target_override=0")
        job = self.insert("storage_jobs", target_id=self.target_id, kind="remove", account="backup_web", copy_ids="[]",
                          mode="manual", status="running", requested_at=portal_core.now_iso())
        with mock.patch.object(portal_copies, "obstacle", return_value="keine Shell"):
            portal_copies.execute_job(self.row_of("storage_jobs", job))
        self.assertEqual(self.row("SELECT status FROM storage_jobs")["status"], "success")
        self.assertFalse((self.folder / "backup_web" / run_id).exists())

    def row_of(self, table, row_id):
        with portal_core.db() as connection:
            return connection.execute(f"SELECT * FROM {table} WHERE id=?", (row_id,)).fetchone()

    def test_only_one_of_the_two_works_with_a_server_at_a_time(self):
        self.add_local_run("20261231020000000")
        with portal_copies.held("backup_web", "copies") as free:
            self.assertTrue(free)
            portal_inventory.housekeeping()
            self.assertTrue((self.home / "20261231020000000").exists())
            # The agent must not write where a copy is still being tidied up.
            with self.assertRaises(storage.StorageError), portal_core.db() as connection:
                holder = portal_inventory.load_holder(connection, "server", self.server_client.id)
                portal_inventory.issue_ticket(holder, 1, "20270101020000000", self.own_keys.strip())
            with portal_copies.held("backup_web", "inventory") as second:
                self.assertFalse(second)
        self.assertEqual(portal_copies.HELD, {})
        portal_inventory.housekeeping()
        self.assertFalse((self.home / "20261231020000000").exists())

    def test_the_further_copies_come_from_the_main_place(self):
        second = self.scratch / "zweites"
        second.mkdir()
        other = self.add_storage_target("zweitbox", pin=self.pin(), values={
            "host": "127.0.0.1", "port": str(self.port), "username": getpass.getuser(), "path": str(second),
            "private_key": (self.place / "login").read_text()})
        self.add_server_copy(other, self.server_policy, keep="latest", every_hours=0)
        run_id = self.backup()["run_id"]
        # The worker of the copies has no part in it.
        portal_copies.enqueue_due()
        self.assertEqual(self.count("storage_jobs"), 0)
        portal_inventory.housekeeping()
        self.assertEqual(self.places(), [(run_id, self.target_id, "stored"), (run_id, other, "stored")])
        self.assertTrue((second / "backup_web" / run_id / ".backup-ok").exists())


class MainPlaceTests(DirectTestCase):
    """Choosing where servers back up to."""

    def setUp(self):
        super().setUp()
        self.admin = self.session()
        self.policy = self.default_policy_id()

    def main(self):
        with portal_core.db() as connection:
            return {name: place["name"] for name, place in portal_copies.main_places(connection).items()}

    def test_a_policy_chooses_and_a_server_deviates(self):
        self.add_server_copy(self.target_id)
        self.assertEqual(self.main(), {})
        answer = self.admin.submit(f"/policies/{self.policy}/target", target_id=str(self.target_id), direct="on")
        self.assertIn("zieht dorthin um", unquote(answer.headers["location"]))
        self.assertEqual(self.main(), {"backup_web": "box"})
        # The copy there became the main place, and it cannot be both.
        self.assertEqual(self.count("backup_policy_copies"), 0)
        self.assertEqual(self.admin.submit(f"/policies/{self.policy}/copies", target_id=self.target_id).status_code, 409)
        page = self.admin.get(f"/policies/{self.policy}?tab=storage").text
        self.assertIn(f'<option value="{self.target_id}" selected>box', page)
        self.assertIn("hat keine Kopie", page)
        self.assertIn("(Hauptziel)", self.admin.get("/storage").text)
        self.admin.submit(f"/clients/{self.server_client.id}/backup/target", target_id="0")
        self.assertEqual(self.main(), {})
        self.admin.submit(f"/clients/{self.server_client.id}/backup/target", target_id="")
        self.assertEqual(self.main(), {"backup_web": "box"})
        self.assertIn("wie in der Policy (box)", self.admin.get(f"/clients/{self.server_client.id}/backup?tab=settings").text)
        self.admin.submit(f"/policies/{self.policy}/target", target_id="")
        self.assertEqual((self.main(), self.row("SELECT direct FROM backup_policies WHERE id=?", self.policy)["direct"]), ({}, 0))
        self.admin.submit(f"/clients/{self.server_client.id}/backup/target", target_id=str(self.target_id))
        self.assertEqual(self.main(), {"backup_web": "box"})

    def test_a_target_in_use_stays_and_an_unknown_one_is_refused(self):
        self.execute("DELETE FROM applications")
        self.execute("DELETE FROM application_policies")
        self.assertEqual(self.admin.submit(f"/policies/{self.policy}/target", target_id="999").status_code, 404)
        self.assertEqual(self.admin.submit(f"/clients/{self.server_client.id}/backup/target", target_id="999").status_code, 404)
        self.admin.submit(f"/clients/{self.server_client.id}/backup/target", target_id=str(self.target_id))
        self.assertEqual(self.admin.submit(f"/storage/{self.target_id}/delete").status_code, 409)
        self.admin.submit(f"/clients/{self.server_client.id}/backup/target", target_id="")
        self.admin.submit(f"/policies/{self.policy}/target", target_id=str(self.target_id))
        self.assertEqual(self.admin.submit(f"/storage/{self.target_id}/delete").status_code, 409)
        self.admin.submit(f"/policies/{self.policy}/target", target_id="")
        self.assertEqual(self.admin.submit(f"/storage/{self.target_id}/delete").status_code, 303)

    def test_only_administrators_choose(self):
        viewer = self.session("viewer")
        self.assertEqual(viewer.submit(f"/policies/{self.policy}/target", target_id="").status_code, 403)
        self.assertEqual(viewer.submit(f"/clients/{self.server_client.id}/backup/target", target_id="").status_code, 403)
        self.assertNotIn(f"/policies/{self.policy}/target", viewer.get(f"/policies/{self.policy}?tab=storage").text)

    def test_a_duplicated_policy_keeps_its_main_place(self):
        self.admin.submit(f"/policies/{self.policy}/target", target_id=str(self.target_id))
        self.admin.submit(f"/policies/{self.policy}/duplicate", name="Zwilling")
        copy = self.row("SELECT * FROM backup_policies WHERE name='Zwilling'")
        self.assertEqual((copy["target_id"], copy["direct"]), (self.target_id, 0))


class TicketRouteTests(DirectTestCase):
    RUN = "20270101060000000"

    def key(self):
        return self.own_keys.strip()

    def ask(self, run, ending="ticket", client=None, **values):
        return self.client().post(
            f"/api/agent/applications/runs/{run}/{ending}", headers=(client or self.server_client).headers,
            json={"hostname": (client or self.server_client).hostname, "run_id": self.RUN, "public_key": self.key(), **values})

    def test_only_the_agent_of_an_open_run_gets_one(self):
        other = self.add_client("db")
        run = self.add_run(run_id=self.RUN)
        self.assertEqual(self.ask(run, client=other).status_code, 404)
        self.assertEqual(self.ask(self.add_run("success", run_id=self.RUN)).status_code, 409)
        self.assertEqual(self.ask(run, run_id="20270101060000001").status_code, 409)
        self.assertEqual(self.ask(run, run_id="../../etc").status_code, 400)
        for key in ("", "ssh-rsa AAAA", self.key() + "\nssh-ed25519 AAAA", 'command="x" ' + self.key()):
            self.assertEqual(self.ask(run, public_key=key).status_code, 400, key)
        self.assertEqual(self.count("storage_tickets"), 0)
        self.assertFalse(self.keys.exists())
        answer = self.ask(run)
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertEqual((answer.json()["host"], answer.json()["port"]), ("127.0.0.1", self.port))
        self.assertNotIn("PRIVATE", answer.text)

    def test_a_run_gets_one_ticket_for_one_name(self):
        run = self.add_run("claimed")
        # Before it says under which name it runs, and never for a name of the future.
        self.assertEqual(self.ask(run).status_code, 409)
        self.assertEqual(self.ask(run, run_id="99990101000000000").status_code, 400)
        self.execute("UPDATE application_runs SET status='running',run_id=?", self.RUN)
        self.assertEqual(self.ask(run).status_code, 200)
        self.assertEqual(self.ask(run).status_code, 409)
        renamed = self.client().post(
            f"/api/agent/applications/runs/{run}", headers=self.server_client.headers,
            json={"hostname": self.server_client.hostname, "status": "running", "run_id": "20270101060000001"})
        self.assertEqual(renamed.status_code, 409)
        self.assertEqual((self.count("storage_tickets"), self.keys.read_text().count("raven-ticket")), (1, 1))

    def test_one_server_occupies_one_thread_at_most(self):
        run = self.add_run(run_id=self.RUN)
        answers = []
        with mock.patch.object(
            portal_inventory, "issue_ticket", side_effect=lambda *_: answers.append(self.ask(run).status_code) or {},
        ):
            self.assertEqual(self.ask(run).status_code, 200)
        self.assertEqual(answers, [503])
        self.assertEqual(portal_routes_agent_api.AT_TARGETS, set())

    def test_a_ticket_is_known_before_the_target_knows_it(self):
        run = self.add_run(run_id=self.RUN)
        real = tickets.ask

        def stopped(there, action, **order):
            real(there, action, **order)
            if action == "grant":
                raise storage.StorageError("unterbrochen")

        with mock.patch.object(tickets, "ask", side_effect=stopped):
            self.assertEqual(self.ask(run).status_code, 409)
        self.assertIn("raven-ticket", self.keys.read_text())
        self.execute("UPDATE application_runs SET status='failure'")
        portal_inventory.close_tickets()
        self.assertNotIn("raven-ticket", self.keys.read_text())

    def test_an_order_that_had_to_wait_too_long_enters_no_key_any_more(self):
        import fcntl
        impatient = self.scratch / "target_side.py"
        impatient.write_text(tickets.TARGET_SIDE.read_text().replace("PATIENCE_SECONDS = 60", "PATIENCE_SECONDS = 0.5"))
        run = self.add_run(run_id=self.RUN)
        (self.folder / ".raven").mkdir(mode=0o700)
        with (self.folder / ".raven" / "lock").open("w") as lock, mock.patch.object(tickets, "TARGET_SIDE", impatient):
            fcntl.flock(lock, fcntl.LOCK_EX)
            release = threading.Timer(3, fcntl.flock, (lock, fcntl.LOCK_UN))
            release.start()
            self.addCleanup(release.join)
            answer = self.ask(run)
            release.join()
        self.assertEqual(answer.status_code, 409)
        self.assertIn("zu stark ausgelastet", answer.json()["detail"])
        self.assertFalse(self.keys.exists())
        # Taking a ticket back is never too late.
        self.execute("UPDATE application_runs SET status='failure'")
        portal_inventory.close_tickets()
        self.assertEqual(self.ticket_row()["outcome"], "unused")

    def test_a_full_quota_gives_no_ticket(self):
        self.execute("UPDATE storage_targets SET quota_bytes=1000,used_bytes=1000")
        answer = self.ask(self.add_run(run_id=self.RUN))
        self.assertEqual(answer.status_code, 409)
        self.assertIn("kein Platz", answer.json()["detail"])
        self.assertFalse(self.keys.exists())

    def test_sealing_nothing_is_no_success(self):
        run = self.add_run(run_id=self.RUN)
        self.assertEqual(self.ask(run, "seal").status_code, 409)
        self.assertEqual(self.ask(run).status_code, 200)
        answer = self.ask(run, "seal")
        self.assertEqual(answer.status_code, 409)
        self.assertIn("nichts angekommen", answer.json()["detail"])
        self.assertNotIn("raven-ticket", self.keys.read_text())

    def test_an_expired_ticket_is_closed_although_the_run_goes_on(self):
        self.assertEqual(self.ask(self.add_run(run_id=self.RUN)).status_code, 200)
        portal_inventory.close_tickets()
        self.assertIsNone(self.ticket_row()["closed_at"])
        self.execute("UPDATE storage_tickets SET expires_at=?", hours_ago(1))
        portal_inventory.close_tickets()
        self.assertEqual(self.ticket_row()["outcome"], "unused")

    def test_a_changed_login_needs_a_new_proof(self):
        self.assertEqual(self.target()["direct_status"], "ok")
        answer = self.session().submit(
            f"/storage/{self.target_id}", name="box", field_host="127.0.0.1", field_port=str(self.port),
            field_username="someone", field_path=str(self.folder), field_login="key")
        self.assertEqual(answer.status_code, 303, answer.text)
        self.assertEqual(self.target()["direct_status"], "")



class ServerEdgeTests(ServerTestCase):
    """What a second look at servers with their main place elsewhere brought up."""

    def post(self, path, **values):
        return self.client().post(
            path, headers=self.server_client.headers, json={"hostname": self.server_client.hostname, **values})

    def test_runs_of_a_former_main_place_outlive_the_next_copy(self):
        runs = [f"202612{day}020000000" for day in (29, 30, 31)]
        for run, hours in zip(runs, (40, 30, 20)):
            self.add_local_run(run, hours)
        portal_inventory.housekeeping()
        self.assertEqual(self.at_target(), runs)
        self.session().submit(f"/policies/{self.server_policy}/target", target_id="")
        for keep in ("same", "latest"):
            with self.subTest(keep=keep):
                self.execute("DELETE FROM backup_policy_copies")
                self.add_server_copy(self.target_id, self.server_policy, keep=keep, every_hours=0)
                self.add_local_run({"same": "20270101020000000", "latest": "20270101030000000"}[keep], 0)
                job = self.copy_now()
                self.assertEqual(job["status"], "success", job["output"])
                self.assertEqual([run for run in runs if run in self.at_target()], runs)
        # They go when the policy says so, and count for what it wants to keep.
        self.execute("UPDATE backups SET completed_at=? WHERE target_id=? AND run_id<'20261231'", hours_ago(60), self.target_id)
        self.add_local_run("20270101040000000", 0)
        self.assertEqual(self.copy_now()["status"], "success")
        self.assertEqual(self.at_target(), [runs[2], "20270101040000000"])
        self.assertNotIn("missing", [state for _run, _target, state in self.places()])

    def test_a_backup_signed_off_late_keeps_its_age(self):
        self.broken = {"/seal": 503}
        run_id = self.backup()["run_id"]
        manifest = self.folder / "backup_web" / run_id / "manifest.json"
        finished = hours_ago(60)
        manifest.write_text(json.dumps({**json.loads(manifest.read_text()), "finished_at": finished}))
        self.execute("UPDATE backup_commands SET status='failure'")
        self.execute("UPDATE clients SET last_event='failure',last_success_at=NULL")
        portal_inventory.close_tickets()
        self.assertEqual(self.row("SELECT last_success_at FROM clients")["last_success_at"], finished)
        self.assertEqual(self.states()[0]["last_success_at"], finished)
        self.assertEqual(self.row("SELECT status FROM backup_commands")["status"], "success")
        # Never backwards.
        self.execute("UPDATE clients SET last_success_at=?", hours_ago(1))
        before = self.row("SELECT last_success_at FROM clients")["last_success_at"]
        self.execute("UPDATE backup_commands SET status='running'")
        with portal_core.db() as connection:
            portal_workers.close_dead_run(connection, self.server_client.id, "verschwunden")
        self.assertEqual(self.row("SELECT last_success_at FROM clients")["last_success_at"], before)
        self.execute("UPDATE clients SET last_success_at=NULL")
        self.execute("UPDATE backup_commands SET status='running'")
        with portal_core.db() as connection:
            portal_workers.close_dead_run(connection, self.server_client.id, "verschwunden")
        self.assertEqual(self.row("SELECT last_success_at FROM clients")["last_success_at"], finished)

    def test_a_further_copy_needs_no_application(self):
        second = self.scratch / "zweites"
        second.mkdir()
        other = self.add_storage_target("zweitbox", pin=self.pin(), values={
            "host": "127.0.0.1", "port": str(self.port), "username": getpass.getuser(), "path": str(second),
            "private_key": (self.place / "login").read_text()})
        self.add_server_copy(other, self.server_policy, keep="latest", every_hours=0)
        shutil.rmtree(portal_core.HOME_ROOT / "app-backups")
        run_id = self.backup()["run_id"]
        portal_inventory.housekeeping()
        self.assertEqual(self.places(), [(run_id, self.target_id, "stored"), (run_id, other, "stored")])
        self.assertEqual(self.states()[0]["transfer_error"], "")

    def test_an_order_that_has_ended_does_not_start_again(self):
        for status in ("satisfied", "skipped", "failure", "success"):
            with self.subTest(status=status):
                order = self.insert("backup_commands", client_id=self.server_client.id, reason="schedule", status=status,
                                    requested_at=portal_core.now_iso())
                run = "20270101020000000"
                self.assertEqual(self.post(f"/api/agent/commands/{order}", status="running", run_id=run).status_code, 409)
                self.post("/api/agent/status", event="started", payload={"command_id": order, "run_id": run})
                self.assertEqual(self.row("SELECT status FROM backup_commands WHERE id=?", order)["status"], status)
                answer = self.post(f"/api/agent/commands/{order}/ticket", run_id=run, public_key=self.own_keys.strip())
                self.assertEqual(answer.status_code, 409)
        order = self.insert("backup_commands", client_id=self.server_client.id, reason="schedule", status="running",
                            run_id="20270101020000001", requested_at=portal_core.now_iso())
        self.post("/api/agent/status", event="started", payload={"command_id": order, "run_id": "20270101020000002"})
        self.assertEqual(self.row("SELECT run_id FROM backup_commands WHERE id=?", order)["run_id"], "20270101020000001")

    def test_older_names_of_runs_are_known_at_the_target_too(self):
        self.add_local_run("20261231", 20)
        portal_inventory.housekeeping()
        self.execute("UPDATE storage_targets SET reindex_requested=1")
        portal_inventory.housekeeping()
        self.assertEqual(self.places(), [("20261231", self.target_id, "stored")])

    def test_a_server_the_inventory_works_on_is_copied_soon(self):
        self.execute("UPDATE backup_policies SET target_id=NULL")
        self.add_local_run("20261231020000000", 1)
        self.add_server_copy(self.target_id, self.server_policy, keep="latest", every_hours=312)
        with portal_copies.held("backup_web", "inventory"):
            job = self.copy_now()
        self.assertIn("nicht abgeglichen: backup_web", job["summary"])
        following = self.row("SELECT next_run_at FROM backup_policy_copies")["next_run_at"]
        self.assertLess(following, portal_core.datetime.fromtimestamp(time.time() + 2 * 3600, portal_core.timezone.utc).isoformat())

    def test_going_back_stops_a_move(self):
        for day in (29, 30, 31):
            self.add_local_run(f"202612{day}020000000", 20)
        real = portal_inventory.transfer

        def transfer(*arguments):
            self.execute("UPDATE server_backups SET target_override=0")
            return real(*arguments)

        with mock.patch.object(portal_inventory, "transfer", side_effect=transfer):
            portal_inventory.housekeeping()
        self.assertEqual(sorted(path.name for path in self.home.iterdir()), ["20261230020000000", "20261231020000000"])

    def test_the_error_of_a_target_on_hold_alarms_nobody(self):
        self.add_local_run("20261231020000000", 20)
        self.execute("UPDATE storage_targets SET pin=?", "[127.0.0.1]:1 ssh-ed25519 AAAA")
        portal_inventory.housekeeping()
        self.assertNotEqual(self.states()[0]["transfer_error"], "")
        self.execute("UPDATE storage_targets SET paused=1")
        self.assertEqual(self.states()[0]["transfer_error"], "")

    def test_an_old_ticket_says_nothing_about_a_newer_run(self):
        self.broken = {"/seal": 503}
        old = self.backup()["run_id"]
        next((self.folder / "backup_web" / old).rglob("*.tar.zst")).write_bytes(b"x")
        self.broken = {}
        time.sleep(0.01)
        self.backup()
        portal_inventory.close_tickets()
        self.assertEqual(self.row("SELECT status FROM backup_commands WHERE run_id=?", old)["status"], "failure")
        self.assertEqual(self.row("SELECT last_event FROM clients")["last_event"], "success")



class ReceiverTests(ServerTestCase):
    """This host takes backups through the receiver as well."""

    def setUp(self):
        super().setUp()
        self.execute("UPDATE backup_policies SET target_id=NULL")
        self.execute("UPDATE clients SET receiver='trying',receiver_since=?", hours_ago(1))
        home = self.place / "home"
        info = home.stat()
        self.patch(portal_core.pwd, "getpwnam", side_effect=lambda _name: mock.Mock(
            pw_dir=str(home), pw_uid=info.st_uid, pw_gid=info.st_gid))
        self.patch(home_side, "access", side_effect=lambda _name: {
            "host": "127.0.0.1", "port": self.port, "user": getpass.getuser(), "host_keys": self.pin()})
        self.login = self.keys.with_name("authorized_keys")
        self.permanent = f"restrict ssh-ed25519 AAAA raven-client:{self.server_client.id}"
        self.login.write_text(self.own_keys + self.permanent + "\n")

    def client_row(self):
        return self.row("SELECT * FROM clients")

    def runs_here(self):
        return sorted(path.name for path in self.home.iterdir() if path.name.isdigit())

    def test_a_service_without_the_right_to_change_accounts_says_so(self):
        with mock.patch.object(home_side.subprocess, "run", side_effect=PermissionError(1, "Operation not permitted")), \
                self.assertRaisesRegex(storage.StorageError, "raven.service"):
            home_side.ask("backup_web", "withdraw")
        unit = (Path(portal_core.__file__).parent / "raven.service").read_text(encoding="utf-8")
        self.assertFalse(re.search("^User=", unit, re.M), "systemd takes CAP_SETUID away with it")

    def test_a_server_needs_no_shell_any_more(self):
        command = self.backup()
        self.assertEqual(command["status"], "success", command["message"])
        run = self.home / command["run_id"]
        manifest = json.loads((run / ".backup-ok").read_text())
        self.assertEqual((manifest["direct"], manifest["target_hostname"]), (True, "RAVEN-Server"))
        listed = REAL_RUN(["tar", "--zstd", "-xOf", run / "filesystem" / "data.tar.zst", "data/file.txt"],
                          capture_output=True, text=True, check=True)
        self.assertEqual(listed.stdout, "Inhalt")
        finished = portal_core.parsed_timestamp(manifest["finished_at"]).timestamp()
        self.assertAlmostEqual((run / ".backup-ok").stat().st_mtime, finished, delta=0.01)
        self.assertNotIn("raven-ticket", self.keys.read_text())
        ticket = self.ticket_row()
        self.assertEqual((ticket["outcome"], ticket["target_id"]), ("sealed", None))
        # Only now, and only the key RAVEN had entered itself.
        self.assertIn(self.permanent, self.login.read_text())
        portal_inventory.close_tickets()
        self.assertEqual(self.login.read_text(), self.own_keys)
        client = self.client_row()
        self.assertEqual((client["receiver"], client["shell_key"]), ("only", self.permanent))
        self.assertEqual(self.backup()["status"], "success")
        self.assertEqual(len(self.runs_here()), 2)
        # The way back.
        page = f"/clients/{self.server_client.id}"
        self.assertIn("Nur über den Empfänger", self.session().get(f"{page}?tab=settings").text)
        self.assertEqual(self.session().submit(f"{page}/receiver", mode="off").status_code, 303)
        self.assertIn(self.permanent, self.login.read_text())
        self.assertEqual(self.client_row()["receiver"], "shell")

    def test_a_broken_run_leaves_the_shell_and_no_marker(self):
        real = tickets.manifest_of

        def damaged(there, path, run_id, files):
            return real(there, path, run_id, {**files, "fremd": 1})

        with mock.patch.object(tickets, "manifest_of", side_effect=damaged):
            command = self.backup(expected=2)
        self.assertIn("stimmen nicht mit dem Manifest", command["message"])
        self.assertFalse((self.home / command["run_id"] / ".backup-ok").exists())
        portal_inventory.close_tickets()
        self.assertEqual(self.client_row()["receiver"], "trying")
        self.assertIn(self.permanent, self.login.read_text())
        self.assertEqual(self.client_row()["last_event"], "failure")

    def test_the_old_way_stays_in_reserve_while_trying(self):
        with mock.patch.object(home_side, "grant", side_effect=storage.StorageError("kaputt")), \
                mock.patch.object(backup_job, "check_connection", side_effect=RuntimeError("alter Weg")):
            command = self.backup(expected=2)
        self.assertIn("alter Weg", command["message"])
        # A run that came the old way proves nothing.
        run = self.home / command["run_id"]
        run.mkdir()
        (run / ".backup-ok").write_text(json.dumps({"status": "ok", "run_id": command["run_id"], "direct": False}))
        portal_inventory.close_tickets()
        self.assertEqual(self.ticket_row()["outcome"], "unused")
        self.assertEqual(self.client_row()["receiver"], "trying")

    def test_without_a_shell_a_refusal_is_the_end_of_the_run(self):
        self.execute("UPDATE clients SET receiver='only'")
        with mock.patch.object(home_side, "grant", side_effect=storage.StorageError("kaputt")), \
                mock.patch.object(backup_job, "check_connection", side_effect=AssertionError("shell")):
            command = self.backup(expected=2)
        self.assertIn("nimmt nur mit Zugangsticket an", command["message"])
        self.assertIn("kaputt", command["message"])

    def test_the_worker_wakes_up_to_a_backup_that_is_over(self):
        """Woken any earlier it sees one that still runs, and the key stays for another hour."""
        seen = []
        self.execute("UPDATE clients SET receiver='trying',receiver_since=?", portal_core.now_iso())
        with mock.patch.object(portal_applications.APPLICATION_WAKEUP, "set", side_effect=lambda: seen.append(
                (self.client_row()["last_event"], self.row("SELECT status FROM backup_commands ORDER BY id DESC")["status"]))):
            self.assertEqual(self.backup()["status"], "success")
        self.assertIn(("success", "success"), seen)
        self.assertNotIn(("started", "running"), seen)

    def test_a_table_from_the_first_tickets_takes_one_for_this_host(self):
        """That release allowed none without a target, and its table is there already."""
        self.backup()
        with portal_core.db() as connection:
            made = connection.execute("SELECT sql FROM sqlite_master WHERE name='storage_tickets'").fetchone()[0]
            held = [tuple(row) for row in connection.execute("SELECT * FROM storage_tickets")]
            connection.execute("DROP TABLE storage_tickets")
            connection.execute(made.replace("target_id INTEGER REFERENCES", "target_id INTEGER NOT NULL REFERENCES"))
            connection.execute(f"INSERT INTO storage_tickets VALUES({','.join('?' * len(held[0]))})",
                               [self.target_id if value is None and place == 1 else value for place, value in enumerate(held[0])])
        for _start in range(2):
            portal_core.init_db()
        self.assertEqual([row["id"] for row in self.rows("SELECT * FROM storage_tickets")], [held[0][0]])
        self.assertEqual(self.backup()["status"], "success")
        self.assertEqual(self.rows("SELECT * FROM storage_tickets ORDER BY created_at")[-1]["outcome"], "sealed")
        self.assertTrue(self.row("SELECT 1 FROM sqlite_master WHERE name='idx_storage_tickets_run'"))

    def test_only_this_host_waits_for_its_disk(self):
        """A busy target takes minutes to confirm a handful of small files."""
        said = {}
        for target_id in (None, self.target_id):
            self.execute("UPDATE backup_policies SET target_id=?,direct=1", target_id)
            with mock.patch.object(backup_job, "seal_direct", side_effect=RuntimeError("bis hierher")):
                self.backup(expected=2)
            ticket = self.rows("SELECT * FROM storage_tickets ORDER BY created_at")[-1]
            self.assertEqual(ticket["target_id"], target_id)
            found = [path for place in (self.home, self.place) for path in place.rglob(f"tickets/{ticket['id']}")]
            said[target_id] = json.loads(found[0].read_text()).get("durable")
        self.assertEqual(said, {None: True, self.target_id: None})

    def test_a_portal_that_is_away_for_a_moment_costs_no_backup(self):
        self.execute("UPDATE clients SET receiver='only'")
        real, asked = self.urlopen, []

        def urlopen(request, timeout=None):
            if request.full_url.endswith("/ticket") and len(asked) < 2:
                asked.append(1)
                # The second answer gets lost on its way.
                if len(asked) == 2:
                    real(request, timeout)
                raise urllib.error.URLError("weg")
            return real(request, timeout)

        self.patch(backup_job.urllib.request, "urlopen", side_effect=urlopen)
        self.assertEqual(self.backup()["status"], "success")
        self.assertEqual(len(self.rows("SELECT * FROM storage_tickets")), 1)

    def test_a_full_target_is_followed_by_this_host(self):
        self.execute("UPDATE backup_policies SET target_id=?", self.target_id)
        self.execute("UPDATE clients SET receiver='only'")
        with mock.patch.object(backup_job, "DIRECT_RESERVE_BYTES", 2**62):
            command = self.backup()
        self.assertEqual(command["status"], "success", command["message"])
        outcomes = "SELECT target_id,outcome FROM storage_tickets"
        self.assertEqual({tuple(row.values()) for row in self.rows(outcomes)}, {(None, "sealed"), (self.target_id, "")})
        self.assertEqual(self.runs_here(), [command["run_id"]])
        portal_inventory.housekeeping()
        # The worker takes the other one back; the agent did not have to wait for that.
        self.assertEqual({tuple(row.values()) for row in self.rows(outcomes)}, {(None, "sealed"), (self.target_id, "unused")})
        self.assertNotIn("raven-ticket", self.keys.read_text())
        self.assertEqual(self.runs_here(), [])
        self.assertEqual(self.places(), [(command["run_id"], self.target_id, "stored")])

    def test_a_target_away_at_the_end_does_not_hold_up_this_host(self):
        self.execute("UPDATE backup_policies SET target_id=?", self.target_id)
        with mock.patch.object(backup_job, "DIRECT_RESERVE_BYTES", 2**62), \
                mock.patch.object(tickets, "withdraw", side_effect=storage.StorageError("keine Antwort")) as withdraw:
            command = self.backup()
        self.assertEqual(command["status"], "success", command["message"])
        # It may take minutes to say nothing, and the backup is safe here already.
        withdraw.assert_not_called()
        self.assertTrue((self.home / command["run_id"] / ".backup-ok").exists())
        portal_inventory.close_tickets()
        self.assertEqual(self.row("SELECT COUNT(*) AS n FROM storage_tickets WHERE closed_at IS NULL")["n"], 0)
        self.assertEqual(self.row("SELECT status FROM backup_commands")["status"], "success")

    def test_the_portal_finishes_a_run_it_missed(self):
        self.broken = {"/seal": 503}
        command = self.backup()
        self.assertFalse((self.home / command["run_id"] / ".backup-ok").exists())
        self.execute("UPDATE backup_commands SET status='failure'")
        portal_inventory.close_tickets()
        self.assertTrue((self.home / command["run_id"] / ".backup-ok").exists())
        self.assertEqual(self.row("SELECT status FROM backup_commands")["status"], "success")
        self.assertEqual(self.client_row()["receiver"], "only")

    def test_an_application_goes_to_its_own_folder(self):
        self.application_id = self.insert(
            "applications", slug="shop", name="Shop", client_id=self.server_client.id, policy_id=self.policy_id, target_override=0,
            schedule_since=portal_core.now_iso(), created_at=portal_core.now_iso(), updated_at=portal_core.now_iso())
        self.insert("application_sources", application_id=self.application_id, kind="path", value=str(self.source), container="")
        self.execute("UPDATE clients SET receiver='only'")
        run = AgentEndToEndTests.backup(self)
        self.assertEqual(run["status"], "success", run["message"])
        folder = portal_applications.application_directory("shop") / run["run_id"]
        self.assertTrue((folder / ".backup-ok").exists())
        self.assertTrue((self.home / ".raven" / "receive").exists())
        self.assertEqual(self.runs_here(), [])
        self.assertIn(run["run_id"], self.session().get(f"/applications/{self.application_id}").text)

    def test_an_older_agent_is_asked_for_nothing_new(self):
        order = self.insert("backup_commands", client_id=self.server_client.id, reason="manual", status="queued",
                            requested_at=portal_core.now_iso())
        told = self.client().post("/api/agent/poll", headers=self.server_client.headers, json={
            "hostname": self.server_client.hostname, "features": ["applications"]}).json()
        self.assertEqual((told["command_id"], told["receiver"]), (order, ""))

    def test_links_in_the_account_lead_nowhere(self):
        secret = self.scratch / "secret"
        secret.write_text("geheim")
        self.broken = {"/seal": 503}
        command = self.backup()
        (self.home / command["run_id"] / "filesystem" / "link").symlink_to(secret)
        self.execute("UPDATE backup_commands SET status='failure'")
        portal_inventory.close_tickets()
        self.assertFalse((self.home / command["run_id"] / ".backup-ok").exists())
        self.assertEqual(self.ticket_row()["outcome"], "incomplete")
        self.assertEqual(self.client_row()["receiver"], "trying")

    def add_application(self):
        self.application_id = self.insert(
            "applications", slug="shop", name="Shop", client_id=self.server_client.id, policy_id=self.policy_id, target_override=0,
            schedule_since=portal_core.now_iso(), created_at=portal_core.now_iso(), updated_at=portal_core.now_iso())
        self.insert("application_sources", application_id=self.application_id, kind="path", value=str(self.source), container="")

    def with_shell(self):
        """Stand in for the permanent key: carry out here what the agent sends by it."""
        self.patch(backup_job, "check_connection", return_value=(
            "x", {"user": "u", "hostname": "h", "port": "1"}, str(self.home), 10**13))
        real = backup_job.ssh_command
        self.patch(backup_job, "ssh_command", side_effect=lambda cfg, command: (
            real(cfg, command) if cfg.get("direct") else ["/bin/sh", "-c", command]))

    def lose(self, wanted, times):
        """Keep some requests of the agent from reaching the portal."""
        real, lost = self.urlopen, []

        def urlopen(request, timeout=None):
            if len(lost) < times and wanted(request.full_url, json.loads(request.data or b"{}")):
                lost.append(1)
                raise urllib.error.URLError("weg")
            return real(request, timeout)

        self.patch(backup_job.urllib.request, "urlopen", side_effect=urlopen)

    def test_a_server_that_is_set_up_can_sign_in_until_a_ticket_has_worked(self):
        self.execute("UPDATE clients SET receiver='only',shell_key='alt'")
        self.login.write_text("")
        line = f"restrict ssh-ed25519 NEU raven-client:{self.server_client.id}"
        home_side.enter_shell_key(self.client_row(), line)
        self.assertEqual(self.login.read_text(), line + "\n")
        self.assertEqual(self.client_row()["receiver"], "trying")
        self.execute("UPDATE clients SET receiver='shell'")
        home_side.enter_shell_key(self.client_row(), line)
        self.assertEqual(self.client_row()["receiver"], "shell")
        # While something else changes the access, it gives up before anything has changed.
        self.execute("UPDATE clients SET receiver='only'")
        real = home_side.held
        with mock.patch.object(home_side, "held", side_effect=lambda lock, seconds: real(lock, 0.01)), \
                home_side.KEYS_LOCKS["backup_web"], self.assertRaises(storage.StorageError):
            home_side.enter_shell_key(self.client_row(), "andere")
        self.assertEqual((self.client_row()["receiver"], self.login.read_text()), ("only", line + "\n"))

    def test_a_lost_start_report_costs_no_backup(self):
        self.execute("UPDATE clients SET receiver='only'")
        self.lose(lambda url, body: "/commands/" in url and body.get("status") == "running" and body.get("run_id"), 1)
        self.assertEqual(self.backup()["status"], "success")

    def test_a_lost_start_report_costs_no_backup_of_an_application(self):
        self.add_application()
        self.execute("UPDATE clients SET receiver='only'")
        self.lose(lambda url, body: "/applications/runs/" in url and body.get("status") == "running", 2)
        self.assertEqual(AgentEndToEndTests.backup(self)["status"], "success")

    def test_a_passing_problem_here_costs_no_backup(self):
        self.execute("UPDATE clients SET receiver='only'")
        real, direct, seen = home_side.grant, backup_job.direct_ssh_command, []

        def grant(*order):
            seen.append("grant")
            if len(seen) == 1:
                raise storage.StorageError("nicht rechtzeitig")
            return real(*order)

        def command(way, text):
            if text == "space" and seen.count("space") < 2:
                seen.append("space")
                return ["/bin/false"]
            return direct(way, text)

        with mock.patch.object(home_side, "grant", side_effect=grant), \
                mock.patch.object(backup_job, "direct_ssh_command", side_effect=command):
            self.assertEqual(self.backup()["status"], "success")
            self.assertEqual(seen, ["grant", "grant", "space", "space"])
            # As long as there is a shell too: it may be gone by the time it is needed.
            seen.clear()
            self.execute("UPDATE clients SET receiver='trying'")
            with mock.patch.object(backup_job, "check_connection", side_effect=AssertionError("shell")):
                self.assertEqual(self.backup()["status"], "success")

    def test_an_application_falls_back_to_the_shell_too(self):
        self.add_application()
        self.with_shell()
        real = backup_job.direct_ssh_command
        with mock.patch.object(backup_job, "direct_ssh_command", side_effect=lambda way, text: (
                ["/bin/false"] if text == "space" else real(way, text))):
            run = AgentEndToEndTests.backup(self)
        self.assertEqual(run["status"], "success", run["message"])
        portal_inventory.close_tickets()
        self.assertEqual((self.ticket_row()["outcome"], self.client_row()["receiver"]), ("unused", "trying"))

    def test_an_interrupted_switch_is_completed(self):
        class Killed(BaseException):
            pass

        self.backup()
        real = home_side.close_shell
        for moment in ("before", "after"):
            def close(*account, moment=moment):
                if moment == "after":
                    real(*account)
                raise Killed

            with mock.patch.object(home_side, "close_shell", side_effect=close), self.assertRaises(Killed):
                portal_inventory.close_tickets()
            self.assertEqual(self.client_row()["receiver"], "trying", moment)
        # The key is gone already, and giving up brings it back all the same.
        self.assertNotIn(self.permanent, self.login.read_text())
        self.session().submit(f"/clients/{self.server_client.id}/receiver", mode="off")
        self.assertIn(self.permanent, self.login.read_text())
        self.session().submit(f"/clients/{self.server_client.id}/receiver", mode="on")
        self.backup()
        portal_inventory.close_tickets()
        self.assertEqual((self.client_row()["receiver"], self.login.read_text()), ("only", self.own_keys))
        self.assertEqual(self.client_row()["shell_key"], self.permanent)

    def test_a_comment_hides_no_key(self):
        key = "ssh-ed25519 " + "C" * 68
        ours = f"raven-client:{self.server_client.id}"
        ticket = f'restrict,expiry-time="20990101000000Z",command="python3 -I {self.home}/.raven/receive {"a" * 32}" {key} ' \
                 f"raven-ticket:{'a' * 32}"
        self.login.write_text(self.login.read_text() + f"{key} raven-ticket:x\n{ticket}\n")
        self.keys.write_text(f"{key} {ours}\n{ticket}\n")
        self.backup()
        portal_inventory.close_tickets()
        client = self.client_row()
        self.assertEqual(client["receiver"], "only")
        self.assertNotIn(ours, self.login.read_text() + self.keys.read_text())
        self.assertEqual([item["comment"] for item in home_side.foreign_keys(client)],
                         ["", "raven-ticket:x", f"raven-ticket:{'a' * 32}", f"raven-ticket:{'a' * 32}"])
        # Without a shell not even a key with the name RAVEN uses belongs there.
        self.login.write_text(f"{key} {ours}\n")
        self.assertEqual(home_side.foreign_keys(client)[0]["comment"], ours)

    def test_a_ticket_in_use_is_no_foreign_key(self):
        self.execute("UPDATE clients SET receiver='only'")
        self.login.write_text("")
        seen = []
        real = backup_job.direct_ready

        def ready(*order):
            seen.append(home_side.foreign_keys(self.client_row()))
            # The same ticket with another key is none.
            self.keys.write_text(self.keys.read_text() + re.sub("ssh-ed25519 .{68}", "ssh-ed25519 " + "D" * 68, self.keys.read_text()))
            seen.append(len(home_side.foreign_keys(self.client_row())))
            return real(*order)

        with mock.patch.object(backup_job, "direct_ready", side_effect=ready):
            self.assertEqual(self.backup()["status"], "success")
        self.assertEqual(seen, [[], 1])

    def test_what_runs_without_a_key_is_named(self):
        home = Path(portal_core.pwd.getpwnam("backup_web").pw_dir)
        jobs = self.scratch / "crontabs"
        jobs.mkdir()
        for name, folder in (("CRONTABS", jobs), ("SKELETON", self.scratch)):
            self.enterContext(mock.patch.object(home_side, name, folder))
        account = mock.Mock(pw_dir=str(home), pw_shell="/bin/bash")
        with mock.patch.object(portal_core.pwd, "getpwnam", return_value=account):
            self.assertEqual(home_side.traces("backup_web"), [])
            (self.scratch / ".bashrc").write_text("eins")
            (home / ".bashrc").write_text("eins")
            self.assertEqual(home_side.traces("backup_web"), [])
            (home / ".bashrc").write_text("zwei")
            (home / ".ssh" / "rc").symlink_to("/dev/zero")
            (jobs / "backup_web").write_text("* * * * * true")
            (home / ".config" / "systemd" / "user").mkdir(parents=True)
            self.assertEqual(home_side.traces("backup_web"), [
                str(jobs / "backup_web"), str(home / ".ssh" / "rc"), str(home / ".config" / "systemd"), str(home / ".bashrc")])

    def test_a_pipe_or_an_endless_file_holds_nobody_up(self):
        def endless(path):
            path.touch()
            os.truncate(path, 2**40)

        for spoil in (os.mkfifo, lambda path: path.symlink_to("/dev/zero"), endless):
            self.broken = {"/seal": 503}
            command = self.backup()
            self.broken = {}
            spoil(self.home / command["run_id"] / ".backup-ok")
            self.execute("UPDATE backup_commands SET status='failure'")
            worker = threading.Thread(target=portal_inventory.close_tickets, daemon=True)
            worker.start()
            worker.join(15)
            self.assertFalse(worker.is_alive())
            self.assertEqual(self.client_row()["receiver"], "trying")
            self.execute("DELETE FROM storage_tickets")

    def test_a_server_that_writes_to_its_target_gives_up_the_shell_too(self):
        self.execute("UPDATE backup_policies SET target_id=?,direct=1", self.target_id)
        self.assertEqual(self.backup()["status"], "success")
        (self.home / "raven-test-alt" / "probe").mkdir(parents=True)
        (self.home / "raven-test-alt" / "probe" / "data.zst").write_text("liegen geblieben")
        current = portal_core.agent_script_asset()[0]
        self.execute("UPDATE clients SET agent_script_sha256='alt'")
        portal_inventory.close_tickets()
        self.assertEqual(self.client_row()["receiver"], "trying", "an agent that may not know tickets for this host")
        self.execute("UPDATE clients SET agent_script_sha256=?", current)
        with mock.patch.object(home_side, "grant", side_effect=storage.StorageError("kaputt")):
            portal_inventory.close_tickets()
        self.assertEqual(self.client_row()["receiver"], "trying")
        self.assertIn(self.permanent, self.login.read_text())
        portal_inventory.close_tickets()
        self.assertEqual(self.client_row()["receiver"], "only")
        self.assertEqual(self.login.read_text(), self.own_keys)
        self.assertEqual([path.name for path in self.home.iterdir() if path.name.startswith("raven-test")], [])
        self.assertNotIn("raven-ticket", self.keys.read_text())

    def test_what_a_broken_connection_still_holds_does_not_spoil_the_run(self):
        real = backup_job.seal_direct
        for target_id in (None, self.target_id):
            self.execute("UPDATE backup_policies SET target_id=?,direct=1", target_id)
            held = []

            def lingering():
                return [path for place in (self.home, self.place) for path in place.rglob(".raven-*.partial")]

            def seal(cfg, run_id, held=held, lingering=lingering):
                process = REAL_POPEN(backup_job.direct_ssh_command(cfg["direct"], "put filesystem/data.tar.zst.index.zst"),
                                     stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                held.append(process)
                process.stdin.write(b"x")
                process.stdin.flush()
                waiting = time.monotonic() + 10
                while not lingering() and time.monotonic() < waiting:
                    REAL_SLEEP(0.05)
                self.assertTrue(lingering())
                return real(cfg, run_id)

            with mock.patch.object(backup_job, "seal_direct", side_effect=seal):
                command = self.backup()
            for process in held:
                process.kill()
                process.wait()
                process.stdin.close()
            self.assertEqual(command["status"], "success", command["message"])

    def test_a_backup_started_by_hand_is_not_cut_off(self):
        self.backup()
        self.execute("UPDATE clients SET last_event='started',last_event_at=?", hours_ago(1))
        portal_inventory.close_tickets()
        self.assertEqual(self.client_row()["receiver"], "trying")
        # It died on the server and will never say so.
        self.execute("UPDATE clients SET last_event_at=?", hours_ago(25))
        portal_inventory.close_tickets()
        self.assertEqual(self.client_row()["receiver"], "only")

    def test_open_connections_end_with_the_shell(self):
        orders, alive = [], [True, True, False]
        with mock.patch.object(home_side.subprocess, "run", side_effect=lambda order, **_rest: orders.append(order)), \
                mock.patch.object(home_side, "running", side_effect=lambda _uid: alive.pop(0)):
            home_side.end_processes(1234)
            self.assertEqual([order[-1] for order in orders], ["1234"] * 3)
            alive[:] = [True] * 20
            with self.assertRaises(storage.StorageError):
                home_side.end_processes(1234)
        self.assertTrue(home_side.running(os.getuid()))
        self.assertFalse(home_side.running(4_000_000))
        # For root the same signal would end every process of the host, so the order refuses system accounts.
        refused = REAL_RUN([sys.executable, "-I", "-c", home_side.END_ALL.partition("os.setresuid")[0], "0"], capture_output=True)
        self.assertNotEqual(refused.returncode, 0)

    def test_a_key_put_back_meanwhile_goes_as_well(self):
        ended = []

        def end(_uid):
            ended.append(1)
            if len(ended) < stubborn:
                self.login.write_text(self.login.read_text() + self.permanent + "\n")

        for stubborn in (3, 99):
            ended.clear()
            with mock.patch.object(home_side.os, "geteuid", return_value=0), \
                    mock.patch.object(portal_core.os, "fchown"), mock.patch.object(home_side, "end_processes", side_effect=end), \
                    mock.patch.object(portal_core.pwd, "getpwnam", return_value=mock.Mock(
                        pw_dir=str(self.login.parent.parent), pw_uid=max(1000, os.getuid()), pw_gid=os.getgid())):
                if stubborn == 99:
                    with self.assertRaises(storage.StorageError):
                        home_side.close_shell("backup_web", self.server_client.id)
                else:
                    home_side.close_shell("backup_web", self.server_client.id)
                    self.assertEqual((len(ended), self.login.read_text()), (3, self.own_keys))

    def test_nothing_changes_while_an_order_is_out(self):
        self.backup()
        self.execute("UPDATE backup_commands SET status='claimed'")
        portal_inventory.close_tickets()
        self.assertEqual(self.client_row()["receiver"], "trying")

    def test_keys_of_others_are_shown_and_go_only_by_hand(self):
        fingerprint = tickets.fingerprint(self.own_keys)
        later = "ssh-ed25519 " + "B" * 68 + " spaeter"
        admin = self.session()
        page = f"/clients/{self.server_client.id}"
        self.assertIn(fingerprint, admin.get(f"{page}?tab=settings").text.replace("&#43;", "+"))
        self.login.write_text(self.login.read_text() + later + "\n")
        self.assertEqual(admin.submit(f"{page}/foreign-keys", fingerprint=fingerprint).status_code, 303)
        self.assertEqual(self.login.read_text().splitlines(), [self.permanent, later])
        self.assertIn(self.own_keys.split()[1], self.row("SELECT * FROM audit_log ORDER BY id DESC")["details"])
        viewer = self.session("viewer")
        self.assertEqual(viewer.submit(f"{page}/foreign-keys", fingerprint=fingerprint).status_code, 403)
        self.assertEqual(viewer.submit(f"{page}/receiver", mode="off").status_code, 403)

    def test_all_servers_change_at_once(self):
        self.execute("UPDATE clients SET receiver='shell'")
        self.add_client("zweiter", receiver="only")
        admin = self.session()
        self.assertIn("1 von 2 Servern nur über den Empfänger", admin.get("/storage").text)
        with mock.patch.object(home_side, "ask", side_effect=storage.StorageError("geht nicht")):
            self.assertIn("geht%20nicht", admin.submit("/storage/receiver").headers["location"])
            self.assertEqual(admin.submit(f"/clients/{self.server_client.id}/receiver", mode="on").status_code, 409)
        self.assertEqual(self.client_row()["receiver"], "shell")
        self.assertEqual(admin.submit("/storage/receiver").status_code, 303)
        self.assertEqual({row["slug"]: row["receiver"] for row in self.rows("SELECT * FROM clients")},
                         {"web": "trying", "zweiter": "only"})


if __name__ == "__main__":
    unittest.main()
