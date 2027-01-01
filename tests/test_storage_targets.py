"""The central storage targets: what was taken over from the mirrors and who may use which target for what."""

from __future__ import annotations

import json
import unittest
from contextlib import closing

from portal_harness import PortalTestCase, hours_ahead, portal_core as core, portal_workers as workers

import storage_adapters


class AdoptionTests(PortalTestCase):
    """A mirror of a former release held its connection itself."""

    def former_mirror(self, name="Zweitkopie", **columns):
        return self.insert("mirror_targets", **{
            "name": name, "host": "box.raven.test", "ssh_port": 2222, "username": "mirror", "remote_path": "/srv/raven",
            "private_key_ciphertext": core.encrypt_deployment_token("KEY\n"), "host_key": "[box.raven.test]:2222 ssh-ed25519 A",
            "rsync_options": "-a --delete --stats --bwlimit=8M", "quota_bytes": 900, "used_bytes": 100,
            "used_checked_at": "2026-12-31", "total_bytes": 5000, "free_bytes": 4000, "space_checked_at": "2026-12-31",
            "next_run_at": hours_ahead(5), "last_status": "success",
            "created_at": core.now_iso(), "updated_at": core.now_iso(), **columns,
        })

    def test_everything_about_the_place_moves_to_a_target(self):
        mirror = self.former_mirror()
        before = self.row("SELECT * FROM mirror_targets")
        core.init_db()
        target = self.row("SELECT * FROM storage_targets")
        self.assertEqual(storage_adapters.target_values(target), {
            "host": "box.raven.test", "port": "2222", "username": "mirror", "path": "/srv/raven", "login": "key",
            "private_key": "KEY\n",
        })
        self.assertEqual(
            [target[column] for column in ("name", "pin", "bandwidth_mbytes", "quota_bytes", "used_bytes", "free_bytes")],
            ["Zweitkopie", "[box.raven.test]:2222 ssh-ed25519 A", 8, 900, 100, 4000])
        self.assertEqual(self.row("SELECT * FROM mirror_targets"), {**before, "storage_target_id": target["id"]})
        record = self.mirror_target(mirror)
        self.assertEqual((record["host"], record["ssh_port"], record["remote_path"], record["obstacle"]),
                         ("box.raven.test", 2222, "/srv/raven", ""))

    def test_a_second_start_changes_nothing(self):
        self.former_mirror()
        core.init_db()
        before = self.rows("SELECT * FROM storage_targets")
        core.init_db()
        self.assertEqual(self.rows("SELECT * FROM storage_targets"), before)

    def test_a_known_address_is_not_entered_twice(self):
        known = self.add_storage_target("Box", values={"host": "box.raven.test", "port": "2222"})
        self.former_mirror()
        core.init_db()
        self.assertEqual(self.row("SELECT storage_target_id FROM mirror_targets")["storage_target_id"], known)
        self.assertEqual(self.count("storage_targets"), 1)

    def test_a_name_that_is_taken_gets_an_addition(self):
        self.add_storage_target("Zweitkopie")
        self.former_mirror()
        core.init_db()
        self.assertEqual(self.row("SELECT name FROM storage_targets ORDER BY id DESC")["name"], "Zweitkopie (Spiegel)")

    def test_an_unreadable_key_does_not_stop_the_start(self):
        mirror = self.former_mirror(private_key_ciphertext="kaputt")
        core.init_db()
        self.assertIn("kein privater Schlüssel", self.mirror_target(mirror)["obstacle"])


class MirrorTargetTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")

    FORM = {"name": "Zweite Kopie", "strategy": "latest", "rsync_options": "-a --stats", "interval_value": 1,
            "interval_unit": "days", "retention_days": 0, "enabled": "on"}

    def test_a_mirror_is_set_up_with_a_target_from_the_list(self):
        target = self.add_storage_target("Box")
        self.assertIn(">Box</option>", self.admin.get("/mirrors").text)
        response = self.admin.submit("/mirrors", storage_target_id=target, **self.FORM)
        self.assertEqual(response.status_code, 303, response.text)
        mirror = self.row("SELECT * FROM mirror_targets")
        self.assertEqual((mirror["storage_target_id"], mirror["interval_hours"]), (target, 24))
        self.assertEqual(self.admin.submit("/mirrors", storage_target_id=target, **{**self.FORM, "name": "Noch eine"}).status_code, 409)

    def test_what_cannot_hold_a_mirror_is_not_offered(self):
        for name, values, columns in (
            ("Passwort", {"login": "password", "password": "x"}, {}), ("Relativ", {"path": "raven"}, {}),
            ("Ungeprüft", {}, {"pin": ""}), ("Objekte", {}, {"adapter": "s3"}),
        ):
            with self.subTest(name):
                target = self.add_storage_target(name, values=values, **columns)
                self.assertNotIn(f">{name}</option>", self.admin.get("/mirrors").text)
                self.assertEqual(self.admin.submit("/mirrors", storage_target_id=target, **self.FORM).status_code, 409)

    def test_a_target_changed_behind_a_mirror_fails_with_a_sentence(self):
        mirror = self.add_mirror_target(last_status="success", next_run_at=None)
        self.execute("UPDATE storage_targets SET pin=''")
        workers.enqueue_due_mirrors()
        workers.execute_mirror_run(workers.claim_mirror_run())
        run = self.row("SELECT * FROM mirror_runs")
        self.assertEqual(run["status"], "failure")
        self.assertEqual(run["summary"], "Für das Speicherziel ist noch kein Hostschlüssel hinterlegt; Replikation nicht gestartet")
        self.assertIn("noch kein Hostschlüssel", self.admin.get(f"/mirrors/{mirror}").text)

    def test_one_that_was_never_finished_stays_quiet(self):
        self.add_mirror_target(pin="", next_run_at=None)
        workers.enqueue_due_mirrors()
        self.assertEqual(self.count("mirror_runs"), 0)

    def test_the_key_never_reaches_a_page(self):
        mirror = self.add_mirror_target(values={"private_key": "GEHEIM\n"})
        for path in ("/mirrors", f"/mirrors/{mirror}", f"/mirrors/{mirror}?tab=settings"):
            self.assertNotIn("GEHEIM", self.admin.get(path).text)


if __name__ == "__main__":
    unittest.main()
