"""The central storage targets: what was taken over from the former mirrors, and the copies of the servers."""

from __future__ import annotations

import json
import re
import unittest
from contextlib import closing
from datetime import datetime, timedelta

from portal_harness import PortalTestCase, hours_ago, hours_ahead, portal_copies as copies, portal_core as core

import storage_adapters


FORMER_TABLES = """
CREATE TABLE mirror_targets (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, host TEXT NOT NULL, ssh_port INTEGER NOT NULL DEFAULT 22,
  username TEXT NOT NULL, remote_path TEXT NOT NULL, private_key_ciphertext TEXT NOT NULL DEFAULT '',
  host_key TEXT NOT NULL DEFAULT '', rsync_options TEXT NOT NULL DEFAULT '-a --delete --stats',
  strategy TEXT NOT NULL DEFAULT 'latest', interval_hours INTEGER NOT NULL DEFAULT 24,
  retention_days INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1, next_run_at TEXT,
  last_status TEXT, last_run_at TEXT, last_message TEXT, total_bytes INTEGER, free_bytes INTEGER, space_checked_at TEXT,
  quota_bytes INTEGER, used_bytes INTEGER, used_checked_at TEXT, updated_by INTEGER REFERENCES users(id),
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE mirror_runs (
  id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL REFERENCES mirror_targets(id) ON DELETE CASCADE,
  mode TEXT NOT NULL, status TEXT NOT NULL, requested_by INTEGER REFERENCES users(id), requested_at TEXT NOT NULL,
  started_at TEXT, finished_at TEXT, exit_code INTEGER, transferred_bytes INTEGER, summary TEXT, output TEXT);
"""


class AdoptionTests(PortalTestCase):
    """What a former release called a mirror becomes a copy in every policy of the servers."""

    def setUp(self):
        super().setUp()
        with closing(core.db()) as connection:
            connection.executescript(FORMER_TABLES)

    def former_mirror(self, name="Zweitkopie", **columns):
        return self.insert("mirror_targets", **{
            "name": name, "host": "box.raven.test", "ssh_port": 2222, "username": "mirror", "remote_path": "/srv/raven",
            "private_key_ciphertext": core.encrypt_deployment_token("KEY\n"), "host_key": "[box.raven.test]:2222 ssh-ed25519 A",
            "rsync_options": "-a --delete --stats --bwlimit=8M", "quota_bytes": 900, "used_bytes": 100,
            "used_checked_at": "2026-12-31", "total_bytes": 5000, "free_bytes": 4000, "space_checked_at": "2026-12-31",
            "next_run_at": "2027-01-12T17:00:00+00:00", "interval_hours": 312, "last_status": "success",
            "last_run_at": "2026-12-30T20:00:00+00:00", "last_message": "fertig",
            "created_at": core.now_iso(), "updated_at": core.now_iso(), **columns,
        })

    def former_run(self, mirror, status="success", **columns):
        return self.insert("mirror_runs", **{
            "target_id": mirror, "mode": "scheduled", "status": status, "requested_at": "2026-12-30T17:00:00+00:00", **columns})

    def test_everything_about_the_place_moves_to_a_target(self):
        self.former_mirror()
        core.init_db()
        target = self.row("SELECT * FROM storage_targets")
        self.assertEqual(storage_adapters.target_values(target), {
            "host": "box.raven.test", "port": "2222", "username": "mirror", "path": "/srv/raven", "login": "key",
            "private_key": "KEY\n",
        })
        self.assertEqual(
            [target[column] for column in (
                "name", "pin", "bandwidth_mbytes", "quota_bytes", "used_bytes", "free_bytes", "paused")],
            ["Zweitkopie", "[box.raven.test]:2222 ssh-ed25519 A", 8, 900, 100, 4000, 0])
        self.assertEqual(copies.obstacle(target), "")

    def test_every_policy_gets_the_copy_with_its_schedule(self):
        other = self.add_policy("Zweite")
        mirror = self.former_mirror()
        self.former_run(mirror, finished_at="2026-12-17T20:00:00+00:00")
        self.former_run(mirror, finished_at="2026-12-30T20:00:00+00:00")
        core.init_db()
        found = self.rows("SELECT * FROM backup_policy_copies ORDER BY policy_id")
        self.assertEqual([row["policy_id"] for row in found], sorted([self.default_policy_id(), other]))
        for row in found:
            self.assertEqual(
                [row[column] for column in ("every_hours", "keep", "next_run_at", "last_status", "last_run_at",
                                            "last_success_at", "last_message")],
                [312, "latest", "2027-01-12T17:00:00+00:00", "success", "2026-12-30T20:00:00+00:00",
                 "2026-12-30T20:00:00+00:00", "fertig"])
        # Nothing is due earlier than it was.
        for slug, policy in (("web", None), ("db", other)):
            self.add_client(slug, **({"policy_id": policy} if policy else {}))
        self.execute("UPDATE backup_policy_copies SET next_run_at=?", hours_ahead(5))
        copies.enqueue_due()
        self.assertEqual(self.count("storage_jobs", "status='queued'"), 0)

    def test_what_a_mirror_kept_stays_kept(self):
        for number, (columns, keep, days) in enumerate((
            ({"strategy": "latest"}, "latest", 30), ({"strategy": "full"}, "same", 30),
            ({"strategy": "full", "retention_days": 90}, "days", 90),
            ({"strategy": "full", "rsync_options": "-a --delete '--filter=P /backup_*/[0-9]*/'"}, "days", 3650),
            # Without the option it never deleted anything.
            ({"strategy": "full", "rsync_options": "-a --stats"}, "days", 3650),
            ({"strategy": "full", "rsync_options": "-a --delete-after --stats"}, "same", 30),
        )):
            self.former_mirror(f"box{number}", host=f"box{number}.raven.test", **columns)
            columns.update(expected=(keep, days))
        core.init_db()
        found = self.rows("SELECT c.* FROM backup_policy_copies c ORDER BY target_id")
        self.assertEqual([(row["keep"], row["keep_days"]) for row in found],
                         [("latest", 30), ("same", 30), ("days", 90), ("days", 3650), ("days", 3650), ("same", 30)])

    def test_the_history_keeps_its_numbers(self):
        mirror = self.former_mirror()
        done = self.former_run(mirror, output="Ausgabe", transferred_bytes=7, summary="fertig")
        cut = self.former_run(mirror, "running")
        core.init_db()
        target = self.row("SELECT id FROM storage_targets")["id"]
        self.assertEqual(
            [(row["id"], row["target_id"], row["status"], row["output"]) for row in self.rows("SELECT * FROM storage_jobs ORDER BY id")],
            [(done, target, "success", "Ausgabe"), (cut, target, "interrupted", None)])
        admin = self.session("admin")
        self.assertEqual(admin.get(f"/mirrors/runs/{done}").headers["location"], f"/storage/jobs/{done}")
        for former in ("/mirrors", f"/mirrors/{mirror}"):
            self.assertEqual(admin.get(former).headers["location"], "/storage")

    def test_a_second_start_changes_nothing(self):
        self.former_mirror()
        core.init_db()
        tables = ("storage_targets", "backup_policy_copies", "storage_jobs", "backups")
        before = [self.rows(f"SELECT * FROM {table}") for table in tables]
        core.init_db()
        self.assertEqual([self.rows(f"SELECT * FROM {table}") for table in tables], before)

    def test_a_mirror_that_was_held_holds_its_target(self):
        self.former_mirror(enabled=0)
        core.init_db()
        self.assertEqual(self.row("SELECT paused FROM storage_targets")["paused"], 1)
        self.assertEqual(self.count("backup_policy_copies"), 1)

    def test_a_known_address_is_not_entered_twice(self):
        known = self.add_storage_target("Box", values={"host": "box.raven.test", "port": "2222"})
        self.former_mirror()
        core.init_db()
        self.assertEqual(self.row("SELECT target_id FROM backup_policy_copies")["target_id"], known)
        target = self.row("SELECT * FROM storage_targets")
        # What the box bears at most does not get lost on the way.
        self.assertEqual((target["id"], target["bandwidth_mbytes"], target["quota_bytes"]), (known, 8, 900))

    def test_a_held_mirror_does_not_hold_another_one_at_the_same_place(self):
        self.former_mirror("Alt", enabled=0)
        self.former_mirror("Neu")
        core.init_db()
        self.assertEqual(self.row("SELECT paused FROM storage_targets")["paused"], 0)
        self.assertEqual(self.count("backup_policy_copies"), 1)

    def test_a_name_that_is_taken_gets_an_addition(self):
        self.add_storage_target("Zweitkopie")
        self.former_mirror()
        core.init_db()
        self.assertEqual(self.row("SELECT name FROM storage_targets ORDER BY id DESC")["name"], "Zweitkopie (Spiegel)")

    def test_an_unreadable_key_does_not_stop_the_start(self):
        self.former_mirror(private_key_ciphertext="kaputt")
        core.init_db()
        self.assertIn("kein privater Schlüssel", copies.obstacle(self.row("SELECT * FROM storage_targets")))

    def test_the_inventory_of_the_applications_becomes_the_common_one(self):
        self.insert("backups", slug="shop", run_id="20261231060000000", state="stored", first_seen_at="x", seen_at="x")
        with closing(core.db()) as connection, connection:
            connection.execute("DROP INDEX idx_backups_place")
            connection.execute("ALTER TABLE backups DROP COLUMN kind")
            connection.execute("ALTER TABLE backups RENAME TO application_backups")
            connection.execute("CREATE UNIQUE INDEX idx_application_backups_place ON application_backups(slug,run_id,COALESCE(target_id,0))")
        for interrupted in (False, True):
            if interrupted:
                with closing(core.db()) as connection, connection:
                    connection.execute("DROP INDEX idx_backups_place")
                    connection.execute("ALTER TABLE backups RENAME TO application_backups")
            core.init_db()
            core.init_db()
        row = self.row("SELECT * FROM backups")
        self.assertEqual((row["kind"], row["slug"], row["state"]), ("application", "shop", "stored"))


class ServerCopyTests(PortalTestCase):
    """The storage tab of a policy of the servers, and what can be done at the target."""

    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")
        self.add_client("web")
        self.policy = self.default_policy_id()
        self.page = f"/policies/{self.policy}?tab=storage"

    def copies_form(self):
        """Return the page without the choice of the main place, which takes any target."""
        return re.sub(r"<label>Hauptziel<select.*?</select>", "", self.admin.get(self.page).text, flags=re.S)

    def test_a_copy_is_set_up_with_a_target_from_the_list(self):
        target = self.add_storage_target("Box")
        text = self.copies_form()
        self.assertIn(">Box</option>", text)
        self.assertIn("hat keine Kopie", text)
        form = {"target_id": target, "every_value": 13, "every_unit": "days", "keep": "latest"}
        response = self.admin.submit(f"/policies/{self.policy}/copies", **form)
        self.assertEqual(response.status_code, 303, response.text)
        self.assertTrue(response.headers["location"].startswith(f"{self.page}&message="))
        copy = self.row("SELECT * FROM backup_policy_copies")
        self.assertEqual((copy["target_id"], copy["every_hours"], copy["keep"], copy["next_run_at"]), (target, 312, "latest", None))
        self.assertEqual(self.admin.submit(f"/policies/{self.policy}/copies", **form).status_code, 409)
        text = self.copies_form()
        self.assertNotIn(">Box</option>", text)
        self.assertNotIn("hat keine Kopie", text)
        self.assertIn("Kopien auf Box", self.admin.get(f"/policies/{self.policy}").text)

    def test_impossible_values_are_refused(self):
        target = self.add_storage_target()
        for wrong in ({"keep": "some"}, {"keep_days": 0}, {"keep_minimum": 0}, {"every_unit": "days", "every_value": 31},
                      {"every_unit": "hours", "every_value": 0}, {"every_unit": "weeks"}):
            with self.subTest(wrong):
                self.assertEqual(self.admin.submit(f"/policies/{self.policy}/copies", target_id=target, **wrong).status_code, 400)
        self.assertEqual(self.admin.submit(f"/policies/{self.policy}/copies", target_id=999).status_code, 404)
        self.assertEqual(self.count("backup_policy_copies"), 0)

    def test_a_new_rhythm_counts_from_the_last_copy(self):
        target = self.add_storage_target()
        last = hours_ago(30)
        self.add_server_copy(target, every_hours=312, next_run_at=hours_ahead(282), last_success_at=last)
        address = f"/policies/{self.policy}/copies/{target}"
        self.assertEqual(self.admin.submit(address, every_value=2, every_unit="days", keep="same").status_code, 303)
        copy = self.row("SELECT * FROM backup_policy_copies")
        self.assertEqual(datetime.fromisoformat(copy["next_run_at"]), datetime.fromisoformat(last) + timedelta(hours=48))
        self.admin.submit(address, every_value=2, every_unit="days", keep="latest")
        self.assertEqual(self.row("SELECT * FROM backup_policy_copies"), {**copy, "keep": "latest"})

    def test_what_cannot_hold_a_copy_is_not_offered(self):
        for name, values, columns in (
            ("Passwort", {"login": "password", "password": "x"}, {}), ("Relativ", {"path": "raven"}, {}),
            ("Ungeprüft", {}, {"pin": ""}), ("Objekte", {}, {"adapter": "s3"}),
        ):
            with self.subTest(name):
                target = self.add_storage_target(name, values=values, **columns)
                self.assertNotIn(f">{name}</option>", self.copies_form())
                self.assertEqual(self.admin.submit(f"/policies/{self.policy}/copies", target_id=target).status_code, 409)

    def test_a_duplicated_policy_takes_its_copies_along(self):
        self.add_server_copy(self.add_storage_target(), every_hours=72, next_run_at=hours_ahead(9))
        self.admin.submit(f"/policies/{self.policy}/duplicate", name="Zwilling")
        found = self.rows("SELECT target_id,every_hours,keep,next_run_at FROM backup_policy_copies")
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0], found[1])

    def test_everything_is_copied_now_on_request(self):
        target = self.add_storage_target()
        self.assertEqual(self.admin.submit(f"/storage/{target}/copy").status_code, 409)
        copy = self.add_server_copy(target, next_run_at=hours_ahead(99))
        response = self.admin.submit(f"/storage/{target}/copy")
        job = self.row("SELECT * FROM storage_jobs")
        self.assertEqual((job["mode"], json.loads(job["copy_ids"])), ("manual", [copy]))
        self.assertIn(f"/storage/jobs/{job['id']}", response.headers["location"])
        self.admin.submit(f"/storage/{target}/copy")
        self.assertEqual(self.count("storage_jobs"), 1)

    def test_a_target_is_held_and_released_and_all_at_once(self):
        first, second = self.add_storage_target("box1"), self.add_storage_target("box2")
        self.add_server_copy(first)
        for path, form, held in (
            (f"/storage/{first}/pause", 1, [1, 0]), ("/storage/pause", 1, [1, 1]),
            (f"/storage/{second}/pause", 0, [1, 0]), ("/storage/pause", 0, [0, 0]),
        ):
            self.assertEqual(self.admin.submit(path, paused=form).status_code, 303)
            self.assertEqual([row["paused"] for row in self.rows("SELECT paused FROM storage_targets ORDER BY id")], held)
        self.admin.submit(f"/storage/{first}/pause", paused=1)
        self.assertEqual(self.admin.submit(f"/storage/{first}/copy").status_code, 409)
        self.assertIn("Angehalten", self.admin.get("/storage").text)

    def test_only_what_is_not_copied_any_more_can_be_deleted(self):
        target = self.add_storage_target()
        self.add_server_copy(target)
        for slug in ("backup_web", "backup_gone"):
            self.insert("backups", kind="server", slug=slug, run_id="20261231020000000", target_id=target, state="stored",
                        first_seen_at="x", seen_at="x")
        page = self.admin.get(f"/storage/{target}").text
        self.assertIn(f'action="/storage/{target}/accounts/backup_gone/delete"', page)
        self.assertNotIn(f'action="/storage/{target}/accounts/backup_web/delete"', page)
        self.assertEqual(self.admin.submit(f"/storage/{target}/accounts/backup_web/delete").status_code, 409)
        self.assertEqual(self.admin.submit(f"/storage/{target}/accounts/backup_none/delete").status_code, 404)
        self.assertEqual(self.admin.submit(f"/storage/{target}/accounts/backup_gone/delete").status_code, 303)
        job = self.row("SELECT * FROM storage_jobs")
        self.assertEqual((job["kind"], job["account"], job["status"]), ("remove", "backup_gone", "queued"))

    def test_the_key_never_reaches_a_page(self):
        target = self.add_storage_target(values={"private_key": "GEHEIM\n"})
        self.add_server_copy(target)
        for path in (self.page, "/storage", f"/storage/{target}", f"/storage/{target}?tab=settings"):
            self.assertNotIn("GEHEIM", self.admin.get(path).text)


class StoragePageTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")

    def test_the_page_names_every_place_and_who_uses_it(self):
        self.add_client("web")
        target = self.add_storage_target("Zweitkopie", quota_bytes=1000 * 1024**3, used_bytes=250 * 1024**3)
        self.add_server_copy(target, last_status="success")
        self.add_storage_target("Frei", pin="")
        page = self.admin.get("/storage").text
        self.assertLess(page.index("RAVEN-Server"), page.index(">Frei</a>"))
        for text in ("1 Server", f'<a href="/policies/{self.default_policy_id()}?tab=storage">', "mirror@mirror.raven.test:/srv/raven",
                     "250.00 GB von 1000.00 GB", "Erreichbar", "Hostschlüssel fehlt", "noch niemandem",
                     '<a href="/storage" class="active" aria-current="page">'):
            with self.subTest(text):
                self.assertIn(text, page)

    def test_a_target_a_policy_copies_to_stays(self):
        target, policy = self.add_storage_target(), self.default_policy_id()
        self.add_server_copy(target)
        self.assertIn(f'href="/policies/{policy}?tab=storage"', self.admin.get(f"/storage/{target}").text)
        self.assertEqual(self.admin.submit(f"/storage/{target}/delete").status_code, 409)
        self.assertEqual(self.admin.submit(f"/policies/{policy}/copies/{target}/delete").status_code, 303)
        self.assertEqual(self.admin.submit(f"/storage/{target}/delete").status_code, 303)
        self.assertEqual(self.count("storage_targets"), 0)

    def test_a_changed_address_voids_what_was_known(self):
        target = self.add_storage_target(used_bytes=5, total_bytes=10, free_bytes=5)
        self.add_server_copy(target)
        form = {"name": "box1", "field_host": "neu.raven.test", "field_port": "22", "field_username": "mirror",
                "field_path": "/srv/raven", "field_login": "key", "quota_gb": "900"}
        key = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"
        response = self.admin.submit(f"/storage/{target}", field_private_key=key, **form)
        self.assertEqual(response.status_code, 303, response.text)
        record = self.row("SELECT * FROM storage_targets")
        values = storage_adapters.target_values(record)
        self.assertEqual((values["host"], values["private_key"], record["quota_bytes"], record["used_bytes"]),
                         ("neu.raven.test", key, 900 * 1024**3, None))
        self.assertIn("Hostschlüssel", copies.obstacle(record))

    def test_former_addresses_lead_to_the_new_ones(self):
        target = self.add_storage_target()
        for former, now in (
            ("/applications/targets", "/storage"), ("/applications/targets/new?adapter=s3", "/storage/new?adapter=s3"),
            (f"/applications/targets/{target}?tab=settings", f"/storage/{target}?tab=settings"),
        ):
            self.assertEqual(self.admin.get(former).headers["location"], now)

    def test_only_an_administrator_sees_it(self):
        viewer = self.session("viewer")
        self.assertEqual(viewer.get("/storage").status_code, 403)
        self.assertNotIn('href="/storage"', viewer.get("/").text)


if __name__ == "__main__":
    unittest.main()
