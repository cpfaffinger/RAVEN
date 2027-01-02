"""A server and its backup as two things: the change-over, a server without one, pausing and removing."""

from __future__ import annotations

import base64
import json
import sqlite3
import subprocess
import sys
import unittest
from contextlib import closing
from pathlib import Path
from urllib.parse import unquote

from portal_harness import (
    PortalTestCase, hours_ago, portal_core as core, portal_routes_dashboard as routes_dashboard,
    portal_server_backups as server_backups, portal_workers as workers,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backupscript"))

import backup_check  # noqa: E402
import backup_job  # noqa: E402

RUN = "20261230010000000"


class ServerBackupCase(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")
        self.patch(routes_dashboard, "system_account_exists", return_value=True)

    def backup(self, client):
        return self.row("SELECT * FROM server_backups WHERE client_id=?", client.id)

    def commands(self, client, status="queued"):
        return self.count("backup_commands", "client_id=? AND status=?", client.id, status)

    def poll(self, client):
        response = self.client().post(
            "/api/agent/poll", json={"hostname": client.hostname, "features": ["applications"]}, headers=client.headers)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def config(self, client):
        answer = self.poll(client)["config_update"]
        return core.tomllib.loads(base64.b64decode(answer["content_b64"]).decode("utf-8"))


class ChangeOverTests(ServerBackupCase):
    """A database from before, when policy and target were columns of the server."""

    def setUp(self):
        super().setUp()
        self.other = self.add_policy("Mit Volumes", interval_hours=12)
        self.target = self.add_storage_target()
        self.alpha = self.add_client("alpha", agent_config_version=4, last_success_at=hours_ago(3))
        self.bravo = self.add_client("bravo")
        self.charlie = self.add_client("charlie", active=0)
        with closing(sqlite3.connect(core.DB_PATH)) as connection, connection:
            connection.executescript(
                "DROP TABLE server_backups;"
                "ALTER TABLE clients ADD COLUMN policy_id INTEGER REFERENCES backup_policies(id);"
                "ALTER TABLE clients ADD COLUMN target_override INTEGER;"
                "ALTER TABLE clients ADD COLUMN retention_error TEXT NOT NULL DEFAULT '';")
            connection.execute("UPDATE clients SET policy_id=?", (self.default_policy_id(),))
            connection.execute(
                "UPDATE clients SET policy_id=?,target_override=?,retention_error='voll' WHERE slug='bravo'", (self.other, self.target))
            connection.execute("UPDATE clients SET target_override=0 WHERE slug='charlie'")

    def found(self):
        return [tuple(row.values()) for row in self.rows(
            "SELECT c.slug,g.policy_id,g.target_override,g.retention_error,g.active,g.since FROM server_backups g "
            "JOIN clients c ON c.id=g.client_id ORDER BY c.slug")]

    def test_every_server_keeps_its_policy_and_its_target(self):
        before = self.row("SELECT * FROM clients WHERE slug='alpha'")
        core.init_db()
        expected = [
            ("alpha", self.default_policy_id(), None, "", 1, ""), ("bravo", self.other, self.target, "voll", 1, ""),
            ("charlie", self.default_policy_id(), 0, "", 1, ""),
        ]
        self.assertEqual(self.found(), expected)
        after = self.row("SELECT * FROM clients WHERE slug='alpha'")
        self.assertEqual(set(before) - set(after), {"policy_id", "target_override", "retention_error"})
        # Nothing else changed: no agent has to fetch anything, and no backup becomes due.
        self.assertEqual({key: before[key] for key in after}, after)
        core.init_db()
        self.assertEqual(self.found(), expected)
        with closing(sqlite3.connect(core.DB_PATH)) as connection:
            self.assertEqual(connection.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")

    def test_the_schedule_stays_the_same(self):
        with core.db() as connection:
            row = connection.execute("SELECT * FROM clients WHERE slug='alpha'").fetchone()
            before = workers.client_schedule_state(connection, row)
        core.init_db()
        with core.db() as connection:
            after = workers.client_schedule_state(connection, server_backups.load_client(connection, self.alpha.id))
        self.assertEqual({key: before[key] for key in ("current_slot", "next_due_at")},
                         {key: after[key] for key in ("current_slot", "next_due_at")})

    def test_a_server_without_a_policy_gets_the_default_one(self):
        self.execute("UPDATE clients SET policy_id=NULL WHERE slug='alpha'")
        core.init_db()
        self.assertEqual(self.found()[0][1], self.default_policy_id())

    def test_a_database_from_before_the_policies_gets_them_too(self):
        for column in ("policy_id", "target_override", "retention_error"):
            self.execute(f"ALTER TABLE clients DROP COLUMN {column}")
        core.init_db()
        self.assertEqual({row[1] for row in self.found()}, {self.default_policy_id()})
        self.assertEqual(len(self.found()), 3)

    def test_a_removed_backup_does_not_come_back_with_a_restart(self):
        core.init_db()
        self.admin.submit(f"/clients/{self.alpha.id}/backup/remove")
        core.init_db()
        self.assertEqual([row[0] for row in self.found()], ["bravo", "charlie"])


class WithoutBackupTests(ServerBackupCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha", policy_id=None, last_poll_at=hours_ago(0.01))

    def test_the_agent_polls_and_is_told_to_save_nothing(self):
        workers.enqueue_due_schedules()
        answer = self.poll(self.agent)
        self.assertEqual((answer["schedule"], answer["action"]), (None, "none"))
        self.execute("UPDATE clients SET agent_config_version=agent_config_version+1")
        config = self.config(self.agent)
        self.assertEqual(backup_job.configured_backup_paths(config), [])
        for key, value in config["backup"].items():
            if key.endswith("_enabled"):
                self.assertFalse(value, key)
        self.assertFalse(any(config["notifications"].values()))

    def test_nobody_waits_for_a_backup_or_cleans_up(self):
        self.assertEqual(workers.checker_age_limits(), {})
        self.assertEqual(workers.checker_server_states(), [{"name": "backup_alpha", "active": False}])
        self.assertEqual(workers.checker_cleanup_policies(), {})

    def test_it_cannot_be_ordered_changed_or_paused(self):
        for path, form in (("trigger", {}), ("policy", {"policy_id": self.default_policy_id()}), ("target", {}),
                           ("active", {"active": 0}), ("remove", {})):
            with self.subTest(path):
                self.assertEqual(self.admin.submit(f"/clients/{self.agent.id}/backup/{path}", **form).status_code, 409)

    def test_the_pages_say_so(self):
        answer = self.admin.get(f"/clients/{self.agent.id}/backup")
        self.assertEqual((answer.status_code, answer.headers["location"]), (303, f"/clients/{self.agent.id}"))
        page = self.admin.get(f"/clients/{self.agent.id}").text
        self.assertIn("Keine. Der Agent meldet nur, dass er da ist.", page)
        self.assertIn(f"/backups/new?client={self.agent.id}", page)
        page = self.admin.get("/").text
        self.assertIn('<a href="/servers?show=without">1 Server ohne Sicherung</a>', page)
        self.assertNotIn("Alle Backups sind aktuell", page)
        self.assertIn("Noch keine Sicherung angelegt.", page)
        page = self.admin.get("/servers?show=without").text
        self.assertIn(">alpha</a>", page)
        self.assertIn("keine Sicherung", page)

    def test_a_first_backup_after_the_deployment_needs_one(self):
        for backup, offered in ((False, False), (True, True)):
            if backup:
                self.add_server_backup(self.agent.id)
            with self.subTest(backup=backup):
                self.assertEqual("run_initial_backup" in self.admin.get(f"/clients/{self.agent.id}?tab=settings").text, offered)
                self.admin.submit(f"/clients/{self.agent.id}/token", run_initial_backup="on")
                self.assertEqual(self.row("SELECT run_initial_backup FROM clients")["run_initial_backup"], int(offered))
                self.assertEqual(self.admin.get(f"/clients/{self.agent.id}/deployment").status_code, 200)


class CreateTests(ServerBackupCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha", policy_id=None)

    def test_a_server_gets_one_backup_and_no_second(self):
        policy = self.add_policy("Zwölfstündlich", interval_hours=12)
        form = {"client_id": self.agent.id, "policy_id": policy}
        version = self.row("SELECT agent_config_version FROM clients")["agent_config_version"]
        answer = self.admin.submit("/backups/new", **form)
        self.assertTrue(answer.headers["location"].startswith(f"/clients/{self.agent.id}/backup?message="))
        self.assertEqual(self.backup(self.agent)["policy_id"], policy)
        self.assertEqual(self.row("SELECT agent_config_version FROM clients")["agent_config_version"], version + 1)
        self.assertEqual(self.admin.submit("/backups/new", **form).status_code, 409)
        self.assertEqual(self.count("server_backups"), 1)
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands(self.agent), 1)
        self.assertEqual(self.config(self.agent)["backup"]["policy_name"], "Zwölfstündlich")

    def test_an_unknown_server_or_an_inactive_policy_is_refused(self):
        inactive = self.add_policy("Inaktiv", active=0)
        for client, policy in ((99, self.default_policy_id()), (self.agent.id, inactive), (self.agent.id, 99)):
            with self.subTest(client=client, policy=policy):
                self.assertEqual(self.admin.submit("/backups/new", client_id=client, policy_id=policy).status_code, 404)
        self.assertEqual(self.count("server_backups"), 0)

    def test_the_form_offers_only_servers_without_one(self):
        other = self.add_client("bravo")
        page = self.admin.get(f"/backups/new?client={self.agent.id}").text
        self.assertIn(f'<option value="{self.agent.id}" selected>alpha', page)
        self.assertNotIn(">bravo", page)
        self.assertIn(f"/applications/new?client={self.agent.id}", page)
        self.assertIn("bravo wird bereits als Ganzes gesichert", self.admin.get(f"/backups/new?client={other.id}").text)
        for path in ("/backups/new", "/backups/new?client=nonsense", "/backups/new?client=99"):
            self.assertEqual(self.admin.get(path).status_code, 200)
        self.execute("DELETE FROM clients")
        self.assertIn("/clients/new", self.admin.get("/backups/new").text)

    def test_the_checker_gives_a_new_backup_the_time_its_policy_allows(self):
        self.add_server_backup(self.agent.id, since=core.now_iso())
        self.assertEqual(workers.checker_age_limits(), {})
        self.assertEqual(workers.checker_server_states(), [{"name": "backup_alpha", "active": False}])
        self.assertIn("Wartet auf das erste Backup", self.admin.get(f"/clients/{self.agent.id}/backup").text)
        self.execute("UPDATE server_backups SET since=?", hours_ago(24 * 4))
        self.assertEqual(list(workers.checker_age_limits()), ["backup_alpha"])
        # Once it has worked, it counts like every other one.
        self.execute("UPDATE server_backups SET since=?", hours_ago(2))
        self.execute("UPDATE clients SET last_success_at=?", hours_ago(1))
        self.assertEqual(list(workers.checker_age_limits()), ["backup_alpha"])


class PauseTests(ServerBackupCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha", last_success_at=hours_ago(50), last_event="success", last_event_at=hours_ago(50))

    def switch(self, active):
        answer = self.admin.submit(f"/clients/{self.agent.id}/backup/active", active=str(active))
        self.assertEqual(answer.status_code, 303, answer.text)

    def test_a_pause_takes_back_what_waits_and_going_on_makes_up_for_it(self):
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands(self.agent), 1)
        self.switch(0)
        self.assertEqual(self.count("backup_commands"), 0)
        workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands"), 0)
        self.switch(1)
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands(self.agent), 1)

    def test_an_order_by_hand_and_a_running_backup_stay(self):
        manual, running = self.add_command(self.agent.id), self.add_command(self.agent.id, "running", reason="schedule")
        self.switch(0)
        self.assertEqual([row["id"] for row in self.rows("SELECT id FROM backup_commands ORDER BY id")], [manual, running])
        self.execute("DELETE FROM backup_commands")
        self.assertEqual(self.admin.submit(f"/clients/{self.agent.id}/backup/trigger", force="on").status_code, 303)
        self.assertEqual(self.poll(self.agent)["reason"], "manual")

    def test_no_alarm_while_paused_but_the_cleanup_goes_on(self):
        self.assertEqual(list(workers.checker_age_limits()), ["backup_alpha"])
        self.switch(0)
        self.assertEqual(workers.checker_age_limits(), {})
        self.assertEqual(workers.checker_server_states(), [{"name": "backup_alpha", "active": False}])
        self.assertEqual(list(workers.checker_cleanup_policies()), ["backup_alpha"])
        self.switch(1)
        # It had no chance yet to make up for the time it was off.
        self.assertEqual(workers.checker_age_limits(), {})

    def test_pausing_twice_or_going_on_twice_changes_nothing(self):
        self.switch(1)
        self.assertEqual(self.backup(self.agent)["since"], "")
        self.switch(0)
        self.switch(0)
        self.assertEqual(self.backup(self.agent)["active"], 0)

    def test_the_pages_show_it_without_raising_an_alarm(self):
        self.switch(0)
        page = self.admin.get("/").text
        self.assertIn('title="Pausiert"', page)
        self.assertIn('<a href="/?show=paused&amp;', page)
        self.assertNotIn("show=attention", page)
        self.assertIn("0 von 0 aktuell <small>1 pausiert</small>", page)
        page = self.admin.get(f"/clients/{self.agent.id}/backup").text
        self.assertIn(">Fortsetzen</button>", page)
        self.assertIn("(pausiert)", self.admin.get("/servers").text)
        self.assertNotIn('class="run-dot missing"', page)

    def test_an_order_the_agent_never_began_does_not_start_during_the_pause(self):
        scheduled = self.add_command(self.agent.id, "claimed", reason="schedule", claimed_at=hours_ago(1))
        manual = self.add_command(self.agent.id, "claimed", claimed_at=hours_ago(1))
        self.switch(0)
        self.assertEqual(self.poll(self.agent)["command_id"], manual)
        self.assertEqual(self.count("backup_commands", "id=?", scheduled), 0)

    def test_a_failed_slot_is_tried_once_more_after_going_on(self):
        workers.enqueue_due_schedules()
        self.execute("UPDATE backup_commands SET status='failure'")
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands(self.agent), 0)
        self.switch(0)
        answer = self.admin.submit(f"/clients/{self.agent.id}/backup/active", active="1")
        self.assertIn("in den nächsten Minuten", unquote(answer.headers["location"]))
        workers.enqueue_due_schedules()
        self.assertEqual((self.commands(self.agent), self.commands(self.agent, "failure")), (1, 1))

    def test_going_on_right_after_a_backup_names_the_next_time(self):
        self.execute("UPDATE clients SET last_success_at=?", core.now_iso())
        self.switch(0)
        answer = self.admin.submit(f"/clients/{self.agent.id}/backup/active", active="1")
        self.assertIn("startet am ", unquote(answer.headers["location"]))

    def test_only_a_failure_since_then_counts_while_a_backup_is_awaited(self):
        self.execute("UPDATE clients SET last_event='failure',last_event_at=?,last_poll_at=?", hours_ago(1), core.now_iso())
        self.switch(0)
        self.switch(1)
        page = self.admin.get("/").text
        self.assertIn("1 Sicherung wartet auf ihr Backup", page)
        self.assertNotIn("Alle Backups sind aktuell", page)
        self.execute("UPDATE clients SET last_event_at=?", core.now_iso())
        self.assertIn("1 Sicherung mit Fehler", self.admin.get("/").text)

    def test_trouble_at_the_target_is_reported_during_the_pause(self):
        target = self.add_storage_target()
        self.execute("UPDATE server_backups SET target_override=?", target)
        self.switch(0)
        self.assertEqual(workers.checker_server_states(), [{"name": "backup_alpha", "active": False}])
        self.execute("UPDATE server_backups SET retention_error='kein Zugriff'")
        states = workers.checker_server_states()
        self.assertEqual((states[0]["active"], states[0]["max_age_hours"]), (True, None))
        result = backup_check.server_results(states, backup_check.local_now())[0]
        self.assertEqual((result.status, "kein Zugriff" in result.detail), ("ERROR", True))


class RemoveTests(ServerBackupCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha", last_success_at=hours_ago(3))

    def remove(self):
        return self.admin.submit(f"/clients/{self.agent.id}/backup/remove")

    def test_the_server_and_everything_stored_stay(self):
        self.insert("backups", kind="server", slug="backup_alpha", run_id=RUN, state="stored", first_seen_at=core.now_iso(),
                    seen_at=core.now_iso())
        folder = core.HOME_ROOT / "backup_alpha" / RUN
        folder.mkdir(parents=True)
        self.add_command(self.agent.id)
        self.add_command(self.agent.id, "success")
        version = self.row("SELECT agent_config_version FROM clients")["agent_config_version"]
        self.assertTrue(self.remove().headers["location"].startswith(f"/clients/{self.agent.id}?message="))
        self.assertEqual((self.count("server_backups"), self.count("clients"), self.count("backups")), (0, 1, 1))
        self.assertTrue(folder.is_dir())
        self.assertEqual((self.commands(self.agent), self.commands(self.agent, "success")), (0, 1))
        self.assertEqual(self.row("SELECT agent_config_version FROM clients")["agent_config_version"], version + 1)
        self.assertEqual(workers.checker_cleanup_policies(), {})
        self.assertIn("Die früheren Backups liegen weiter am Ziel", self.admin.get(f"/clients/{self.agent.id}").text)

    def test_not_while_it_runs(self):
        command = self.add_command(self.agent.id, "claimed")
        self.assertEqual(self.remove().status_code, 409)
        self.execute("DELETE FROM backup_commands WHERE id=?", command)
        self.execute("UPDATE clients SET last_event='started'")
        self.assertEqual(self.remove().status_code, 409)
        self.assertEqual(self.count("server_backups"), 1)

    def test_an_agent_that_is_gone_does_not_hold_it_for_ever(self):
        self.add_command(self.agent.id, "claimed", reason="schedule", claimed_at=hours_ago(workers.SILENT_AGENT_HOURS + 1))
        self.assertEqual(self.remove().status_code, 409)
        workers.release_silent_agents()
        self.assertEqual(self.commands(self.agent), 1)
        self.assertEqual(self.remove().status_code, 303)
        self.assertEqual(self.count("backup_commands"), 0)

    def test_a_policy_is_free_again_afterwards(self):
        policy = self.add_policy("Nur hier")
        self.admin.submit(f"/clients/{self.agent.id}/backup/policy", policy_id=policy)
        self.assertEqual(self.admin.submit(f"/policies/{policy}/delete").status_code, 409)
        self.remove()
        self.assertEqual(self.admin.submit(f"/policies/{policy}/delete").status_code, 303)


class CheckerRunTests(ServerBackupCase):
    """Through the real checker process: who raises an alarm and who does not."""

    REAL_PROCESS = {"run": subprocess.run, "Popen": subprocess.Popen}

    def setUp(self):
        super().setUp()
        self.subprocess_run.side_effect = self.REAL_PROCESS["run"]
        self.subprocess_popen.side_effect = self.REAL_PROCESS["Popen"]
        config = self.scratch / "backup-check.toml"
        config.write_text(
            f"[monitor]\nhome_root = {json.dumps(str(core.HOME_ROOT))}\nssh_activity_for_mirrors = false\n"
            f"[smtp]\n[alerts]\nstate_file = {json.dumps(str(core.CHECKER_STATE))}\n"
            f"[storage]\npath = {json.dumps(str(self.scratch))}\nminimum_free_percent = 0\n", encoding="utf-8")
        self.patch(workers, "CHECKER_SCRIPT", new=Path(backup_check.__file__).resolve())
        self.patch(workers, "CHECKER_CONFIG_PATH", new=config)
        self.addCleanup(core.CHECKER_STATE.unlink, missing_ok=True)
        self.execute("UPDATE checker_settings SET mail_on_problem=0,mail_on_recovery=0")
        self.agent = self.add_client("alpha")
        (core.HOME_ROOT / "backup_alpha").mkdir()

    def check(self):
        workers.enqueue_checker_run("normal")
        workers.execute_checker_run(workers.claim_checker_run())
        run = self.row("SELECT * FROM checker_runs ORDER BY id DESC LIMIT 1")
        self.assertIn(run["status"], {"success", "problems"}, run["output"])
        return run["status"]

    def test_only_an_awaited_backup_raises_an_alarm(self):
        self.assertEqual(self.check(), "problems")
        self.admin.submit(f"/clients/{self.agent.id}/backup/active", active="0")
        self.assertEqual(self.check(), "success")
        self.admin.submit(f"/clients/{self.agent.id}/backup/remove")
        self.assertEqual(self.check(), "success")


if __name__ == "__main__":
    unittest.main()
