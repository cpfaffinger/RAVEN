import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from portal_harness import (  # noqa: E402
    PortalTestCase, hours_ago, hours_ahead, portal_app as app, portal_core as core,
    portal_routes_dashboard as routes_dashboard, portal_routes_snapshots as routes_snapshots,
    portal_workers as workers,
)


class SnapshotTestCase(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")

    def add_access(self):
        self.insert(
            "contabo_settings", id=1, client_id="INT-1", api_user="user@raven.test",
            client_secret_ciphertext=core.encrypt_deployment_token("geheim"),
            api_password_ciphertext=core.encrypt_deployment_token("passwort"),
            instances_json='[{"id": 7, "name": "host0", "ip": "192.0.2.1", "region": "EU"}]',
            instances_checked_at=core.now_iso(), updated_at=core.now_iso(),
        )

    def add_target(self, name="host0", **columns):
        values = {
            "name": name, "instance_id": 7, "next_run_at": hours_ahead(5),
            "created_at": core.now_iso(), "updated_at": core.now_iso(),
        }
        values.update(columns)
        return self.insert("snapshot_targets", **values)

    def add_run(self, target_id, status, **columns):
        values = {"target_id": target_id, "mode": "scheduled", "status": status, "requested_at": core.now_iso()}
        values.update(columns)
        return self.insert("snapshot_runs", **values)

    def target(self, target_id):
        return self.row("SELECT * FROM snapshot_targets WHERE id=?", target_id)


class AccessTests(SnapshotTestCase):
    def save(self, **fields):
        form = {"client_id": "INT-1", "client_secret": "geheim", "api_user": "user@raven.test",
                "api_password": "passwort"}
        form.update(fields)
        return self.admin.submit("/snapshots/access", **form)

    def stored(self):
        return self.row("SELECT * FROM contabo_settings WHERE id=1")

    def test_secrets_are_encrypted_and_never_shown(self):
        self.assertEqual(self.save().status_code, 303)
        self.assertNotIn("geheim", str(self.stored()))
        self.assertNotIn("passwort", str(self.stored()))
        page = self.admin.get("/snapshots").text
        self.assertNotIn('value="geheim"', page)
        self.assertNotIn('value="passwort"', page)
        self.assertIn("HINTERLEGT", page)

    def test_empty_secrets_keep_the_stored_ones(self):
        self.save()
        before = self.stored()
        self.save(client_id="INT-2", client_secret="", api_password="")
        after = self.stored()
        self.assertEqual(after["client_id"], "INT-2")
        for column in ("client_secret_ciphertext", "api_password_ciphertext"):
            self.assertEqual(after[column], before[column])

    def test_the_client_is_built_from_the_stored_access(self):
        self.save()
        form = workers.contabo_client()._form
        self.assertEqual((form["client_secret"], form["password"]), ("geheim", "passwort"))

    def test_an_incomplete_access_is_named(self):
        self.save(api_password="")
        with self.assertRaisesRegex(RuntimeError, "unvollständig"):
            workers.contabo_client()

    def test_the_connection_test_stores_the_instances(self):
        self.save()
        client = self.patch(routes_snapshots, "contabo_client").return_value
        client.instances.return_value = [{"instanceId": 7, "displayName": "host0", "name": "vmi7"}]
        self.admin.submit("/snapshots/access/test")
        self.assertIn('"id": 7', self.stored()["instances_json"])
        self.assertIn('<option value="7">', self.admin.get("/snapshots").text)

    def test_a_failed_connection_test_shows_the_reason(self):
        self.save()
        client = self.patch(routes_snapshots, "contabo_client").return_value
        client.instances.side_effect = workers.contabo.ContaboError("Anmeldung: HTTP 401")
        self.assertIn("HTTP%20401", self.admin.submit("/snapshots/access/test").headers["location"])


class TargetTests(SnapshotTestCase):
    def test_a_target_needs_a_known_instance(self):
        self.add_access()
        self.assertEqual(self.admin.submit("/snapshots/targets", name="host0", instance_id=8).status_code, 400)
        self.assertEqual(self.admin.submit("/snapshots/targets", name="host0", instance_id=7).status_code, 303)
        target = self.row("SELECT * FROM snapshot_targets")
        self.assertEqual((target["schedule_hour"], target["schedule_minute"]), (5, 0))
        self.assertGreater(target["next_run_at"], core.now_iso())
        self.assertEqual(self.count("snapshot_runs"), 0)
        self.assertEqual(self.admin.submit("/snapshots/targets", name="other", instance_id=7).status_code, 409)

    def test_the_schedule_is_validated_and_updated(self):
        target_id = self.add_target()
        path = f"/snapshots/targets/{target_id}"
        self.assertEqual(self.admin.submit(path, schedule_hour=24, schedule_minute=0).status_code, 400)
        self.admin.submit(path, schedule_hour=4, schedule_minute=30)
        target = self.target(target_id)
        self.assertEqual((target["schedule_hour"], target["schedule_minute"], target["enabled"]), (4, 30, 0))

    def test_a_manual_run_is_queued_once(self):
        target_id = self.add_target()
        for _ in range(2):
            self.admin.submit(f"/snapshots/targets/{target_id}/run")
        self.assertEqual(self.count("snapshot_runs", "status='queued' AND mode='manual'"), 1)

    def test_a_running_target_cannot_be_removed(self):
        target_id = self.add_target()
        self.add_run(target_id, "running")
        self.assertEqual(self.admin.submit(f"/snapshots/targets/{target_id}/delete").status_code, 409)
        self.execute("UPDATE snapshot_runs SET status='success'")
        self.admin.submit(f"/snapshots/targets/{target_id}/delete")
        self.assertEqual((self.count("snapshot_targets"), self.count("snapshot_runs")), (0, 0))

    def test_the_pages_render_with_content(self):
        self.add_access()
        target_id = self.add_target(instance_label="host0 · 192.0.2.1", last_status="success")
        run_id = self.add_run(target_id, "success", summary="fertig", output="Protokoll", finished_at=core.now_iso())
        self.assertIn("192.0.2.1", self.admin.get("/snapshots").text)
        self.assertIn("Protokoll", self.admin.get(f"/snapshots/runs/{run_id}").text)
        self.assertFalse(self.admin.get(f"/snapshots/runs/{run_id}/output").json()["running"])
        self.assertIn(f"/snapshots/runs/{run_id}", self.admin.get("/?activity=snapshot").text)
        self.assertEqual(len(routes_dashboard.activity_feed("snapshot")), 1)


class ScheduleTests(SnapshotTestCase):
    def test_only_due_and_enabled_targets_are_queued(self):
        due = self.add_target("due", instance_id=1, next_run_at=hours_ago(1))
        self.add_target("later", instance_id=2, next_run_at=hours_ahead(1))
        self.add_target("paused", instance_id=3, next_run_at=hours_ago(1), enabled=0)
        workers.enqueue_due_snapshots()
        workers.enqueue_due_snapshots()
        self.assertEqual([run["target_id"] for run in self.rows("SELECT * FROM snapshot_runs")], [due])
        self.assertGreater(self.target(due)["next_run_at"], core.now_iso())

    def test_a_target_without_a_slot_waits_for_its_first_night(self):
        target_id = self.add_target(next_run_at=None)
        workers.enqueue_due_snapshots()
        self.assertEqual(self.count("snapshot_runs"), 0)
        self.assertIsNotNone(self.target(target_id)["next_run_at"])

    def test_the_next_slot_is_the_coming_wall_clock_time(self):
        now = datetime.now().astimezone()
        slot = datetime.fromisoformat(workers.next_snapshot_slot(5, 0, now)).astimezone()
        self.assertEqual((slot.hour, slot.minute), (5, 0))
        self.assertTrue(now < slot <= now + timedelta(hours=25))


class ExecuteTests(SnapshotTestCase):
    def run_once(self, **patch):
        self.add_access()
        target_id = self.add_target(next_run_at=hours_ahead(20))
        self.add_run(target_id, "queued")
        self.rotate = self.patch(workers.contabo, "rotate", **patch)
        workers.execute_snapshot_run(workers.claim_snapshot_run())
        return self.row("SELECT * FROM snapshot_runs"), self.target(target_id)

    def test_a_success_is_recorded(self):
        run, target = self.run_once(return_value="raven-x angelegt")
        self.assertEqual((run["status"], target["last_status"]), ("success", "success"))
        self.assertIn("raven-x angelegt", run["output"])
        self.assertEqual(self.rotate.call_args.args[1], 7)

    def test_a_failure_is_recorded_and_retried_soon(self):
        run, target = self.run_once(side_effect=workers.contabo.ContaboError("HTTP 409", 409))
        self.assertEqual((run["status"], run["summary"]), ("failure", "HTTP 409"))
        retry = datetime.fromisoformat(target["next_run_at"]) - datetime.now(timezone.utc)
        self.assertLess(retry, timedelta(hours=workers.SNAPSHOT_RETRY_HOURS, minutes=1))

    def test_an_unexpected_error_still_closes_the_run(self):
        run, _target = self.run_once(side_effect=KeyError("snapshotId"))
        self.assertEqual(run["status"], "failure")

    def test_a_shutdown_marks_the_run_interrupted(self):
        run, _target = self.run_once(side_effect=workers.contabo.RotationStopped)
        self.assertEqual(run["status"], "interrupted")

    def test_only_one_run_is_active_at_a_time(self):
        target_id = self.add_target()
        self.add_run(target_id, "running")
        self.add_run(target_id, "queued")
        self.assertIsNone(workers.claim_snapshot_run())

    def test_startup_closes_a_run_the_portal_died_in(self):
        target_id = self.add_target(next_run_at=hours_ahead(20))
        self.add_run(target_id, "running", started_at=hours_ago(1))
        app.startup()
        app.shutdown()
        self.assertEqual(self.row("SELECT status FROM snapshot_runs")["status"], "interrupted")
        self.assertEqual(self.target(target_id)["last_status"], "interrupted")
        self.assertLess(self.target(target_id)["next_run_at"], hours_ahead(3))


class CheckerStateTests(SnapshotTestCase):
    def test_enabled_targets_report_their_last_success(self):
        target_id = self.add_target()
        self.add_target("paused", instance_id=8, enabled=0)
        success = hours_ago(3)
        self.add_run(target_id, "success", finished_at=success)
        self.add_run(target_id, "failure", finished_at=hours_ago(1))
        states = workers.checker_snapshot_states()["snapshots"]
        self.assertEqual([(state["name"], state["last_success_at"]) for state in states], [("host0", success)])

    def test_the_checker_receives_the_states(self):
        self.add_target()
        self.subprocess_run.side_effect = None
        self.subprocess_run.return_value.returncode = 0
        self.subprocess_run.return_value.stdout = "ok"
        self.subprocess_run.return_value.stderr = ""
        workers.enqueue_checker_run("normal")
        workers.execute_checker_run(workers.claim_checker_run())
        self.assertIn("--snapshots-json-file", self.subprocess_run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
