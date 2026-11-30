import sqlite3
import sys
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from portal_harness import (  # noqa: E402
    PortalTestCase, hours_ago, hours_ahead, portal_app as app, portal_core as core,
    portal_routes_dashboard as routes_dashboard, portal_routes_snapshots as routes_snapshots,
    portal_workers as workers,
)
import backup_check  # noqa: E402
import snapshots  # noqa: E402
from snapshot_providers import PROVIDERS  # noqa: E402


class OtherProvider(snapshots.Provider):
    """A second hoster whose access has nothing in common with Contabo's."""

    key = "other"
    title = "Other Hoster"
    fields = (snapshots.Field("project", "Projekt"), snapshots.Field("token", "API-Token", secret=True))
    error = None
    seen = None

    def __init__(self, values):
        OtherProvider.seen = values

    def instances(self):
        if OtherProvider.error:
            raise OtherProvider.error
        return [snapshots.Instance("srv-7", "web7", "192.0.2.7", "EU")]


class SnapshotTestCase(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")
        PROVIDERS["other"] = OtherProvider
        self.addCleanup(PROVIDERS.pop, "other")
        OtherProvider.error = OtherProvider.seen = None

    def create_account(self, name="Zugang A", **fields):
        form = {"name": name, "provider": "other", "field_project": "p1", "field_token": "streng-geheim"}
        form.update(fields)
        return self.admin.submit("/snapshots/accounts", **form)

    def account(self, **fields):
        """Create an account whose instances have been read."""
        self.create_account(**fields)
        row = self.row("SELECT * FROM snapshot_accounts ORDER BY id DESC LIMIT 1")
        self.admin.submit(f"/snapshots/accounts/{row['id']}/test")
        return row["id"]

    def add_target(self, name="host0", account_id=None, **columns):
        values = {
            "name": name, "account_id": account_id or self.any_account(), "instance_ref": f"ref-{name}",
            "next_run_at": hours_ahead(5), "created_at": core.now_iso(), "updated_at": core.now_iso(),
        }
        values.update(columns)
        return self.insert("snapshot_targets", **values)

    def any_account(self):
        row = self.row("SELECT id FROM snapshot_accounts")
        return row["id"] if row else self.account()

    def add_run(self, target_id, status, **columns):
        values = {"target_id": target_id, "mode": "scheduled", "status": status, "requested_at": core.now_iso()}
        values.update(columns)
        return self.insert("snapshot_runs", **values)

    def target(self, target_id):
        return self.row("SELECT * FROM snapshot_targets WHERE id=?", target_id)


class AccountTests(SnapshotTestCase):
    def test_every_registered_provider_offers_its_own_form(self):
        page = self.admin.get("/snapshots/accounts").text
        for provider in PROVIDERS.values():
            self.assertIn(f'name="provider" value="{provider.key}"', page)
            for field in provider.fields:
                self.assertIn(f'name="field_{field.key}"', page)

    def test_values_are_encrypted_and_secrets_never_shown(self):
        self.assertEqual(self.create_account().status_code, 303)
        self.assertNotIn("streng-geheim", str(self.rows("SELECT * FROM snapshot_accounts")))
        page = self.admin.get("/snapshots/accounts").text
        self.assertNotIn("streng-geheim", page)
        self.assertIn('value="p1"', page)

    def test_only_declared_fields_are_stored(self):
        self.create_account(field_evil="x")
        row = self.row("SELECT * FROM snapshot_accounts")
        self.assertEqual(workers.snapshot_account_values(row), {"project": "p1", "token": "streng-geheim"})

    def test_a_missing_value_or_unknown_provider_is_refused(self):
        self.assertEqual(self.create_account(field_token="").status_code, 400)
        self.assertEqual(self.create_account(provider="nope").status_code, 400)
        self.assertEqual(self.count("snapshot_accounts"), 0)

    def test_an_empty_secret_keeps_the_stored_one(self):
        account_id = self.account()
        self.admin.submit(f"/snapshots/accounts/{account_id}", name="Neu", field_project="p2", field_token="")
        row = self.row("SELECT * FROM snapshot_accounts")
        self.assertEqual(workers.snapshot_account_values(row), {"project": "p2", "token": "streng-geheim"})
        self.assertEqual((row["name"], row["instances_json"], row["instances_checked_at"]), ("Neu", "[]", None))

    def test_the_connection_test_hands_over_the_values_and_offers_the_instances(self):
        account_id = self.account()
        self.assertEqual(OtherProvider.seen, {"project": "p1", "token": "streng-geheim"})
        self.assertIn(f'<option value="{account_id}:srv-7" selected>', self.admin.get("/snapshots/targets/new").text)
        overview = self.admin.get("/snapshots").text
        self.assertIn('stale">Ohne Snapshot<', overview)
        self.assertIn(f"/snapshots/targets/new?instance={account_id}%3Asrv-7", overview)

    def test_a_failed_connection_test_shows_the_reason(self):
        self.create_account()
        OtherProvider.error = snapshots.SnapshotError("Anmeldung: HTTP 401", 401)
        account_id = self.row("SELECT id FROM snapshot_accounts")["id"]
        self.assertIn("HTTP%20401", self.admin.submit(f"/snapshots/accounts/{account_id}/test").headers["location"])

    def test_accounts_of_several_providers_live_side_by_side(self):
        self.create_account("Other")
        response = self.admin.submit(
            "/snapshots/accounts", name="Contabo", provider="contabo", field_username="user@raven.test",
            field_client_id="INT-1", field_client_secret="s", field_password="p",
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.create_account("Other").status_code, 409)
        self.assertEqual(
            {row["provider"] for row in self.rows("SELECT provider FROM snapshot_accounts")}, {"other", "contabo"}
        )

    def test_an_account_in_use_cannot_be_removed(self):
        account_id = self.account()
        target_id = self.add_target(account_id=account_id)
        path = f"/snapshots/accounts/{account_id}/delete"
        self.assertEqual(self.admin.submit(path).status_code, 409)
        self.admin.submit(f"/snapshots/targets/{target_id}/delete")
        self.admin.submit(path)
        self.assertEqual(self.count("snapshot_accounts"), 0)

    def assert_pages_render(self):
        for path in ("/snapshots", "/snapshots/accounts", "/snapshots/targets/new"):
            with self.subTest(path):
                self.assertEqual(self.admin.get(path).status_code, 200)

    def test_unreadable_values_and_removed_providers_do_not_break_the_page(self):
        self.account()
        self.execute("UPDATE snapshot_accounts SET values_ciphertext='kaputt'")
        self.assert_pages_render()
        with self.assertRaisesRegex(RuntimeError, "API-Token"):
            workers.snapshot_provider(self.row("SELECT * FROM snapshot_accounts"))
        self.execute("UPDATE snapshot_accounts SET provider='weg'")
        self.assert_pages_render()
        with self.assertRaisesRegex(RuntimeError, "Unbekannter"):
            workers.snapshot_provider(self.row("SELECT * FROM snapshot_accounts"))


class TargetTests(SnapshotTestCase):
    def create(self, instance, name="host0", **fields):
        return self.admin.submit("/snapshots/targets", name=name, instance=instance, **fields)

    def test_a_target_needs_a_known_instance(self):
        account_id = self.account()
        for instance in (f"{account_id}:srv-8", "srv-7", "x:srv-7"):
            with self.subTest(instance):
                self.assertEqual(self.create(instance).status_code, 400)
        self.assertEqual(self.create(f"{account_id + 1}:srv-7").status_code, 404)
        self.assertEqual(self.create(f"{account_id}:srv-7").status_code, 303)
        target = self.row("SELECT * FROM snapshot_targets")
        self.assertEqual((target["schedule_hour"], target["schedule_minute"]), (5, 0))
        self.assertEqual((target["instance_ref"], target["instance_label"]), ("srv-7", "web7 · 192.0.2.7 · EU"))
        self.assertGreater(target["next_run_at"], core.now_iso())
        self.assertEqual(self.count("snapshot_runs"), 0)
        self.assertEqual(self.create(f"{account_id}:srv-7", "other").status_code, 409)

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
        target_id = self.add_target(instance_label="web7 · 192.0.2.7", last_status="success")
        run_id = self.add_run(target_id, "success", summary="fertig", output="Protokoll", finished_at=core.now_iso())
        self.assertIn("192.0.2.7", self.admin.get("/snapshots").text)
        run_page = self.admin.get(f"/snapshots/runs/{run_id}").text
        self.assertIn("Protokoll", run_page)
        self.assertIn("Other Hoster", run_page)
        self.assertFalse(self.admin.get(f"/snapshots/runs/{run_id}/output").json()["running"])
        self.assertIn(f"/snapshots/runs/{run_id}", self.admin.get("/?activity=snapshot").text)
        self.assertEqual(len(routes_dashboard.activity_feed("snapshot")), 1)


class OverviewTests(SnapshotTestCase):
    def state(self, name="host0", run=None, **columns):
        target_id = self.add_target(name, **columns)
        if run:
            self.add_run(target_id, **run)
        with closing(core.db()) as connection:
            row = connection.execute(routes_snapshots.TARGETS_SQL + "WHERE t.id=?", (target_id,)).fetchone()
            return routes_snapshots.target_view(connection, row)

    def test_the_state_matches_what_the_checker_would_say(self):
        fresh = {"status": "success", "finished_at": hours_ago(3), "summary": "raven-20261201-040000 angelegt, x entfernt"}
        old = {**fresh, "finished_at": hours_ago(40)}
        for label, run, columns in (
            ("Aktuell", fresh, {"last_status": "success"}),
            ("Überfällig", old, {"last_status": "success"}),
            ("Fehler", fresh, {"last_status": "failure", "last_message": "HTTP 409"}),
            ("Fehler", fresh, {"last_status": "interrupted"}),
            ("Ausstehend", None, {}),
            ("Überfällig", None, {"created_at": hours_ago(40)}),
            ("Pausiert", fresh, {"enabled": 0, "last_status": "failure"}),
            ("Läuft", {"status": "running"}, {"last_status": "failure"}),
        ):
            with self.subTest(label, columns=columns):
                name = f"srv{self.count('snapshot_targets')}"
                self.assertEqual(self.state(name, run, **columns)["state"]["label"], label)
        self.assertEqual(routes_snapshots.MAX_AGE_HOURS, backup_check.SNAPSHOT_MAX_AGE_HOURS)

    def test_the_view_names_the_snapshot_and_its_age(self):
        view = self.state(run={
            "status": "success", "finished_at": hours_ago(3.5), "summary": "raven-20261201-040000 angelegt, x entfernt",
        })
        self.assertEqual(view["snapshot_name"], "raven-20261201-040000")
        self.assertEqual(view["last_success_age"], "vor 3 Std.")
        self.assertEqual(routes_snapshots.age_text(0.5), "vor 30 Min.")
        self.assertEqual(routes_snapshots.age_text(73), "vor 3 Tagen")

    def test_the_history_holds_the_newest_runs_oldest_first(self):
        target_id = self.add_target()
        ids = [self.add_run(target_id, "success") for _ in range(routes_snapshots.HISTORY_RUNS + 2)]
        with closing(core.db()) as connection:
            row = connection.execute(routes_snapshots.TARGETS_SQL).fetchone()
            view = routes_snapshots.target_view(connection, row)
        self.assertEqual([run["id"] for run in view["history"]], ids[2:])

    def test_the_overview_shows_profile_status_and_problems_first(self):
        self.add_target("aaa-gut", last_status="success")
        self.add_target("zzz-kaputt", last_status="failure", last_message="HTTP 409 Limit")
        page = self.admin.get("/snapshots").text
        for text in ("Zugang A", "Other Hoster", "Fehler", "HTTP 409 Limit", 'stale">Ohne Snapshot<'):
            self.assertIn(text, page)
        self.assertLess(page.index("zzz-kaputt"), page.index("aaa-gut"))

    def test_the_pages_use_no_inline_styles(self):
        target_id = self.add_target(last_status="success")
        self.add_run(target_id, "success", started_at=hours_ago(1), finished_at=core.now_iso())
        for path in ("/snapshots", f"/snapshots/targets/{target_id}", "/snapshots/accounts", "/snapshots/targets/new"):
            with self.subTest(path):
                response = self.admin.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertNotIn(" style=", response.text)

    def test_an_unknown_target_is_not_found(self):
        self.assertEqual(self.admin.get("/snapshots/targets/99").status_code, 404)


class ScheduleTests(SnapshotTestCase):
    def test_only_due_and_enabled_targets_are_queued(self):
        due = self.add_target("due", next_run_at=hours_ago(1))
        self.add_target("later", next_run_at=hours_ahead(1))
        self.add_target("paused", next_run_at=hours_ago(1), enabled=0)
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

    def test_backups_and_snapshots_do_not_hold_each_other_up(self):
        agent = self.add_client("alpha", last_event="started")
        self.add_command(agent.id, "running")
        self.add_target(next_run_at=hours_ago(1))
        workers.enqueue_due_snapshots()
        self.assertIsNotNone(workers.claim_snapshot_run())
        self.assertEqual(self.count("backup_commands"), 1)


class ExecuteTests(SnapshotTestCase):
    def run_once(self, **patch):
        target_id = self.add_target(instance_ref="srv-7", next_run_at=hours_ahead(20))
        self.add_run(target_id, "queued")
        self.rotate = self.patch(workers.snapshots, "rotate", **patch)
        workers.execute_snapshot_run(workers.claim_snapshot_run())
        return self.row("SELECT * FROM snapshot_runs"), self.target(target_id)

    def test_a_success_is_recorded(self):
        run, target = self.run_once(return_value="raven-x angelegt")
        self.assertEqual((run["status"], target["last_status"]), ("success", "success"))
        self.assertIn("raven-x angelegt", run["output"])
        self.assertIsInstance(self.rotate.call_args.args[0], OtherProvider)
        self.assertEqual(self.rotate.call_args.args[1], "srv-7")

    def test_a_success_settles_the_retry_of_an_earlier_failure(self):
        target_id = self.add_target(next_run_at=hours_ahead(0.5), schedule_hour=5)
        run_id = self.add_run(target_id, "running")
        workers.finish_snapshot_run(run_id, target_id, "success", summary="ok", output="")
        self.assertEqual(self.target(target_id)["next_run_at"], workers.next_snapshot_slot(5, 0))

    def test_a_failure_is_recorded_and_retried_soon(self):
        run, target = self.run_once(side_effect=snapshots.SnapshotError("HTTP 409", 409))
        self.assertEqual((run["status"], run["summary"]), ("failure", "HTTP 409"))
        retry = datetime.fromisoformat(target["next_run_at"]) - datetime.now(timezone.utc)
        self.assertLess(retry, timedelta(hours=workers.SNAPSHOT_RETRY_HOURS, minutes=1))

    def test_an_unexpected_error_still_closes_the_run(self):
        run, _target = self.run_once(side_effect=KeyError("id"))
        self.assertEqual(run["status"], "failure")

    def test_a_shutdown_marks_the_run_interrupted(self):
        run, _target = self.run_once(side_effect=snapshots.RotationStopped)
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
        self.add_target("paused", enabled=0)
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


class Build47Tests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.executescript(
            "CREATE TABLE contabo_settings (id INTEGER);"
            "CREATE TABLE snapshot_targets (id INTEGER, instance_id INTEGER);"
            "CREATE TABLE snapshot_runs (id INTEGER);"
        )
        self.addCleanup(self.connection.close)

    def tables(self):
        with closing(self.connection.execute("SELECT name FROM sqlite_master WHERE type='table'")) as cursor:
            return {row[0] for row in cursor}

    def test_empty_tables_are_replaced(self):
        core.drop_unused_contabo_tables(self.connection)
        self.assertEqual(self.tables(), set())

    def test_filled_tables_are_kept(self):
        self.connection.execute("INSERT INTO contabo_settings VALUES(1)")
        with self.assertRaises(RuntimeError):
            core.drop_unused_contabo_tables(self.connection)
        self.assertEqual(len(self.tables()), 3)


if __name__ == "__main__":
    unittest.main()
