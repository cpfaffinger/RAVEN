"""Application backups in the portal: schedule, orders, agent, API, pages, inventory and storage targets."""

import functools
import json
import os
import shlex
import shutil
import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent))

from portal_harness import (  # noqa: E402
    PortalTestCase, hours_ago, hours_ahead, portal_applications as applications, portal_core as core,
    portal_inventory as inventory, portal_workers as workers,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import backup_check  # noqa: E402
import backup_schedule  # noqa: E402
import storage  # noqa: E402
import storage_adapters  # noqa: E402
import storage_rclone  # noqa: E402

BERLIN = ZoneInfo("Europe/Berlin")
TIMES = ("06:00", "14:00", "22:00")
RUN = "20270101060000000"


@functools.lru_cache(maxsize=None)
def run_id(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y%m%d%H%M%S") + "000"


class FolderAdapter(storage.StorageAdapter):
    """A storage target in a local folder: shows that an adapter needs nothing else in the portal to change."""

    key = "folder"
    title = "Ordner"
    help = "Nur für Tests"
    fields = (storage.Field("root", "Ordner"), storage.Field("code", "Code", secret=True))
    broken = ""
    offline: set[str] = set()
    disk: tuple[int, int] | None = None

    @classmethod
    def validated(cls, values):
        return values

    @classmethod
    def address(cls, values):
        return values["root"]

    def path(self, path):
        if self.broken:
            raise storage.StorageError(self.broken)
        if self.values["root"] in self.offline:
            raise storage.StorageError("nicht erreichbar")
        return Path(self.values["root"]) / path

    def list_files(self, path=""):
        root = self.path(path)
        return {str(item.relative_to(root)): item.stat().st_size for item in root.rglob("*") if item.is_file()}

    def read_file(self, path):
        return self.path(path).read_text(encoding="utf-8")

    def write_file(self, path, content):
        self.path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path(path).write_text(content, encoding="utf-8")

    def upload_file(self, source, path):
        self.path(path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, self.path(path))

    def upload_folder(self, source, path, exclude):
        shutil.copytree(source, self.path(path), ignore=shutil.ignore_patterns(exclude), dirs_exist_ok=True)

    def move_folder(self, source, destination):
        self.path(destination).parent.mkdir(parents=True, exist_ok=True)
        self.path(source).rename(self.path(destination))

    def space(self):
        return self.disk

    def download_folder(self, path, destination):
        shutil.copytree(self.path(path), destination, dirs_exist_ok=True)

    def delete_file(self, path):
        self.path(path).unlink(missing_ok=True)

    def delete_folder(self, path):
        shutil.rmtree(self.path(path), ignore_errors=True)


class ApplicationTestCase(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("web")
        self.policy = self.add_app_policy()
        self.app_id = self.add_application()

    def add_app_policy(self, **values):
        return self.insert("application_policies", **{
            "name": "Dreimal täglich", "schedule_mode": "times", "schedule_times": ",".join(TIMES),
            "schedule_since": hours_ago(100), "created_at": core.now_iso(), "updated_at": core.now_iso(), **values,
        })

    def add_application(self, slug="shop", source=("mariadb", "", "shop"), **values):
        application = self.insert("applications", **{
            "slug": slug, "name": slug.title(), "client_id": self.agent.id, "policy_id": self.policy,
            "schedule_since": hours_ago(100), "created_at": core.now_iso(), "updated_at": core.now_iso(), **values,
        })
        if source:
            self.insert("application_sources", application_id=application, kind=source[0], container=source[1], value=source[2])
        return application

    def order(self, status="queued", application=None, **values):
        return self.insert("application_runs", **{
            "application_id": application or self.app_id, "client_id": self.agent.id, "reason": "manual",
            "status": status, "requested_at": core.now_iso(), **values,
        })

    def poll(self, features=("applications",)):
        response = self.client().post(
            "/api/agent/poll", json={"hostname": self.agent.hostname, "features": list(features)},
            headers=self.agent.headers,
        )
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def agent_post(self, path, status=200, agent=None, **data):
        response = self.client().post(f"/api/agent/applications{path}", json=data, headers=(agent or self.agent).headers)
        self.assertEqual(response.status_code, status, response.text)
        return response.json()

    def store(self, name, slug="shop", *, age_days=0.0, complete=True, root=None, size=100):
        folder = (root or core.HOME_ROOT / "app-backups") / slug / name
        (folder / "database").mkdir(parents=True)
        (folder / "database" / "data.sql.zst").write_bytes(b"x" * size)
        finished = datetime.now(timezone.utc) - timedelta(days=age_days)
        if complete:
            marker = folder / ".backup-ok"
            marker.write_text(json.dumps({
                "status": "ok", "run_id": name, "finished_at": finished.isoformat(), "logical_run_bytes": 5000,
                "duration_seconds": 12.5,
            }), encoding="utf-8")
            os.utime(marker, (finished.timestamp(), finished.timestamp()))
        return folder

    def application(self, application=None):
        with core.db() as connection:
            return applications.load_application(connection, application or self.app_id)


class TimesTests(unittest.TestCase):
    def test_times_are_sorted_unique_and_padded(self):
        self.assertEqual(backup_schedule.normalized_times("22, 6:00;14:00 06:00"), TIMES)

    def test_unusable_times_are_refused(self):
        for text in ("", "24:00", "6:60", "früh", "-1:00", "6:0x", "²:00"):
            with self.subTest(text), self.assertRaises(ValueError):
                backup_schedule.normalized_times(text)

    def test_the_window_reaches_across_midnight(self):
        now = datetime(2027, 1, 2, 3, 0, tzinfo=BERLIN)
        current, following = backup_schedule.times_window(now, TIMES)
        self.assertEqual((current.day, current.hour, following.day, following.hour), (1, 22, 2, 6))
        self.assertEqual(backup_schedule.times_window(following, TIMES)[0], following)

    def test_every_slot_comes_once_through_both_clock_changes(self):
        for start in (datetime(2027, 3, 27, 12, tzinfo=BERLIN), datetime(2027, 10, 30, 12, tzinfo=BERLIN)):
            with self.subTest(start):
                moment, seen = start.astimezone(timezone.utc), []
                for _ in range(48 * 4):
                    slot = backup_schedule.times_window(moment.astimezone(BERLIN), TIMES)[0]
                    if not seen or seen[-1].timestamp() != slot.timestamp():
                        seen.append(slot)
                    moment += timedelta(minutes=15)
                self.assertEqual([slot.hour for slot in seen], [6, 14, 22, 6, 14, 22, 6])

    def test_the_largest_gap_counts_the_night(self):
        self.assertEqual(backup_schedule.largest_gap_hours(TIMES), 8)
        self.assertEqual(backup_schedule.largest_gap_hours(("08:00", "12:00")), 20)
        self.assertEqual(backup_schedule.largest_gap_hours(("08:00",)), 24)
        self.assertEqual(backup_schedule.describe_times(TIMES), "täglich 06:00, 14:00 und 22:00")


class ScheduleTests(ApplicationTestCase):
    NOW = datetime(2027, 1, 10, 14, 5, tzinfo=BERLIN)

    def setUp(self):
        super().setUp()
        self.execute("UPDATE applications SET schedule_since='2027-01-01T00:00:00+00:00'")
        self.execute("UPDATE application_policies SET schedule_since='2027-01-01T00:00:00+00:00'")

    def enqueue(self, now=None):
        applications.enqueue_due_runs(now or self.NOW)
        return self.count("application_runs")

    def test_a_due_slot_is_queued_once(self):
        self.assertEqual(self.enqueue(), 1)
        self.assertEqual(self.enqueue(), 1)
        run = self.row("SELECT * FROM application_runs")
        self.assertEqual((run["reason"], run["status"]), ("schedule", "queued"))
        self.assertEqual(run["due_at"], "2027-01-10T13:00:00+00:00")

    def test_a_failed_slot_is_not_repeated_but_the_next_one_comes(self):
        self.enqueue()
        self.execute("UPDATE application_runs SET status='failure'")
        self.assertEqual(self.enqueue(self.NOW + timedelta(hours=1)), 1)
        self.assertEqual(self.enqueue(self.NOW + timedelta(hours=8)), 2)

    def test_a_new_schedule_waits_for_its_first_time(self):
        for table in ("applications", "application_policies"):
            with self.subTest(table):
                self.execute(f"UPDATE {table} SET schedule_since='2027-01-10T13:02:00+00:00'")
                self.assertEqual(self.enqueue(), 0)
                self.execute(f"UPDATE {table} SET schedule_since='2027-01-01T00:00:00+00:00'")
        self.assertEqual(self.enqueue(), 1)

    def test_a_manual_backup_after_the_slot_covers_it(self):
        self.order("success", started_at="2027-01-10T13:01:00+00:00")
        self.assertEqual(self.enqueue(), 1)
        self.execute("UPDATE application_runs SET started_at='2027-01-10T12:59:00+00:00'")
        self.assertEqual(self.enqueue(), 2)

    def test_what_cannot_or_shall_not_run_is_left_alone(self):
        for change, undo in (
            ("UPDATE applications SET active=0", "UPDATE applications SET active=1"),
            ("UPDATE application_policies SET schedule_mode='manual'", "UPDATE application_policies SET schedule_mode='times'"),
            ("UPDATE application_sources SET kind='exclude'", "UPDATE application_sources SET kind='mariadb'"),
            ("UPDATE clients SET agent_token_hash=NULL", "UPDATE clients SET agent_token_hash='x'"),
        ):
            with self.subTest(change):
                self.execute(change)
                self.assertEqual(self.enqueue(), 0)
                self.execute(undo)
        self.assertEqual(self.enqueue(), 1)

    def test_one_broken_policy_does_not_stop_the_others(self):
        broken = self.add_app_policy(name="kaputt", schedule_times="99:99")
        self.add_application("broken", policy_id=broken)
        self.execute("UPDATE applications SET schedule_since='2027-01-01T00:00:00+00:00'")
        self.assertEqual(self.enqueue(), 1)

    def test_an_interval_is_a_schedule_as_well(self):
        self.execute("UPDATE application_policies SET schedule_mode='interval',interval_hours=12,schedule_hour=1")
        self.enqueue()
        self.assertEqual(self.row("SELECT due_at FROM application_runs")["due_at"], "2027-01-10T12:00:00+00:00")


class PollTests(ApplicationTestCase):
    def test_an_order_comes_with_everything_the_agent_needs(self):
        self.insert("application_sources", application_id=self.app_id, kind="path", value="/srv/shop")
        self.insert("application_sources", application_id=self.app_id, kind="path", value="/opt/shop")
        self.insert("application_sources", application_id=self.app_id, kind="exclude", value="cache")
        run = self.order()
        answer = self.poll()
        order = answer["application_run"]
        self.assertEqual(answer["action"], "none")
        self.assertEqual((order["id"], order["application"]["slug"]), (run, "shop"))
        self.assertEqual(order["target"], str(core.HOME_ROOT / "app-backups" / "shop"))
        self.assertTrue((core.HOME_ROOT / "app-backups" / "shop").is_dir())
        self.assertEqual(order["sources"][0], {"kind": "mariadb", "container": "", "value": "shop"})
        self.assertEqual({item.get("target_name") for item in order["sources"][1:]}, {"shop", "shop-2"})
        self.assertEqual(order["exclude_patterns"], ["cache"])
        self.assertEqual(self.row("SELECT status FROM application_runs")["status"], "claimed")

    def test_an_agent_that_does_not_know_applications_gets_none(self):
        self.order()
        self.assertNotIn("application_run", self.poll(features=()))
        self.assertEqual(self.row("SELECT status FROM application_runs")["status"], "queued")

    def test_the_server_backup_goes_first(self):
        command = self.add_command(self.agent.id)
        self.order()
        answer = self.poll()
        self.assertEqual(answer["action"], "backup")
        self.assertNotIn("application_run", answer)
        self.execute("UPDATE backup_commands SET status='running' WHERE id=?", command)
        self.execute("UPDATE clients SET last_event='started'")
        with core.db() as connection:
            self.assertIsNone(applications.claim_run(connection, self.agent.id))
        self.execute("UPDATE backup_commands SET status='success'")
        self.execute("UPDATE clients SET last_event='success'")
        self.assertIn("application_run", self.poll())

    def test_a_store_that_cannot_be_made_ends_only_its_own_order(self):
        other = self.add_application("other")
        self.order()
        self.order(application=other)
        (core.HOME_ROOT / "app-backups").mkdir()
        (core.HOME_ROOT / "app-backups" / "shop").symlink_to("/etc")
        self.assertEqual(self.poll()["application_run"]["application"]["slug"], "other")
        run = self.row("SELECT * FROM application_runs WHERE application_id=?", self.app_id)
        self.assertEqual(run["status"], "failure")
        self.assertIn("Zielordner", run["message"])

    def test_an_order_that_never_started_is_handed_out_again(self):
        run = self.order("claimed", claimed_at=hours_ago(1))
        self.assertEqual(self.poll()["application_run"]["id"], run)

    def test_a_lost_report_is_settled_by_what_lies_on_disk(self):
        self.store(RUN)
        found = self.order("running", run_id=RUN, started_at=hours_ago(1))
        lost = self.order("running", run_id="20270101060000001", started_at=hours_ago(1), application=self.add_application("other"))
        self.poll()
        self.assertEqual(self.row("SELECT status,size_bytes FROM application_runs WHERE id=?", found),
                         {"status": "success", "size_bytes": 5000})
        self.assertEqual(self.row("SELECT status FROM application_runs WHERE id=?", lost)["status"], "failure")


class AgentRunTests(ApplicationTestCase):
    def test_a_run_from_start_to_success_leaves_the_server_backup_alone(self):
        before = self.row("SELECT last_event,last_success_at,last_payload FROM clients WHERE id=?", self.agent.id)
        run = self.order("claimed")
        self.report(run, status="running", run_id=RUN, phase="start")
        self.assertEqual(self.row("SELECT status FROM application_runs")["status"], "running")
        self.report(run, status="success", run_id=RUN, size_bytes=77, duration_seconds=3.5, message="fertig",
                    log_text="password=geheim123", report={"databases": ["shop"]})
        row = self.row("SELECT * FROM application_runs")
        self.assertEqual((row["status"], row["size_bytes"], row["duration_seconds"]), ("success", 77, 3.5))
        self.assertNotIn("geheim123", row["log_text"])
        self.assertEqual(
            before, self.row("SELECT last_event,last_success_at,last_payload FROM clients WHERE id=?", self.agent.id))
        self.assertEqual(self.count("status_events"), 0)
        self.report(run, expected=409, status="running")

    def report(self, run, expected=200, agent=None, **data):
        response = self.client().post(
            f"/api/agent/applications/runs/{run}", json=data, headers=(agent or self.agent).headers)
        self.assertEqual(response.status_code, expected, response.text)
        return response.json()

    def test_unusable_reports_are_refused(self):
        run = self.order("claimed")
        self.report(run, 400, status="fertig")
        self.report(run, 400, status="success")
        self.report(run, 400, status="running", run_id="../../etc")
        self.report(run, 404, agent=self.add_client("other"), status="running")
        self.report(999, 404, status="running")

    def test_a_server_sees_only_its_own_applications(self):
        other = self.add_client("other")
        self.assertEqual([item["slug"] for item in self.agent_post("")["applications"]], ["shop"])
        self.assertEqual(self.agent_post("", agent=other)["applications"], [])
        self.agent_post("/trigger", 404, agent=other, application="shop")

    def test_a_call_on_the_server_starts_at_once(self):
        answer = self.agent_post("/trigger", application="shop", claim=True)
        self.assertEqual(answer["application_run"]["id"], answer["run"]["id"])
        self.assertEqual(self.row("SELECT reason,status FROM application_runs"), {"reason": "local", "status": "claimed"})
        self.assertEqual(self.agent_post(f"/runs/{answer['run']['id']}/query")["run"]["status"], "claimed")
        audit = self.row("SELECT * FROM audit_log WHERE action='application.trigger'")
        self.assertIn("server:web", audit["details"])

    def test_a_call_waits_behind_the_server_backup(self):
        self.add_command(self.agent.id)
        answer = self.agent_post("/trigger", application="shop", claim=True)
        self.assertIsNone(answer["application_run"])
        self.assertTrue(answer["server_backup_waiting"])
        self.assertEqual(answer["run"]["status"], "queued")

    def test_a_call_without_the_lock_only_queues(self):
        self.execute("UPDATE clients SET last_event='started'")
        answer = self.agent_post("/trigger", application="shop")
        self.assertIsNone(answer["application_run"])
        self.assertEqual(self.row("SELECT last_event FROM clients")["last_event"], "started")
        self.assertEqual(self.agent_post("/trigger", application="shop")["run"]["id"], answer["run"]["id"])

    def test_an_application_without_sources_is_refused(self):
        self.execute("DELETE FROM application_sources")
        self.assertIn("keine Quelle", self.agent_post("/trigger", 409, application="shop")["detail"])

    def test_silent_runs_are_released(self):
        self.order("running", started_at=hours_ago(49), run_id=RUN)
        applications.release_silent_runs(48)
        self.assertEqual(self.row("SELECT status FROM application_runs")["status"], "failure")


class ApiTests(ApplicationTestCase):
    def setUp(self):
        super().setUp()
        self.other = self.add_application("other")
        self.all = self.token("alles")
        self.scoped = self.token("nur-shop", application_id=self.app_id)

    def token(self, name, **values):
        self.insert("api_tokens", name=name, token_hash=core.token_hash(name), created_at=core.now_iso(), **values)
        return {"Authorization": f"Bearer {name}"}

    def test_every_call_needs_a_token(self):
        client = self.client()
        for path in ("/applications", "/applications/shop", "/applications/shop/backups", "/backups/1"):
            for headers in ({}, {"Authorization": "Bearer falsch"}, {"Authorization": "Basic alles"}):
                with self.subTest(path):
                    self.assertEqual(client.get(f"/api/v1{path}", headers=headers).status_code, 401)

    def test_a_backup_is_ordered_and_followed(self):
        client = self.client()
        answer = client.post("/api/v1/applications/shop/backups", headers=self.all)
        self.assertEqual(answer.status_code, 202)
        self.assertTrue(answer.json()["created"])
        run = answer.json()["backup"]["id"]
        self.assertEqual(answer.headers["location"], f"/api/v1/backups/{run}")
        self.assertFalse(client.post("/api/v1/applications/shop/backups", headers=self.all).json()["created"])
        self.assertEqual(self.row("SELECT reason,requested_via FROM application_runs"), {"reason": "api", "requested_via": "alles"})
        self.store(RUN)
        inventory.index_local("shop")
        self.execute("UPDATE application_runs SET status='success',run_id=?", RUN)
        state = client.get(f"/api/v1/backups/{run}", headers=self.scoped).json()
        self.assertTrue(state["finished"])
        self.assertEqual(state["stored_at"][0]["place"], "local")
        listed = client.get("/api/v1/applications/shop/backups", headers=self.all).json()
        self.assertEqual(listed["inventory"][0]["backup_id"], RUN)
        self.assertIsNotNone(self.row("SELECT last_used_at FROM api_tokens WHERE name='alles'")["last_used_at"])

    def test_a_limited_token_sees_nothing_else(self):
        client = self.client()
        run = self.order(application=self.other)
        self.assertEqual([item["slug"] for item in client.get("/api/v1/applications", headers=self.scoped).json()["applications"]], ["shop"])
        self.assertEqual(client.get("/api/v1/applications/other", headers=self.scoped).status_code, 404)
        self.assertEqual(client.post("/api/v1/applications/other/backups", headers=self.scoped).status_code, 404)
        self.assertEqual(client.get(f"/api/v1/backups/{run}", headers=self.scoped).status_code, 404)
        self.assertEqual(client.get("/api/v1/applications/other", headers=self.all).status_code, 200)


class PageTests(ApplicationTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")
        self.viewer = self.session("viewer")

    def test_an_application_is_set_up_through_the_pages(self):
        response = self.admin.submit(
            "/applications/policies", name="Achtstündlich", schedule_mode="times", schedule_times="22, 6, 14",
            cleanup_enabled="on", retention_days=5, minimum_backups_to_keep=2,
        )
        self.assertEqual(response.status_code, 303, response.text)
        policy = self.row("SELECT * FROM application_policies WHERE name='Achtstündlich'")
        self.assertEqual(policy["schedule_times"], ",".join(TIMES))
        response = self.admin.submit("/applications", name="Go", slug="goactive", client_id=self.agent.id, policy_id=policy["id"])
        self.assertEqual(response.status_code, 303, response.text)
        application = self.row("SELECT * FROM applications WHERE slug='goactive'")
        self.assertEqual((core.HOME_ROOT / "app-backups" / "goactive").stat().st_mode & 0o777, 0o700)
        for form in ({"kind": "mariadb", "value": "www_go"}, {"kind": "postgresql", "value": "*", "container": "db-1"},
                     {"kind": "path", "value": "/srv/go/"}, {"kind": "volume", "value": "go_data"},
                     {"kind": "container", "value": "go-web"}, {"kind": "exclude", "value": "cache"}):
            self.assertEqual(self.admin.submit(f"/applications/{application['id']}/sources", **form).status_code, 303)
        self.assertEqual(self.count("application_sources", "application_id=?", application["id"]), 6)
        for form, status in (({"kind": "mariadb", "value": "www_go"}, 409), ({"kind": "mariadb", "value": "a/b"}, 400),
                             ({"kind": "mariadb", "value": "-x"}, 400), ({"kind": "path", "value": "etc"}, 400),
                             ({"kind": "volume", "value": "../x"}, 400), ({"kind": "db", "value": "x"}, 400)):
            with self.subTest(form):
                self.assertEqual(self.admin.submit(f"/applications/{application['id']}/sources", **form).status_code, status)
        for tab in ("overview", "sources", "settings"):
            self.assertEqual(self.admin.get(f"/applications/{application['id']}?tab={tab}").status_code, 200)

    def test_every_page_renders_for_both_roles(self):
        self.store(RUN)
        run = self.order("success", run_id=RUN, report_json='{"databases": 1}', size_bytes=5)
        for path in ("/", "/?show=application", "/policies?tab=applications",
                     f"/applications/{self.app_id}", f"/applications/policies/{self.policy}", f"/applications/runs/{run}",
                     f"/applications/policies/{self.policy}?tab=settings", f"/clients/{self.agent.id}",
                     "/?activity=application"):
            for name, session in (("admin", self.admin), ("viewer", self.viewer)):
                with self.subTest(path, role=name):
                    self.assertEqual(session.get(path).status_code, 200)
        self.assertIn(RUN, self.viewer.get(f"/applications/{self.app_id}").text)
        self.assertEqual(self.admin.get("/api-tokens").status_code, 200)
        self.assertEqual(self.viewer.get("/api-tokens").status_code, 403)

    def test_former_addresses_lead_to_the_new_places(self):
        for path, place in (("/applications", "/?show=application"), ("/applications?tab=policies", "/policies?tab=applications"),
                            ("/applications?tab=api", "/api-tokens")):
            self.assertEqual(self.admin.get(path).headers["location"], place)

    def test_an_application_is_paused_and_goes_on_with_the_next_slot(self):
        path = f"/applications/{self.app_id}"
        self.assertIn("Pausieren", self.admin.get(path).text)
        self.assertNotIn("Pausieren", self.viewer.get(path).text)
        scheduled = self.order("queued", reason="schedule", schedule_key="x")
        self.assertEqual(self.admin.submit(f"{path}/active", active="0").status_code, 303)
        self.assertEqual((self.application()["active"], self.count("application_runs", "id=?", scheduled)), (0, 0))
        self.assertIn("Fortsetzen", self.admin.get(path).text)
        manual = self.order("queued", reason="manual")
        # Saving the settings does not wake it up, and pausing again changes nothing.
        self.admin.submit(path, name="Shop", policy_id=self.policy)
        self.admin.submit(f"{path}/active", active="0")
        self.assertEqual((self.application()["active"], self.count("application_runs", "id=?", manual)), (0, 1))
        since = self.application()["schedule_since"]
        self.admin.submit(f"{path}/active", active="1")
        self.assertEqual(self.application()["active"], 1)
        self.assertGreater(self.application()["schedule_since"], since)

    def test_a_viewer_may_start_a_backup(self):
        response = self.viewer.submit(f"/applications/{self.app_id}/backup")
        self.assertEqual(response.status_code, 303)
        run = self.row("SELECT * FROM application_runs")
        self.assertEqual((run["reason"], run["requested_by"]), ("manual", self.viewer.user_id))
        self.viewer.submit(f"/applications/{self.app_id}/backup")
        self.assertEqual(self.count("application_runs"), 1)

    def test_a_changed_schedule_starts_anew_and_a_changed_name_does_not(self):
        form = {"name": "Neu", "schedule_mode": "times", "schedule_times": "06:00,14:00,22:00", "schedule_hour": 0,
                "schedule_minute": 0, "interval_hours": 12}
        since = self.row("SELECT schedule_since FROM application_policies")["schedule_since"]
        applications.APPLICATION_WAKEUP.clear()
        self.admin.submit(f"/applications/policies/{self.policy}", **form)
        self.assertEqual(self.row("SELECT schedule_since FROM application_policies")["schedule_since"], since)
        self.assertTrue(applications.APPLICATION_WAKEUP.is_set())
        self.admin.submit(f"/applications/policies/{self.policy}", **{**form, "schedule_times": "07:00"})
        self.assertGreater(self.row("SELECT schedule_since FROM application_policies")["schedule_since"], since)

    def test_an_application_overrides_its_policy(self):
        self.assertEqual(self.application()["effective_retention_days"], 7)
        self.admin.submit(f"/applications/{self.app_id}", name="Shop", policy_id=self.policy, retention_days="30")
        self.assertEqual(self.application()["effective_retention_days"], 30)
        self.assertEqual(self.application()["effective_minimum_backups"], 3)
        self.assertEqual(self.admin.submit(f"/applications/{self.app_id}", name="Shop", policy_id=self.policy,
                                           retention_days="0").status_code, 400)

    def test_removing_an_application_keeps_its_backups(self):
        folder = self.store(RUN)
        self.assertEqual(self.admin.submit(f"/applications/policies/{self.policy}/delete").status_code, 409)
        run = self.order("running")
        self.assertEqual(self.admin.submit(f"/applications/{self.app_id}/delete").status_code, 409)
        self.execute("UPDATE application_runs SET status='success' WHERE id=?", run)
        self.assertEqual(self.admin.submit(f"/applications/{self.app_id}/delete").status_code, 303)
        self.assertTrue(folder.is_dir())
        self.assertEqual(self.count("application_sources") + self.count("application_runs"), 0)
        self.assertEqual(self.admin.submit(f"/applications/policies/{self.policy}/delete").status_code, 303)

    def test_a_name_with_backups_of_another_server_is_refused(self):
        self.store(RUN, slug="old")
        with mock.patch.object(applications, "account_ids", return_value=(os.getuid() + 1, os.getgid())):
            response = self.admin.submit("/applications", name="Old", slug="old", client_id=self.agent.id, policy_id=self.policy)
        self.assertEqual(response.status_code, 409)

    def test_a_token_is_shown_once_and_can_be_revoked(self):
        page = self.admin.submit("/api-tokens", name="ci", application_id=str(self.app_id))
        self.assertEqual(page.status_code, 200)
        raw = page.text.split('id="api-token"')[1].split('value="')[1].split('"')[0]
        headers = {"Authorization": f"Bearer {raw}"}
        self.assertEqual(self.client().get("/api/v1/applications/shop", headers=headers).status_code, 200)
        self.assertNotIn(raw, self.admin.get("/api-tokens").text)
        token = self.row("SELECT id FROM api_tokens")["id"]
        self.assertEqual(self.admin.submit(f"/api-tokens/{token}/delete").status_code, 303)
        self.assertEqual(self.client().get("/api/v1/applications/shop", headers=headers).status_code, 401)


class RetentionTests(ApplicationTestCase):
    def places(self):
        return {(row["run_id"], row["target_id"]): row["state"] for row in self.rows("SELECT * FROM backups")}

    def test_only_what_is_old_and_beyond_the_minimum_goes(self):
        names = [run_id(days) for days in (1, 2, 3, 8, 9, 40)]
        folders = [self.store(name, age_days=days) for name, days in zip(names, (1, 2, 3, 8, 9, 40))]
        inventory.housekeeping()
        self.assertEqual([folder.is_dir() for folder in folders], [True, True, True, False, False, False])
        self.assertEqual(set(self.places()), {(name, None) for name in names[:3]})

    def test_the_newest_stay_whatever_their_age(self):
        folders = [self.store(run_id(days), age_days=days) for days in (50, 60, 70, 80)]
        inventory.housekeeping()
        self.assertEqual([folder.is_dir() for folder in folders], [True, True, True, False])

    def test_nothing_goes_with_the_cleanup_off(self):
        self.execute("UPDATE application_policies SET cleanup_enabled=0")
        folders = [self.store(run_id(days), age_days=days) for days in (50, 60, 70, 80)]
        inventory.housekeeping()
        self.assertTrue(all(folder.is_dir() for folder in folders))

    def test_an_unfinished_run_goes_after_two_days_unless_one_is_running(self):
        folder = self.store(RUN, complete=False)
        inventory.housekeeping()
        self.assertEqual(self.places(), {(RUN, None): "incomplete"})
        self.execute("UPDATE backups SET first_seen_at=?", hours_ago(49))
        run = self.order("running")
        inventory.housekeeping()
        self.assertTrue(folder.is_dir())
        self.execute("UPDATE application_runs SET status='failure' WHERE id=?", run)
        inventory.housekeeping()
        self.assertFalse(folder.exists())

    def test_a_read_error_costs_no_backup(self):
        folders = [self.store(run_id(days), age_days=days) for days in (3, 4, 5, 6)]
        inventory.housekeeping()
        self.execute("UPDATE backups SET first_seen_at=?", hours_ago(100))
        self.execute("UPDATE applications SET retention_days=1,minimum_backups_to_keep=3")
        with mock.patch.object(applications, "read_marker", side_effect=OSError(5, "EIO")):
            inventory.housekeeping()
            states = inventory.checker_application_states()["applications"]
        self.assertTrue(all(folder.is_dir() for folder in folders[:3]))
        self.assertIn("EIO", states[0]["index_error"])
        self.assertEqual(backup_check.application_results(states, datetime.now(timezone.utc))[0].status, "ERROR")
        (folders[0] / ".backup-ok").unlink()
        inventory.housekeeping()
        self.assertTrue(folders[0].is_dir())

    def test_only_an_absent_marker_means_incomplete(self):
        self.store(RUN)
        with mock.patch.object(applications.os, "fstat", side_effect=OSError(24, "EMFILE")), self.assertRaises(OSError):
            applications.read_marker("shop", RUN)
        self.assertIsNone(applications.read_marker("shop", "20270101060000009"))

    def test_one_broken_folder_does_not_hide_the_others(self):
        deep = self.store(RUN, slug="other")
        for _ in range(220):
            deep = deep / "d"
        deep.mkdir(parents=True)
        self.add_application("other")
        self.store(RUN)
        states = {item["name"]: item for item in inventory.checker_application_states()["applications"]}
        self.assertIn("verschachtelt", states["other"]["index_error"])
        self.assertEqual((states["shop"]["index_error"], bool(states["shop"]["last_success_at"])), ("", True))
        with mock.patch.object(inventory, "index_all", side_effect=RuntimeError("kaputt")):
            self.assertEqual(inventory.checker_application_states()["applications"][0]["name"], "INVENTAR")

    def test_an_interrupted_deletion_leaves_no_complete_backup(self):
        folder = self.store(RUN)
        inventory.housekeeping()
        with mock.patch.object(inventory.shutil, "rmtree", side_effect=OSError("Strom weg")), self.assertRaises(OSError):
            inventory.remove_backup(self.row("SELECT * FROM backups"))
        self.assertTrue(folder.is_dir())
        self.assertFalse((folder / ".backup-ok").exists())
        inventory.index_local("shop")
        self.assertEqual(self.places(), {(RUN, None): "deleting"})
        self.execute("UPDATE application_policies SET cleanup_enabled=0")
        inventory.housekeeping()
        self.assertFalse(folder.exists())

    def test_foreign_entries_and_links_are_left_alone(self):
        outside = self.scratch / "outside"
        outside.mkdir()
        (outside / "file").write_text("x", encoding="utf-8")
        store = core.HOME_ROOT / "app-backups" / "shop"
        store.mkdir(parents=True)
        (store / run_id(50)).symlink_to(outside)
        (store / "notizen").mkdir()
        inventory.housekeeping()
        self.assertTrue((outside / "file").exists() and (store / "notizen").is_dir())
        self.assertEqual(self.places(), {})


class TargetTestCase(ApplicationTestCase):
    def setUp(self):
        super().setUp()
        self.remote = self.scratch / "remote"
        self.remote.mkdir()
        patcher = mock.patch.dict(storage_adapters.ADAPTERS, {"folder": FolderAdapter})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(setattr, FolderAdapter, "broken", "")
        self.admin = self.session("admin")
        response = self.admin.submit(
            "/storage", name="Extern", adapter="folder", field_root=str(self.remote), field_code="geheim")
        self.assertEqual(response.status_code, 303, response.text)
        self.target = self.row("SELECT id FROM storage_targets")["id"]
        self.execute("UPDATE application_policies SET target_id=?", self.target)

    def rows_of(self, state=None):
        return self.rows("SELECT * FROM backups WHERE ? IS NULL OR state=? ORDER BY run_id", state, state)


class StorageTargetTests(TargetTestCase):
    def test_a_finished_backup_moves_to_the_target(self):
        folder = self.store(RUN)
        unfinished = self.store("20270101060000001", complete=False)
        inventory.housekeeping()
        self.assertFalse(folder.exists())
        self.assertTrue(unfinished.exists())
        self.assertTrue((self.remote / "app-backups" / "shop" / RUN / ".backup-ok").is_file())
        moved = self.rows_of("stored")
        self.assertEqual([(row["run_id"], row["target_id"], row["file_count"]) for row in moved], [(RUN, self.target, 2)])
        self.assertTrue(moved[0]["completed_at"])

    def test_an_application_can_stay_local_or_go_elsewhere(self):
        for override, expected in ((0, None), (None, self.target), (self.target, self.target)):
            with self.subTest(override):
                self.execute("UPDATE applications SET target_override=?", override)
                self.assertEqual(self.application()["effective_target_id"], expected)

    def test_a_failed_transfer_keeps_the_local_backup_and_is_repeated(self):
        folder = self.store(RUN)
        FolderAdapter.broken = "Platte voll"
        inventory.housekeeping()
        self.assertTrue(folder.is_dir())
        self.assertEqual(self.rows_of()[0]["transfer_error"], "Platte voll")
        states = inventory.checker_application_states()
        self.assertEqual(states["applications"][0]["transfer_error"], "Platte voll")
        results = backup_check.application_results(states["applications"], datetime.now(timezone.utc))
        self.assertEqual(results[0].status, "ERROR")
        FolderAdapter.broken = ""
        inventory.housekeeping()
        self.assertFalse(folder.exists())
        self.assertEqual(len(self.rows_of()), 1)

    def test_a_copy_that_does_not_match_never_costs_the_local_one(self):
        folder = self.store(RUN)
        listing = FolderAdapter.list_files

        def short(adapter, path=""):
            return {name: size - 1 if name.endswith(".zst") else size for name, size in listing(adapter, path).items()}

        with mock.patch.object(FolderAdapter, "list_files", short):
            inventory.housekeeping()
        self.assertTrue(folder.is_dir())
        self.assertIn("nicht vollständig", self.rows_of()[0]["transfer_error"])

    def test_a_complete_copy_at_the_target_is_never_overwritten(self):
        self.store(RUN)
        inventory.housekeeping()
        forged = self.store(RUN, size=7)
        inventory.housekeeping()
        self.assertEqual((self.remote / "app-backups" / "shop" / RUN / "database" / "data.sql.zst").stat().st_size, 100)
        self.assertTrue(forged.is_dir())
        self.assertIn("bereits ein anderes", self.rows("SELECT * FROM backups WHERE target_id IS NULL")[0]["transfer_error"])

    def test_a_move_that_was_interrupted_after_the_copy_is_completed(self):
        folder = self.store(RUN)
        shutil.copytree(folder, self.remote / "app-backups" / "shop" / RUN)
        inventory.housekeeping()
        self.assertFalse(folder.exists())
        self.assertEqual([(row["state"], row["target_id"]) for row in self.rows_of()], [("stored", self.target)])

    def test_a_link_in_a_backup_is_not_followed(self):
        secret = self.scratch / "secret"
        secret.write_text("geheim", encoding="utf-8")
        folder = self.store(RUN)
        (folder / "database" / "link").symlink_to(secret)
        inventory.housekeeping()
        self.assertEqual(list(self.remote.rglob("link")), [])
        self.assertIn("Link", self.rows_of()[0]["transfer_error"])

    def test_a_folder_swapped_during_the_copy_does_not_reach_the_target(self):
        folder = self.store(RUN)
        outside = self.scratch / "outside"
        outside.mkdir()
        (outside / "shadow").write_text("geheim", encoding="utf-8")
        upload = FolderAdapter.upload_folder

        def swapped(adapter, source, path, exclude):
            folder.rename(folder.parent / "weg")
            folder.symlink_to(outside)
            upload(adapter, source, path, exclude)

        with mock.patch.object(FolderAdapter, "upload_folder", swapped):
            inventory.housekeeping()
        self.assertEqual(list(self.remote.rglob("shadow")), [])
        self.assertTrue((self.remote / "app-backups" / "shop" / RUN / "database" / "data.sql.zst").is_file())
        self.assertTrue((outside / "shadow").exists())

    def test_an_odd_file_name_does_not_stop_the_worker(self):
        folder = self.store(RUN)
        (folder / os.fsdecode(b"\xff")).write_bytes(b"x")
        self.store(RUN, slug="other")
        self.add_application("other")
        listing = FolderAdapter.list_files
        with mock.patch.object(FolderAdapter, "list_files", lambda adapter, path="": {
                name: size for name, size in listing(adapter, path).items() if name.isprintable()}):
            inventory.housekeeping()
        failed = self.rows("SELECT * FROM backups WHERE slug='shop' AND target_id IS NULL")[0]
        self.assertEqual(failed["transfer_status"], "failed")
        self.assertTrue((self.remote / "app-backups" / "other" / RUN / ".backup-ok").is_file())

    def test_settings_changed_during_a_transfer_count(self):
        self.execute("UPDATE application_policies SET minimum_backups_to_keep=1")
        for days in (1, 30):
            self.store(run_id(days), age_days=days)
        upload = FolderAdapter.upload_folder

        def switched_off(adapter, source, path, exclude):
            self.execute("UPDATE application_policies SET cleanup_enabled=0")
            upload(adapter, source, path, exclude)

        with mock.patch.object(FolderAdapter, "upload_folder", switched_off):
            inventory.housekeeping()
        self.assertEqual(len(self.rows_of("stored")), 2)

    def test_a_reindex_finds_what_was_there_before(self):
        self.store(RUN, root=self.remote / "app-backups")
        self.store("20270101060000001", root=self.remote / "app-backups", slug="vergessen")
        self.store("20270101060000002", root=self.remote / "app-backups", complete=False)
        (self.remote / "fremd.txt").write_text("x", encoding="utf-8")
        inventory.housekeeping()
        self.assertEqual([(row["slug"], row["state"]) for row in self.rows_of()],
                         [("shop", "stored"), ("vergessen", "stored"), ("shop", "incomplete")])
        self.assertIn("vergessen", self.admin.get(f"/storage/{self.target}").text)
        self.assertIn("2 vollständige", self.row("SELECT last_index_message FROM storage_targets")["last_index_message"])

    def test_a_reindex_notices_what_vanished_or_shrank(self):
        names = [run_id(days) for days in (0.1, 0.2, 0.3)]
        for name in names:
            self.store(name)
        inventory.housekeeping()
        shutil.rmtree(self.remote / "app-backups" / "shop" / names[0])
        (self.remote / "app-backups" / "shop" / names[1] / "database" / "data.sql.zst").unlink()
        self.admin.submit(f"/storage/{self.target}/reindex")
        inventory.housekeeping()
        states = {row["run_id"]: row["state"] for row in self.rows_of()}
        self.assertEqual(states, {names[0]: "missing", names[1]: "incomplete", names[2]: "stored"})

    def test_an_unreachable_target_changes_nothing_in_the_inventory(self):
        self.store(RUN)
        inventory.housekeeping()
        FolderAdapter.broken = "keine Verbindung"
        self.execute("UPDATE storage_targets SET reindex_requested=1")
        inventory.housekeeping()
        self.assertEqual([row["state"] for row in self.rows_of()], ["stored"])
        states = inventory.checker_application_states()
        result = backup_check.storage_target_results(states["targets"])[0]
        self.assertEqual((result.user, result.status), ("STORAGE_Extern", "ERROR"))

    def test_the_retention_reaches_the_target(self):
        names = [run_id(days) for days in (1, 2, 3, 30)]
        for name, days in zip(names, (1, 2, 3, 30)):
            self.store(name, age_days=days)
        inventory.housekeeping()
        self.assertEqual(sorted(path.name for path in (self.remote / "app-backups" / "shop").iterdir()), sorted(names[:3]))

    def test_nothing_expires_while_the_target_does_not_answer(self):
        self.execute("UPDATE application_policies SET retention_days=3650")
        names = [run_id(days) for days in (1, 2, 3, 30)]
        for name, days in zip(names, (1, 2, 3, 30)):
            self.store(name, age_days=days)
        inventory.housekeeping()
        self.execute("UPDATE application_policies SET retention_days=7")
        FolderAdapter.broken = "weg"
        inventory.housekeeping()
        self.assertEqual(len(self.rows_of("stored")), 4)
        # Two of the newest are gone at the target, so the old one is one of the three that stay.
        FolderAdapter.broken = ""
        shutil.rmtree(self.remote / "app-backups" / "shop" / names[0])
        inventory.housekeeping()
        self.assertTrue((self.remote / "app-backups" / "shop" / names[3]).is_dir())

    def test_a_secret_stays_when_left_empty_and_is_never_shown(self):
        page = self.admin.get(f"/storage/{self.target}?tab=settings").text
        self.assertNotIn("geheim", page.replace("Geheimes", "").replace("geheimes", ""))
        self.admin.submit(f"/storage/{self.target}", name="Extern", field_root=str(self.remote), field_code="")
        target = self.row("SELECT * FROM storage_targets")
        self.assertEqual(storage_adapters.target_values(target)["code"], "geheim")
        self.assertNotIn("geheim", target["values_ciphertext"])

    def test_the_connection_is_probed_without_leaving_anything(self):
        response = self.admin.submit(f"/storage/{self.target}/test")
        self.assertIn("Ordnung", self.admin.get(response.headers["location"]).text)
        self.assertEqual(list(self.remote.iterdir()), [])

    def test_a_target_in_use_cannot_be_removed(self):
        self.assertEqual(self.admin.submit(f"/storage/{self.target}/delete").status_code, 409)
        self.execute("UPDATE application_policies SET target_id=NULL")
        self.store(RUN, root=self.remote / "app-backups")
        inventory.housekeeping()
        self.assertEqual(self.admin.submit(f"/storage/{self.target}/delete").status_code, 303)
        self.assertEqual(self.count("backups"), 0)
        self.assertTrue((self.remote / "app-backups" / "shop" / RUN).is_dir())

    def test_the_form_follows_the_adapter(self):
        for key in ("sftp", "s3", "folder"):
            page = self.admin.get(f"/storage/new?adapter={key}").text
            for field in storage_adapters.ADAPTERS[key].fields:
                self.assertIn(f'name="field_{field.key}"', page)


class FormerLayoutTests(TargetTestCase):
    """Former releases put the backups directly into the folder of a target."""

    def setUp(self):
        super().setUp()
        self.names = [run_id(days) for days in (0.1, 0.2)]
        for name in self.names:
            self.store(name, root=self.remote)
            self.insert(
                "backups", slug="shop", run_id=name, target_id=self.target, state="stored",
                completed_at=hours_ago(3), size_bytes=self.size(self.remote / "shop" / name), file_count=2,
                first_seen_at=hours_ago(3), seen_at=hours_ago(3))
        self.execute("UPDATE storage_targets SET app_layout=0")

    def size(self, folder):
        return sum(item.stat().st_size for item in folder.rglob("*") if item.is_file())

    def found(self):
        return sorted(str(item.relative_to(self.remote)) for item in self.remote.rglob(".backup-ok"))

    def layout(self):
        return self.row("SELECT app_layout FROM storage_targets")["app_layout"]

    def test_they_move_to_their_place_and_stay_complete(self):
        self.store(RUN)
        inventory.housekeeping()
        self.assertEqual(self.found(), sorted(f"app-backups/shop/{name}/.backup-ok" for name in (*self.names, RUN)))
        self.assertEqual([row["state"] for row in self.rows_of()], ["stored"] * 3)
        self.assertEqual(self.layout(), 1)

    def test_an_interrupted_move_is_completed_and_nothing_else_happens_until_then(self):
        self.execute("UPDATE application_policies SET retention_days=1,minimum_backups_to_keep=1")
        self.execute("UPDATE backups SET completed_at=?", hours_ago(90))
        move, moved = FolderAdapter.move_folder, []

        def once(adapter, source, destination):
            if moved:
                raise storage.StorageError("abgebrochen")
            moved.append(source)
            move(adapter, source, destination)

        with mock.patch.object(FolderAdapter, "move_folder", once):
            inventory.housekeeping()
        self.assertEqual(len(self.found()), 2)
        self.assertEqual([row["state"] for row in self.rows_of()], ["stored"] * 2)
        self.assertEqual(self.layout(), 0)
        inventory.housekeeping()
        # Now the retention may do its work as well.
        self.assertEqual(self.found(), [f"app-backups/shop/{self.names[0]}/.backup-ok"])

    def test_the_copies_of_servers_stay_where_they_are(self):
        self.execute("UPDATE clients SET username='web'")
        for account in ("backup_gone", "web"):
            self.store(RUN, slug=account, root=self.remote)
        inventory.housekeeping()
        self.assertEqual(self.layout(), 1)
        self.assertEqual(self.found(), sorted([
            *(f"app-backups/shop/{name}/.backup-ok" for name in self.names),
            f"backup_gone/{RUN}/.backup-ok", f"web/{RUN}/.backup-ok"]))

    def test_what_is_not_a_backup_stays_where_it_is(self):
        (self.remote / "shop" / "notiz.txt").write_text("x", encoding="utf-8")
        (self.remote / "backup_web" / RUN[:14]).mkdir(parents=True)
        (self.remote / "backup_web" / RUN[:14] / "etc.tar.zst").write_text("x", encoding="utf-8")
        inventory.housekeeping()
        self.assertTrue((self.remote / "shop" / "notiz.txt").is_file())
        self.assertTrue((self.remote / "backup_web" / RUN[:14] / "etc.tar.zst").is_file())



class SharedTargetTests(ApplicationTestCase):
    """A target that holds copies of servers as well, with very many files."""

    def setUp(self):
        super().setUp()
        self.target = self.add_storage_target("Box")
        self.adapter = mock.MagicMock()
        self.adapter.__enter__.return_value = self.adapter
        self.adapter.list_files.return_value = {}
        self.adapter.usage.return_value = 77
        self.adapter.space.return_value = None
        self.adapter.transfer_method.return_value = "rsync"
        self.patch(inventory, "connect", return_value=self.adapter)

    def copied(self, **columns):
        self.read = self.patch(inventory.server_copies, "index_target", return_value=3)
        self.add_server_copy(self.target, next_run_at=hours_ahead(5), **columns)

    def target_row(self):
        return self.row("SELECT * FROM storage_targets")

    def test_only_the_store_of_the_applications_is_listed(self):
        self.execute("UPDATE application_policies SET target_id=?", self.target)
        inventory.housekeeping()
        self.assertEqual([call.args for call in self.adapter.list_files.call_args_list], [("app-backups",)])
        self.assertEqual(self.target_row()["used_bytes"], 77)

    def test_the_copies_measure_it_already(self):
        self.copied()
        self.execute("UPDATE application_policies SET target_id=?", self.target)
        for measured, calls in ((hours_ago(30), 0), (hours_ago(200), 1)):
            self.adapter.usage.reset_mock()
            self.execute("UPDATE storage_targets SET used_bytes=5,used_checked_at=?,last_index_at=NULL", measured)
            inventory.housekeeping()
            self.assertEqual(self.adapter.usage.call_count, calls)
            self.assertEqual(self.target_row()["used_bytes"], 77 if calls else 5)

    def test_the_servers_at_a_target_are_read_with_it(self):
        self.copied()
        inventory.housekeeping()
        self.assertEqual([call.args[0]["id"] for call in self.read.call_args_list], [self.target])
        self.assertEqual(self.target_row()["last_index_message"], "3 vollständige Backups")

    def test_servers_that_cannot_be_read_do_not_hold_up_the_applications(self):
        self.copied()
        self.read.side_effect = RuntimeError("keine Shell")
        self.adapter.list_files.return_value = {"shop/20261231060000000/data": 5}
        inventory.housekeeping()
        row = self.target_row()
        self.assertEqual((row["last_index_status"], row["used_bytes"]), ("error", 77))
        self.assertIn("keine Shell", row["last_index_message"])
        self.assertEqual(self.count("backups", "slug='shop'"), 1)

    def test_a_target_no_application_uses_is_read_on_request_only(self):
        inventory.housekeeping()
        self.adapter.list_files.assert_not_called()
        self.execute("UPDATE storage_targets SET reindex_requested=1")
        inventory.housekeeping()
        self.assertEqual(self.target_row()["last_index_status"], "ok")
        # The checker has nothing to watch there.
        self.assertEqual(inventory.checker_application_states()["targets"], [])


class CopyTests(ApplicationTestCase):
    """Backups that lie at a main place and are copied from there to further targets."""

    def setUp(self):
        super().setUp()
        patcher = mock.patch.dict(storage_adapters.ADAPTERS, {"folder": FolderAdapter})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(FolderAdapter.offline.clear)
        self.admin = self.session("admin")
        self.ids, self.roots = {}, {}
        for name in ("Haupt", "Zwei", "Drei"):
            self.roots[name] = self.scratch / name
            self.roots[name].mkdir()
            self.admin.submit("/storage", name=name, adapter="folder", field_root=str(self.roots[name]), field_code="x")
            self.ids[name] = self.row("SELECT id FROM storage_targets WHERE name=?", name)["id"]

    def configure(self, main="Haupt", copies=("Zwei", "Drei")):
        self.execute("UPDATE application_policies SET target_id=?", self.ids.get(main))
        self.execute("DELETE FROM application_policy_copies")
        for name in copies:
            self.execute("INSERT INTO application_policy_copies(policy_id,target_id) VALUES(?,?)", self.policy, self.ids[name])

    def places(self, state="stored"):
        found = {}
        for row in self.rows("SELECT b.run_id,t.name FROM backups b LEFT JOIN storage_targets t "
                             "ON t.id=b.target_id WHERE state=? ORDER BY t.name", state):
            found.setdefault(row["run_id"], []).append(row["name"])
        return found

    def errors(self):
        return [row["transfer_error"] for row in self.rows("SELECT * FROM backups WHERE transfer_error<>''")]

    def test_a_backup_goes_to_the_main_target_and_to_every_copy(self):
        self.configure()
        folder = self.store(RUN)
        with mock.patch.object(FolderAdapter, "download_folder", side_effect=AssertionError("noch hier")):
            inventory.housekeeping()
        self.assertFalse(folder.exists())
        self.assertEqual(self.places(), {RUN: ["Drei", "Haupt", "Zwei"]})
        for root in self.roots.values():
            self.assertTrue((root / "app-backups" / "shop" / RUN / ".backup-ok").is_file())
        self.assertEqual(self.errors(), [])

    def test_this_host_can_be_the_main_place(self):
        self.configure(main=None, copies=("Zwei",))
        folder = self.store(RUN)
        inventory.housekeeping()
        self.assertTrue(folder.is_dir())
        self.assertEqual(self.places(), {RUN: [None, "Zwei"]})

    def test_a_new_copy_target_gets_what_is_already_there(self):
        self.configure(copies=())
        for days in (1, 2):
            self.store(run_id(days), age_days=days)
        inventory.housekeeping()
        self.assertEqual(set(map(tuple, self.places().values())), {("Haupt",)})
        self.configure(copies=("Zwei",))
        inventory.housekeeping()
        self.assertEqual(set(map(tuple, self.places().values())), {("Haupt", "Zwei")})
        self.assertEqual((self.roots["Zwei"] / "app-backups" / "shop" / run_id(1) / "database" / "data.sql.zst").stat().st_size, 100)
        self.assertFalse((applications.application_directory("shop").parent / ".transfer").exists())

    def test_a_copy_target_that_is_down_holds_up_nobody_and_is_made_up_for(self):
        self.configure()
        FolderAdapter.offline.add(str(self.roots["Zwei"]))
        folder = self.store(RUN)
        with mock.patch.object(FolderAdapter, "download_folder", side_effect=AssertionError("vergeblich")):
            inventory.housekeeping()
        self.assertFalse(folder.exists())
        self.assertEqual(self.places(), {RUN: ["Drei", "Haupt"]})
        self.assertEqual(self.errors(), ["Kopie nach Zwei: nicht erreichbar"])
        states = inventory.checker_application_states()["applications"]
        result = backup_check.application_results(states, datetime.now(timezone.utc))[0]
        self.assertEqual(result.status, "ERROR")
        self.assertIn("Kopie nach Zwei", result.detail)
        FolderAdapter.offline.clear()
        inventory.housekeeping()
        self.assertEqual(self.places(), {RUN: ["Drei", "Haupt", "Zwei"]})
        self.assertEqual(self.errors(), [])

    def test_an_error_ends_with_the_copy_it_was_about(self):
        self.configure()
        FolderAdapter.offline.add(str(self.roots["Zwei"]))
        self.store(RUN)
        inventory.housekeeping()
        self.configure(copies=("Drei",))
        inventory.housekeeping()
        self.assertEqual(self.errors(), [])

    def test_the_main_target_comes_first(self):
        self.configure()
        FolderAdapter.offline.add(str(self.roots["Haupt"]))
        folder = self.store(RUN)
        inventory.housekeeping()
        self.assertTrue(folder.is_dir())
        self.assertEqual(self.places(), {RUN: [None]})
        self.assertEqual(self.errors(), ["nicht erreichbar"])

    def test_a_lost_copy_is_made_again(self):
        self.configure(copies=("Zwei",))
        self.store(RUN)
        inventory.housekeeping()
        shutil.rmtree(self.roots["Zwei"] / "app-backups" / "shop")
        self.execute("UPDATE storage_targets SET reindex_requested=1")
        inventory.housekeeping()
        self.assertEqual(self.places("missing"), {RUN: ["Zwei"]})
        inventory.housekeeping()
        self.assertEqual(self.places(), {RUN: ["Haupt", "Zwei"]})

    def test_a_backup_that_changed_at_the_main_target_is_not_spread(self):
        self.configure(copies=())
        self.store(RUN)
        inventory.housekeeping()
        (self.roots["Haupt"] / "app-backups" / "shop" / RUN / "database" / "data.sql.zst").write_bytes(b"x")
        self.configure(copies=("Zwei",))
        inventory.housekeeping()
        self.assertFalse((self.roots["Zwei"] / "app-backups" / "shop").exists())
        self.assertIn("verändert", self.errors()[0])

    def test_a_full_disk_here_is_named(self):
        self.configure(copies=())
        self.store(RUN)
        inventory.housekeeping()
        self.configure(copies=("Zwei",))
        with mock.patch.object(inventory.shutil, "disk_usage", return_value=mock.Mock(free=10)):
            inventory.housekeeping()
        self.assertIn("frei", self.errors()[0])
        self.assertEqual(self.places(), {RUN: ["Haupt"]})

    def test_retention_counts_a_backup_once_and_empties_every_place(self):
        self.configure()
        self.execute("UPDATE application_policies SET retention_days=7,minimum_backups_to_keep=2")
        for days in (1, 20, 30):
            self.store(run_id(days), age_days=days)
        inventory.housekeeping()
        self.assertEqual(self.places(), {run_id(days): ["Drei", "Haupt", "Zwei"] for days in (1, 20)})
        self.assertFalse((self.roots["Zwei"] / "app-backups" / "shop" / run_id(30)).exists())

    def test_an_unreachable_copy_does_not_stop_the_cleanup_elsewhere(self):
        self.configure(copies=("Zwei",))
        self.execute("UPDATE application_policies SET retention_days=90,minimum_backups_to_keep=1")
        for days in (1, 30):
            self.store(run_id(days), age_days=days)
        inventory.housekeeping()
        self.execute("UPDATE application_policies SET retention_days=7")
        FolderAdapter.offline.add(str(self.roots["Zwei"]))
        inventory.housekeeping()
        self.assertEqual(self.places(), {run_id(1): ["Haupt", "Zwei"], run_id(30): ["Zwei"]})
        FolderAdapter.offline.clear()
        inventory.housekeeping()
        self.assertEqual(self.places(), {run_id(1): ["Haupt", "Zwei"]})

    def test_what_expires_is_not_copied_any_more(self):
        self.configure(copies=())
        self.execute("UPDATE application_policies SET retention_days=90,minimum_backups_to_keep=1")
        for days in (1, 30):
            self.store(run_id(days), age_days=days)
        inventory.housekeeping()
        self.execute("UPDATE application_policies SET retention_days=7")
        self.configure(copies=("Zwei",))
        copied = []
        upload = FolderAdapter.upload_folder
        with mock.patch.object(FolderAdapter, "upload_folder", lambda adapter, source, path, exclude: (
                copied.append(path), upload(adapter, source, path, exclude))):
            inventory.housekeeping()
        self.assertEqual(copied, [f"app-backups/shop/{run_id(1)}"])

    def usage(self, name):
        return self.row("SELECT * FROM storage_targets WHERE name=?", name)

    def test_the_usage_follows_every_copy_and_deletion(self):
        self.configure()
        (self.roots["Zwei"] / "fremd.bin").write_bytes(b"x" * 1000)
        inventory.housekeeping()
        self.assertEqual((self.usage("Haupt")["used_bytes"], self.usage("Zwei")["used_bytes"]), (0, 1000))
        for days in (1, 30):
            self.store(run_id(days), age_days=days)
        self.execute("UPDATE application_policies SET retention_days=7,minimum_backups_to_keep=1")
        inventory.housekeeping()
        for name in ("Haupt", "Zwei"):
            real = sum(item.stat().st_size for item in self.roots[name].rglob("*") if item.is_file())
            self.assertEqual(self.usage(name)["used_bytes"], real, name)
        self.assertIsNotNone(self.usage("Haupt")["used_checked_at"])

    def test_a_backup_beyond_the_limit_stays_where_it_is(self):
        self.configure()
        self.execute("UPDATE storage_targets SET quota_bytes=150 WHERE name='Zwei'")
        self.store(RUN)
        inventory.housekeeping()
        self.assertEqual(self.places(), {RUN: ["Drei", "Haupt"]})
        self.assertIn("Kopie nach Zwei: Das Kontingent von 150 B reicht nicht", self.errors()[0])
        self.assertEqual(list(self.roots["Zwei"].rglob("*")), [])
        self.execute("UPDATE storage_targets SET quota_bytes=NULL")
        inventory.housekeeping()
        self.assertEqual(self.places(), {RUN: ["Drei", "Haupt", "Zwei"]})

    def test_a_complete_copy_needs_no_room(self):
        self.configure(copies=())
        folder = self.store(RUN)
        shutil.copytree(folder, self.roots["Haupt"] / "app-backups" / "shop" / RUN)
        self.execute("UPDATE storage_targets SET quota_bytes=1,used_bytes=5000")
        inventory.housekeeping()
        self.assertEqual(self.places(), {RUN: ["Haupt"]})

    def test_a_full_disk_at_the_target_is_noticed_before_the_copy(self):
        self.configure(copies=())
        folder = self.store(RUN)
        with mock.patch.object(FolderAdapter, "disk", (1000, 50)):
            inventory.housekeeping()
        self.assertTrue(folder.is_dir())
        self.assertIn("nur 50 B frei", self.errors()[0])
        self.assertEqual((self.usage("Haupt")["total_bytes"], self.usage("Haupt")["free_bytes"]), (1000, 50))

    def test_room_made_by_the_cleanup_is_used_at_once(self):
        self.configure(copies=())
        self.execute("UPDATE application_policies SET retention_days=90,minimum_backups_to_keep=1")
        self.store(run_id(30), age_days=30)
        inventory.housekeeping()
        size = self.usage("Haupt")["used_bytes"]
        self.execute("UPDATE storage_targets SET quota_bytes=?", size + 10)
        self.execute("UPDATE application_policies SET retention_days=7")
        self.store(run_id(1), age_days=1)
        applications.APPLICATION_WAKEUP.clear()
        self.addCleanup(applications.APPLICATION_WAKEUP.clear)
        inventory.housekeeping()
        self.assertEqual(self.places(), {run_id(1): [None]})
        self.assertTrue(applications.APPLICATION_WAKEUP.is_set())
        applications.APPLICATION_WAKEUP.clear()
        inventory.housekeeping()
        self.assertEqual(self.places(), {run_id(1): ["Haupt"]})
        self.assertFalse(applications.APPLICATION_WAKEUP.is_set())

    def test_the_form_sets_the_limit_and_the_pages_show_it(self):
        path = f"/storage/{self.ids['Zwei']}"
        fields = dict(name="Zwei", field_root=str(self.roots["Zwei"]))
        self.assertEqual(self.admin.submit(path, quota_gb="1,5", **fields).status_code, 303)
        self.assertEqual(self.usage("Zwei")["quota_bytes"], 1536 * 1024 ** 2)
        self.assertEqual(self.admin.submit(path, quota_gb="viel", **fields).status_code, 400)
        self.assertIn('name="quota_gb" value="1.5"', self.admin.get(path + "?tab=settings").text)
        self.execute("UPDATE storage_targets SET used_bytes=?,used_checked_at=? WHERE name='Zwei'", 3 * 1024 ** 3, hours_ago(1))
        for page in (path, "/storage"):
            self.assertIn("Kontingent überschritten", self.admin.get(page).text)
        result = {item.user: item for item in backup_check.storage_target_results([
            {**dict(self.usage("Zwei")), "status": "ok", "message": "1 vollständige Backups"}])}["STORAGE_Zwei"]
        self.assertEqual(result.status, "ERROR")
        self.assertIn("3.00 GB von 1.50 GB", result.detail)
        # Another folder was never measured.
        self.admin.submit(path, quota_gb="", name="Zwei", field_root=str(self.scratch / "neu"))
        self.assertEqual((self.usage("Zwei")["quota_bytes"], self.usage("Zwei")["used_bytes"]), (None, None))

    def test_without_a_quota_the_disk_is_called_that_of_the_server(self):
        path = f"/storage/{self.ids['Zwei']}"
        self.execute("UPDATE storage_targets SET used_bytes=?,total_bytes=?,free_bytes=?,transfer_method='rsync'",
                     1024 ** 3, 235 * 1024 ** 4, 112 * 1024 ** 4)
        page = self.admin.get(path).text
        self.assertIn("Ganzer Server: 112.00 TB frei von 235.00 TB", page)
        self.assertIn("vom Server unterstützt", page)
        self.execute("UPDATE storage_targets SET quota_bytes=?", 500 * 1024 ** 3)
        for page in (self.admin.get(path).text, self.admin.get("/storage").text):
            self.assertIn("1.00 GB von 500.00 GB", page)
            self.assertIn("499.00 GB frei (99.8 %)", page)
            self.assertNotIn("235.00 TB", page)

    def test_the_way_of_the_transfer_is_noted(self):
        with mock.patch.object(FolderAdapter, "transfer_method", return_value="rsync"):
            self.execute("UPDATE storage_targets SET reindex_requested=1 WHERE name='Haupt'")
            inventory.housekeeping()
            self.assertEqual(self.usage("Haupt")["transfer_method"], "rsync")
            response = self.admin.submit(f"/storage/{self.ids['Drei']}/test")
        self.assertIn("rsync", response.headers["location"])
        self.assertEqual(self.usage("Drei")["transfer_method"], "rsync")

    def test_an_older_database_gets_the_columns(self):
        for column in ("transfer_method", "used_bytes", "used_checked_at", "quota_bytes", "total_bytes", "free_bytes", "space_checked_at"):
            self.execute(f"ALTER TABLE storage_targets DROP COLUMN {column}")
        core.init_db()
        self.assertIsNone(self.usage("Haupt")["quota_bytes"])
        self.assertEqual(self.usage("Haupt")["reindex_requested"], 1)
        self.assertEqual(len(self.rows("SELECT * FROM storage_targets")), 3)

    def test_the_storage_tab_sets_main_place_and_copies(self):
        policy = f"/applications/policies/{self.policy}"
        main, second, third = (str(self.ids[name]) for name in ("Haupt", "Zwei", "Drei"))
        self.assertIn("hat keine Kopie", self.admin.get(f"{policy}?tab=storage").text)
        self.assertEqual(self.admin.submit(f"{policy}/target", target_id=main).status_code, 303)
        # The main target is no copy of itself.
        self.assertEqual(self.admin.submit(f"{policy}/copies", target_id=main).status_code, 409)
        response = self.admin.submit(
            f"{policy}/copies", target_id=second, every_value=2, every_unit="days", keep="days", keep_days=90, keep_minimum=5)
        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(self.admin.submit(f"{policy}/copies", target_id=second).status_code, 409)
        copy = self.row("SELECT * FROM application_policy_copies")
        self.assertEqual(
            (copy["target_id"], copy["every_hours"], copy["keep"], copy["keep_days"], copy["keep_minimum"]),
            (self.ids["Zwei"], 48, "days", 90, 5))
        page = self.admin.get(f"{policy}?tab=storage").text
        self.assertIn("Alle 2 Tage, 90 Tage, mindestens 5 Stände", page)
        self.assertNotIn("hat keine Kopie", page)
        for path in (policy, f"/applications/{self.app_id}", "/policies?tab=applications"):
            self.assertIn("Kopien auf Zwei", self.admin.get(path).text, path)
        self.assertEqual(self.admin.submit(f"/storage/{second}/delete").status_code, 409)
        # Saving the other settings leaves the storage alone.
        fields = dict(name="Dreimal", schedule_mode="times", schedule_times="06:00", retention_days=7, minimum_backups_to_keep=3)
        self.assertEqual(self.admin.submit(policy, **fields).status_code, 303)
        self.assertEqual(self.row("SELECT target_id FROM application_policies")["target_id"], self.ids["Haupt"])
        self.assertEqual(self.count("application_policy_copies"), 1)
        # A copy that becomes the main place stops being one.
        self.admin.submit(f"{policy}/target", target_id=second)
        self.assertEqual(self.count("application_policy_copies"), 0)
        self.admin.submit(f"{policy}/copies", target_id=third)
        self.admin.submit(f"{policy}/copies/{third}/delete")
        self.assertEqual(self.count("application_policy_copies"), 0)
        self.assertEqual(self.admin.submit(f"/storage/{third}/delete").status_code, 303)

    def test_a_copy_keeps_to_its_rhythm(self):
        self.configure(copies=("Zwei",))
        self.execute("UPDATE application_policy_copies SET every_hours=24")
        first, second = run_id(2), run_id(1)
        self.store(first, age_days=2)
        inventory.housekeeping()
        self.store(second)
        inventory.housekeeping()
        self.assertEqual(self.places(), {first: ["Haupt", "Zwei"], second: ["Haupt"]})
        self.execute("UPDATE application_policy_copies SET every_hours=0")
        inventory.housekeeping()
        self.assertEqual(self.places()[second], ["Haupt", "Zwei"])

    def test_a_copy_that_keeps_the_newest_only_drops_the_older(self):
        self.configure()
        self.execute("UPDATE application_policy_copies SET keep='latest' WHERE target_id=?", self.ids["Zwei"])
        first, second = run_id(2), run_id(1)
        for run, days in ((first, 2), (second, 1)):
            self.store(run, age_days=days)
            inventory.housekeeping()
        inventory.housekeeping()
        self.assertEqual(self.places(), {first: ["Drei", "Haupt"], second: ["Drei", "Haupt", "Zwei"]})

    def test_a_former_main_place_keeps_what_lies_nowhere_else(self):
        runs = [run_id(days) for days in (4, 3, 2)]
        self.configure(copies=())
        for run, days in zip(runs, (4, 3, 2)):
            self.store(run, age_days=days)
        inventory.housekeeping()
        self.configure("Zwei", ("Haupt",))
        self.execute("UPDATE application_policy_copies SET keep='latest'")
        self.execute("UPDATE application_policies SET retention_days=90")
        self.store(RUN)
        inventory.housekeeping()
        inventory.housekeeping()
        self.assertEqual(self.places(), {**{run: ["Haupt"] for run in runs}, RUN: ["Haupt", "Zwei"]})
        # Once the application would have dropped them, they go there as well.
        self.execute("UPDATE application_policies SET retention_days=1,minimum_backups_to_keep=1")
        inventory.housekeeping()
        self.assertEqual(self.places(), {RUN: ["Haupt", "Zwei"]})

    def test_what_failed_in_a_round_is_made_up_for_before_the_next(self):
        runs = [run_id(days) for days in (3, 2, 1)]
        self.configure(copies=())
        for run, days in zip(runs, (3, 2, 1)):
            self.store(run, age_days=days)
        inventory.housekeeping()
        self.configure(copies=("Zwei",))
        self.execute("UPDATE application_policy_copies SET every_hours=168")
        upload = FolderAdapter.upload_folder

        def newest_only(adapter, source, path, exclude):
            if not path.endswith(runs[-1]):
                raise storage.StorageError("Leitung weg")
            upload(adapter, source, path, exclude)

        with mock.patch.object(FolderAdapter, "upload_folder", newest_only):
            inventory.housekeeping()
        self.assertEqual(self.places()[runs[0]], ["Haupt"])
        # Newer than the others on every day this test may run.
        latest = run_id(0)
        self.store(latest)
        inventory.housekeeping()
        self.assertEqual(self.places(), {**{run: ["Haupt", "Zwei"] for run in runs}, latest: ["Haupt"]})
        self.assertEqual(self.errors(), [])

    def test_a_held_target_gets_and_loses_nothing(self):
        self.configure(copies=("Zwei",))
        self.execute("UPDATE storage_targets SET paused=1 WHERE name='Zwei'")
        self.store(RUN)
        inventory.housekeeping()
        self.assertEqual(self.places(), {RUN: ["Haupt"]})
        self.assertEqual(self.errors(), [])
        self.execute("UPDATE storage_targets SET paused=0")
        inventory.housekeeping()
        self.assertEqual(self.places(), {RUN: ["Haupt", "Zwei"]})


class RcloneAdapterTests(unittest.TestCase):
    KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----"

    def sftp(self, **values):
        return storage_adapters.checked_values(storage_rclone.SftpAdapter, {
            "host": "Box.example.com", "username": "u1-sub2", "path": "/srv/raven/", "login": "key",
            "private_key": self.KEY, **values,
        })

    def s3(self, **values):
        return storage_adapters.checked_values(storage_rclone.S3Adapter, {
            "endpoint": "https://s3.example.com/", "bucket": "raven-apps", "path": "/a/b/", "access_key_id": "AK",
            "secret_access_key": "SK", **values,
        })

    def test_values_are_normalised(self):
        values = self.sftp()
        self.assertEqual((values["host"], values["port"], values["path"]), ("box.example.com", "22", "/srv/raven"))
        self.assertNotIn("password", values)
        self.assertEqual(storage_rclone.SftpAdapter.address(values), "u1-sub2@box.example.com:/srv/raven")
        self.assertEqual(storage_rclone.S3Adapter.address(self.s3()), "s3://raven-apps/a/b (https://s3.example.com)")

    def test_unusable_values_are_refused(self):
        for change in ({"host": "a b"}, {"port": "0"}, {"port": "²"}, {"path": "/"}, {"path": "../x"}, {"path": "/a b"},
                       {"username": "-x"}, {"private_key": "x"}, {"login": "password"}, {"login": "x"}):
            with self.subTest(change), self.assertRaises(ValueError):
                self.sftp(**change)
        for change in ({"endpoint": "s3.example.com"}, {"endpoint": ""}, {"bucket": "A"}, {"path": "a/../b"},
                       {"secret_access_key": ""}, {"access_key_id": "a\nb"}):
            with self.subTest(change), self.assertRaises(ValueError):
                self.s3(**change)

    def test_secrets_travel_in_the_environment_only(self):
        seen = []

        def popen(command, **kwargs):
            seen.append((command, kwargs["env"]))
            kwargs["stdout"].write(b"[]")
            return mock.Mock(wait=mock.Mock(return_value=0), poll=mock.Mock(return_value=0))

        with mock.patch.object(storage_rclone.subprocess, "Popen", side_effect=popen):
            with storage_rclone.S3Adapter(self.s3(), bandwidth_mbytes=8) as adapter:
                adapter.list_files("shop")
            with storage_rclone.SftpAdapter(self.sftp(), pin="box ssh-ed25519 AAAA") as adapter:
                adapter.delete_folder("shop/1")
                with self.assertRaises(storage.StorageError):
                    adapter.delete_folder("")
        self.assertIn("raven:raven-apps/a/b/shop", seen[0][0])
        self.assertIn("--bwlimit=8M", seen[0][0])
        self.assertIn("raven:/srv/raven/shop/1", seen[1][0])
        self.assertEqual(seen[0][1]["RCLONE_CONFIG_RAVEN_SECRET_ACCESS_KEY"], "SK")
        for command, _environment in seen:
            self.assertFalse([part for part in command if "SK" in part or "PRIVATE" in part])

    def test_a_failure_is_told_without_the_clock_of_rclone(self):
        def popen(command, **kwargs):
            kwargs["stderr"].write("2027/01/01 12:00:00 NOTICE: erst\n2027/01/01 12:00:01 Failed to copy: voll\n".encode())
            return mock.Mock(wait=mock.Mock(return_value=1), poll=mock.Mock(return_value=1))

        with mock.patch.object(storage_rclone.subprocess, "Popen", side_effect=popen), \
                storage_rclone.S3Adapter(self.s3()) as adapter, self.assertRaises(storage.StorageError) as caught:
            adapter.list_files("shop")
        self.assertEqual(str(caught.exception), "Failed to copy: voll")

    def test_without_a_pinned_key_nothing_is_sent(self):
        with self.assertRaises(storage.StorageError), storage_rclone.SftpAdapter(self.sftp()):
            pass


class RsyncTests(unittest.TestCase):
    """An SFTP server that can also do rsync, played by a stand-in for both programs."""

    sftp = RcloneAdapterTests.sftp
    KEY = RcloneAdapterTests.KEY

    def setUp(self):
        self.calls, self.failing, self.listing = [], {}, "-rw-------   5 2027/01/01 12:00:00 rsync\n"
        self.files = {}
        patcher = mock.patch.object(storage_rclone.subprocess, "Popen", side_effect=self.popen)
        patcher.start()
        self.addCleanup(patcher.stop)

    def popen(self, command, **kwargs):
        rsync = command[0] == storage_rclone.RSYNC
        what = ("list" if "--list-only" in command else "rsync") if rsync \
            else "ssh" if command[0] == "/usr/bin/ssh" else command[1]
        self.calls.append((what, command, kwargs["env"]))
        if what == "list":
            kwargs["stdout"].write(self.listing.encode())
            ssh = shlex.split(command[command.index("-e") + 1])
            folder = Path(ssh[ssh.index("-i") + 1]).parent
            self.files = {item.name: (oct(item.stat().st_mode & 0o777), item.read_text()) for item in folder.iterdir()}
            self.folder = folder
        if what in {"ssh", "size"}:
            kwargs["stdout"].write(self.answer if what == "ssh" else b'{"count":1,"bytes":12}')
        code = self.failing.get(what, 0)
        if code:
            kwargs["stderr"].write(b"rsync: command not found\nrsync error: unexplained\n")
        return mock.Mock(wait=mock.Mock(return_value=code), poll=mock.Mock(return_value=code))

    def connection(self, **values):
        return storage_rclone.SftpAdapter(
            self.sftp(**values), pin="box ssh-ed25519 AAAA", bandwidth_mbytes=8)

    def names(self):
        return [name for name, _command, _environment in self.calls]

    def test_folders_go_by_rsync_if_the_server_can(self):
        with self.connection() as adapter:
            adapter.upload_folder("/src", "shop/1", ".backup-ok")
            adapter.download_folder("shop/1", "/out")
            self.assertEqual(adapter.transfer_method(), "rsync")
        self.assertEqual(self.names(), ["rcat", "list", "purge", "mkdir", "rsync", "rsync"])
        up, down = (command for name, command, _environment in self.calls if name == "rsync")
        self.assertEqual(up[-3:], ["/src/", "box.example.com:/srv/raven/shop/1/", "--bwlimit=8M"])
        self.assertIn("--exclude=/.backup-ok", up)
        self.assertEqual(down[-3:-1], ["box.example.com:/srv/raven/shop/1/", "/out/"])
        self.assertEqual(self.files["key"], ("0o600", self.KEY + "\n"))
        self.assertFalse(self.folder.exists())

    def test_a_server_without_rsync_is_served_by_sftp(self):
        for failing, listing in (({"list": 127}, ""), ({}, "-rw------- 5 2027/01/01 12:00:00 anderes\n")):
            with self.subTest(failing):
                self.calls, self.failing, self.listing = [], failing, listing
                with self.connection() as adapter:
                    adapter.upload_folder("/src", "shop/1", ".backup-ok")
                    adapter.download_folder("shop/1", "/out")
                    self.assertEqual(adapter.transfer_method(), "SFTP")
                self.assertEqual(self.names(), ["rcat", "list", "purge", "copy", "copy"])

    def test_sftp_takes_over_when_rsync_breaks_off(self):
        self.failing = {"rsync": 12}
        with self.connection() as adapter, self.assertLogs("backup-portal", "WARNING") as logs:
            adapter.upload_folder("/src", "shop/1", ".backup-ok")
            adapter.upload_folder("/src", "shop/2", ".backup-ok")
        self.assertEqual(self.names(), ["rcat", "list", "purge", "mkdir", "rsync", "copy", "copy"])
        self.assertIn("rsync: command not found", logs.output[0])

    def test_the_server_counts_what_lies_there(self):
        for failing, answer, used, names in (
            ({}, b"4096\t/srv/raven\n", 4096, ["ssh"]), ({"ssh": 1}, b"", 12, ["ssh", "size"]),
            # A server that only offers SFTP may say so and report success.
            ({}, b"This service allows sftp connections only.\n", 12, ["ssh", "size"]),
        ):
            with self.subTest(answer):
                self.calls, self.failing, self.answer = [], failing, answer
                with self.connection() as adapter:
                    self.assertEqual(adapter.usage(), used)
                self.assertEqual(self.names(), names)
                self.assertEqual(self.calls[0][1][-2:], ["box.example.com", "du -s -B1 -- /srv/raven/"])

    def test_a_folder_is_renamed_on_the_server(self):
        with self.connection() as adapter:
            adapter.move_folder("shop/1", "app-backups/shop/1")
        self.assertEqual(self.names(), ["moveto", "rmdir"])
        self.assertEqual(self.calls[0][1][2:4], ["raven:/srv/raven/shop/1", "raven:/srv/raven/app-backups/shop/1"])
        self.assertEqual(self.calls[1][1][2], "raven:/srv/raven/shop")

    def test_a_password_goes_to_ssh_through_the_environment(self):
        with mock.patch.object(storage_rclone, "obscured", return_value="verschleiert"), \
                self.connection(login="password", password="geheim $x", path="raven") as adapter:
            self.assertTrue(adapter.can_rsync())
        _name, command, environment = next(call for call in self.calls if call[0] == "list")
        self.assertEqual(environment["RAVEN_STORAGE_PASSWORD"], "geheim $x")
        self.assertNotIn("geheim", " ".join(command) + str(self.files))
        self.assertEqual(self.files["password"][0], "0o700")
        self.assertIn("box.example.com:./raven/raven-test-", command[-2])

    def test_a_shutdown_ends_the_transfer_for_good(self):
        with self.connection() as adapter:
            adapter.rsync = True
            with mock.patch.object(adapter, "run_rsync", side_effect=storage.StorageStopped("Ende")), \
                    self.assertRaises(storage.StorageStopped):
                adapter.download_folder("shop/1", "/out")
        self.assertEqual(self.names(), [])


class DetectTests(ApplicationTestCase):
    """The button that asks an SFTP server for the home of the user."""

    FORM = {
        "adapter": "sftp", "field": "path", "field_host": "box.example.com", "field_port": "22", "field_username": "u1",
        "field_login": "key", "field_private_key": RcloneAdapterTests.KEY, "field_path": "",
    }
    LOG = (
        '2027/01/01 12:00:00 DEBUG : Setting key_pem="GEHEIM" for "raven" from environment variable\n'
        '2027/01/01 12:00:01 DEBUG : sftp://u1@box/: Relative path resolved to "%s"\n'
    )

    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")
        self.home, self.status, self.pins, self.detail = "/home/u1", 0, [], None
        patchers = (
            mock.patch.object(storage_rclone.SftpAdapter, "fetch_pin", side_effect=self.fetch_pin),
            mock.patch.object(storage_rclone.SftpAdapter, "execute", autospec=True, side_effect=self.rclone),
        )
        self.fetched = 0
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def fetch_pin(self, values):
        self.fetched += 1
        return "box ssh-ed25519 NEU"

    def rclone(self, adapter, arguments, timeout, stdin=None):
        self.pins.append(adapter.pin)
        return self.status, "", self.detail or self.LOG % self.home

    def ask(self, **changes):
        return self.admin.submit("/storage/detect", **{**self.FORM, **changes})

    def test_the_home_is_found_and_a_subfolder_kept(self):
        for home, typed, expected in (
            ("/home/u1", "", "/home/u1"), ("/home/u1", "raven/apps", "/home/u1/raven/apps"),
            ("/home/u1", "~/raven", "/home/u1/raven"), ("/home/u1", "~", "/home/u1"),
            ("/home/u1", "/srv/alt", "/home/u1"), ("/", "", "/"), ("/", "raven", "/raven"),
        ):
            with self.subTest(home=home, typed=typed):
                self.home = home
                response = self.ask(field_path=typed)
                self.assertEqual((response.status_code, response.json()["value"]), (200, expected), response.text)
        self.assertEqual(self.rows("SELECT * FROM storage_targets"), [])

    def test_a_stored_target_lends_its_secret_and_its_pinned_key(self):
        self.admin.submit("/storage", name="Box", **{
            key: value for key, value in self.FORM.items() if key != "field"} | {"field_path": "/srv/a"})
        target = self.row("SELECT id FROM storage_targets")["id"]
        self.execute("UPDATE storage_targets SET pin='box ssh-ed25519 ALT'")
        response = self.ask(target_id=str(target), adapter="", field_private_key="")
        self.assertEqual((response.status_code, self.pins, self.fetched), (200, ["box ssh-ed25519 ALT"], 0), response.text)
        self.ask(target_id=str(target), field_private_key="", field_host="neu.example.com")
        self.assertEqual((self.pins[-1], self.fetched), ("box ssh-ed25519 NEU", 1))

    def test_errors_are_plain_and_hold_no_secret(self):
        self.status = 1
        self.detail = self.LOG % "/x" + "2027/01/01 12:00:02 Failed to backend: NewFs: couldn't connect SSH: ssh: unable to authenticate\n"
        response = self.ask()
        self.assertEqual(response.status_code, 502)
        self.assertIn("Anmeldung abgelehnt", response.json()["detail"])
        self.detail = self.LOG % "/x"
        self.assertNotIn("GEHEIM", self.ask().text)
        self.status, self.detail = 0, "DEBUG : nichts"
        self.assertIn("nicht genannt", self.ask().json()["detail"])
        self.assertIn("Hostname fehlt", self.ask(field_host="").json()["detail"])

    def test_only_an_administrator_and_only_what_can_be_asked(self):
        self.assertEqual(self.ask(field="host").status_code, 404)
        self.assertEqual(self.ask(adapter="s3").status_code, 404)
        self.assertEqual(self.ask(target_id="99").status_code, 404)
        self.assertEqual(self.ask(csrf_token="falsch").status_code, 403)
        self.assertEqual(self.session("viewer").submit("/storage/detect", **self.FORM).status_code, 403)
        page = self.admin.get("/storage/new?adapter=sftp").text
        self.assertIn('data-detect="path"', page)
        self.assertNotIn("data-detect=", self.admin.get("/storage/new?adapter=s3").text)


class CheckerTests(ApplicationTestCase):
    NOW = datetime(2027, 1, 10, 12, 0, tzinfo=timezone.utc)

    def judge(self, **values):
        return backup_check.application_results([{
            "name": "shop", "server": "web", "max_age_hours": 12, "last_success_at": None,
            "since": "2027-01-10T00:30:00+00:00", "last_status": None, "last_message": None, **values,
        }], self.NOW)[0]

    def test_age_and_outcome_decide(self):
        self.assertEqual(self.judge().status, "OK")
        self.assertEqual(self.judge(since="2027-01-09T23:00:00+00:00").status, "STALE")
        self.assertEqual(self.judge(last_success_at="2027-01-10T11:00:00+00:00").status, "OK")
        self.assertEqual(self.judge(last_success_at="2027-01-09T11:00:00+00:00").status, "STALE")
        self.assertEqual(self.judge(last_success_at="2027-01-10T11:00:00+00:00", last_status="failure").status, "ERROR")

    def test_the_states_come_from_what_exists(self):
        self.order("success", finished_at=core.now_iso())
        state = inventory.checker_application_states()["applications"][0]
        self.assertIsNone(state["last_success_at"])
        self.assertEqual(state["max_age_hours"], 12)
        self.store(RUN)
        self.assertIsNotNone(inventory.checker_application_states()["applications"][0]["last_success_at"])
        self.execute("UPDATE applications SET active=0")
        self.assertEqual(inventory.checker_application_states()["applications"], [])

    def test_the_scheduler_keeps_going_when_the_applications_fail(self):
        stop = mock.Mock(wait=mock.Mock(side_effect=[False, True]))
        self.patch(workers, "SCHEDULER_STOP", new=stop)
        self.patch(applications, "enqueue_due_runs", side_effect=RuntimeError("kaputt"))
        workers.scheduler_loop()
        self.assertEqual(stop.wait.call_count, 2)


if __name__ == "__main__":
    unittest.main()
