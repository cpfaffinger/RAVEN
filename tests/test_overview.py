"""The overview of the backups and the list of the servers: daily history, filters, order and wording."""

from __future__ import annotations

import json
import unittest
from datetime import datetime, timedelta, timezone

from portal_harness import (
    PortalTestCase, hours_ago, portal_core as core, portal_rendering as rendering,
    portal_routes_dashboard as routes_dashboard,
)


class OverviewTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        # The test machine has no backup accounts; only this set is missing.
        self.missing_accounts = set()
        self.patch(
            routes_dashboard, "system_account_exists", side_effect=lambda name: name not in self.missing_accounts
        )
        self.checks = {}
        self.admin = self.session("admin")

    def server(self, slug, status="OK", *, online=True, **columns):
        self.checks[f"backup_{slug}"] = {"result": {"status": status, "latest": hours_ago(3), "detail": f"Detail {slug}"}}
        core.CHECKER_STATE.write_text(json.dumps({"users": self.checks}), encoding="utf-8")
        self.addCleanup(core.CHECKER_STATE.unlink, missing_ok=True)
        return self.add_client(
            slug, last_poll_at=hours_ago(0.01 if online else 2),
            agent_script_sha256=core.agent_script_asset()[0], **columns
        )

    def event(self, client, event, days_ago):
        # Noon keeps the event on its day in every time zone of the test machine.
        noon = datetime.now().astimezone().replace(hour=12, minute=0, second=0, microsecond=0)
        self.insert(
            "status_events", client_id=client.id, event=event, payload="{}",
            created_at=(noon - timedelta(days=days_ago)).astimezone(timezone.utc).isoformat(),
        )

    def history(self, client):
        with core.db() as connection:
            entries = routes_dashboard.backup_history(connection)[client.id]
        self.assertEqual(len(entries), routes_dashboard.HISTORY_DAYS)
        return [entry["state"] for entry in entries]

    def order(self, query=""):
        page = self.admin.get(f"/{query}").text
        names = ("alpha", "bravo", "charlie", "delta")
        found = [name for name in names if f">{name}</a><small>" in page]
        return sorted(found, key=lambda name: page.index(f">{name}</a><small>"))

    # History

    def test_the_history_tells_each_day_apart(self):
        alpha = self.server("alpha")
        self.event(alpha, "success", 5)
        self.event(alpha, "failure", 4)
        self.event(alpha, "failure", 3)
        self.event(alpha, "success", 3)
        self.event(alpha, "success", 1)
        self.assertEqual(
            self.history(alpha)[-7:], ["none", "success", "failure", "success", "missing", "success", "pending"]
        )

    def test_a_failure_after_a_success_does_not_spoil_the_day(self):
        alpha = self.server("alpha")
        self.event(alpha, "success", 2)
        self.event(alpha, "failure", 2)
        self.assertEqual(self.history(alpha)[-3], "success")

    def test_a_server_without_backups_has_a_blank_history(self):
        self.assertEqual(set(self.history(self.server("alpha"))), {"none"})

    def test_a_policy_with_a_longer_interval_misses_no_single_day(self):
        policy = self.add_policy("Alle drei Tage", interval_hours=72)
        alpha = self.server("alpha", policy_id=policy)
        self.event(alpha, "success", 4)
        self.assertEqual(self.history(alpha)[-5:], ["success", "idle", "idle", "idle", "pending"])

    def test_an_event_before_the_window_still_starts_the_history(self):
        alpha = self.server("alpha")
        self.event(alpha, "success", 30)
        self.assertEqual(set(self.history(alpha)[:-1]), {"missing"})

    # Order and filters

    def test_problems_come_first(self):
        self.server("alpha")
        self.server("bravo", online=False)
        self.server("charlie", "STALE")
        self.server("delta", "ERROR")
        self.assertEqual(self.order(), ["delta", "charlie", "bravo", "alpha"])
        self.assertEqual(self.order("?sort=name"), ["alpha", "bravo", "charlie", "delta"])
        self.assertEqual(self.order("?sort=name&direction=desc"), ["delta", "charlie", "bravo", "alpha"])

    def test_unknown_sizes_stay_at_the_end(self):
        self.server("alpha", storage_bytes=10)
        self.server("bravo")
        self.server("charlie", storage_bytes=30)
        self.assertEqual(self.order("?sort=storage&direction=desc"), ["charlie", "alpha", "bravo"])
        self.assertEqual(self.order("?sort=storage&direction=asc"), ["alpha", "charlie", "bravo"])

    def test_the_filters_narrow_the_list(self):
        self.server("alpha")
        self.server("bravo", online=False)
        self.server("charlie", "STALE")
        self.server("delta", "ERROR")
        for show, expected in (
            ("attention", ["delta", "charlie", "bravo"]), ("error", ["delta"]), ("stale", ["charlie"]),
            ("nonsense", ["delta", "charlie", "bravo", "alpha"]),
        ):
            with self.subTest(show):
                self.assertEqual(self.order(f"?show={show}"), expected)

    def test_a_filter_without_matches_is_not_offered(self):
        self.server("alpha")
        self.assertNotIn("show=stale", self.admin.get("/").text)
        page = self.admin.get("/?show=stale").text
        self.assertIn("show=stale", page)
        self.assertIn("Keine Sicherung in dieser Auswahl.", page)

    # Wording

    def test_the_summary_says_whether_somebody_has_to_act(self):
        self.assertIn("Noch kein Server aufgenommen.", self.admin.get("/").text)
        self.server("alpha")
        page = self.admin.get("/").text
        self.assertIn("Alle Backups sind aktuell, alle Agenten sind online.", page)
        self.assertIn("1 von 1 aktuell", page)
        self.server("bravo", "ERROR", online=False)
        page = self.admin.get("/").text
        self.assertIn('1 Sicherung mit Fehler · <a href="/servers?show=agent">1 Agent braucht Aufmerksamkeit</a>', page)
        self.assertIn("Fehler: Detail bravo", page)
        self.assertIn("Agent: Offline seit 2 Std.", page)

    def test_an_agent_that_backs_up_is_not_offline(self):
        # The agent holds its run lock and does not poll before the run has ended.
        alpha = self.server("alpha", online=False, last_event="started", last_event_at=hours_ago(2))
        page = self.admin.get("/").text
        self.assertIn('<span class="status running" title="Läuft">', page)
        self.assertNotIn("Offline seit", page)
        self.assertIn("Alle Backups sind aktuell, alle Agenten sind online.", page)
        self.assertEqual(self.order("?show=attention"), [])
        page = self.admin.get(f"/clients/{alpha.id}").text
        self.assertIn('>Sichert gerade</span>', page)
        self.assertIn("Backup läuft seit ", page)
        self.assertNotIn("Offline seit", page)

    def test_a_silent_agent_is_offline_once_its_run_has_ended(self):
        for event in ("success", "failure", "heartbeat"):
            with self.subTest(event):
                client = self.server(f"host-{event}", online=False, last_event=event, last_event_at=hours_ago(2))
                self.assertIn("Offline seit 2 Std.", self.admin.get(f"/clients/{client.id}").text)

    def test_the_processes_page_counts_a_running_agent_as_online(self):
        self.server("alpha")
        self.server("bravo", online=False, last_event="started", last_event_at=hours_ago(2))
        self.server("charlie", online=False)
        self.add_client("delta")
        self.assertIn("<strong>2 von 4</strong>", self.admin.get("/processes").text)

    def test_a_missing_account_counts_as_an_error(self):
        alpha = self.server("alpha")
        self.missing_accounts.add("backup_alpha")
        self.assertEqual(self.order("?show=error"), ["alpha"])
        page = self.admin.get("/").text
        self.assertIn("Systemkonto fehlt", page)
        self.assertIn(f"/clients/{alpha.id}?tab=settings#entfernen", page)
        self.assertNotIn("#entfernen", self.session("viewer").get("/").text)

    def test_an_agent_report_alone_is_not_a_checked_backup(self):
        self.add_client("alpha", last_event="success", last_event_at=hours_ago(1), last_poll_at=hours_ago(0.01),
                        agent_script_sha256=core.agent_script_asset()[0])
        self.assertIn("1 Sicherung noch nicht geprüft", self.admin.get("/").text)

    def test_a_heartbeat_is_not_taken_for_a_backup(self):
        self.add_client("alpha", last_event="heartbeat", last_event_at=hours_ago(1), last_success_at=hours_ago(30))
        page = self.admin.get("/").text
        self.assertIn("vor 30 Std.", page)
        self.assertNotIn("vor 1 Std.", page)

    def test_the_page_shows_the_share_of_all_backup_data(self):
        self.server("alpha", storage_bytes=300)
        self.server("bravo", storage_bytes=100)
        page = self.admin.get("/").text
        self.assertIn("75.0 % aller Backup-Daten", page)
        self.assertIn("25.0 % aller Backup-Daten", page)

    def test_a_bad_size_counts_as_unknown(self):
        for values, expected in (((5, 9), 5), ((None, 9), 9), (("x", 9), None), ((-1,), None), ((None,), None)):
            with self.subTest(values):
                self.assertEqual(routes_dashboard.first_int(*values), expected)

    def test_an_age_is_spelled_out(self):
        for hours, text in ((None, ""), (-1, "gerade eben"), (0.01, "gerade eben"), (0.5, "vor 30 Min."),
                            (47.9, "vor 47 Std."), (72, "vor 3 Tagen")):
            with self.subTest(hours):
                self.assertEqual(core.age_text(hours), text)

    def test_a_status_is_spelled_out_in_german(self):
        self.assertEqual(rendering.status_label("FAILURE"), "Fehlgeschlagen")
        self.assertEqual(rendering.status_label(None), "Unbekannt")
        self.assertEqual(rendering.status_label("neuartig"), "neuartig")


if __name__ == "__main__":
    unittest.main()
