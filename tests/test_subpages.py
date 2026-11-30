"""Subpages: tabs, what they show to whom, and where a saved form leads back to."""

from __future__ import annotations

import json
import re
import unittest

from portal_harness import (
    PortalTestCase, hours_ago, hours_ahead, portal_core as core, portal_rendering as rendering,
)


class SubpageTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha", last_success_at=hours_ago(3), last_event="success", last_event_at=hours_ago(3))
        self.admin = self.session("admin")
        self.viewer = self.session("viewer")

    def page(self, path, client=None):
        response = (client or self.admin).get(path)
        self.assertEqual(response.status_code, 200)
        return response.text

    def active_tab(self, path, client=None):
        return re.search(r'class="active" aria-current="page" href="\?tab=(\w+)"', self.page(path, client)).group(1)

    # Tabs

    def test_every_tab_opens_and_an_unknown_one_falls_back(self):
        policy = self.default_policy_id()
        mirror = self.add_mirror_target(next_run_at=hours_ahead(24))
        for path, tabs in (
            (f"/clients/{self.agent.id}", ("overview", "history", "settings")),
            (f"/policies/{policy}", ("overview", "paths", "settings")),
            (f"/mirrors/{mirror}", ("overview", "settings")),
            ("/checker", ("overview", "settings")),
            ("/processes", ("services", "runs", "cleanup")),
            ("/certificates", ("overview", "challenges", "settings")),
        ):
            for tab in tabs:
                with self.subTest(path=path, tab=tab):
                    self.assertEqual(self.active_tab(f"{path}?tab={tab}"), tab)
            for query in ("", "?tab=nonsense"):
                with self.subTest(path=path, query=query):
                    self.assertEqual(self.active_tab(path + query), tabs[0])

    def test_a_viewer_gets_no_settings(self):
        for path in (f"/clients/{self.agent.id}", f"/policies/{self.default_policy_id()}", "/checker"):
            with self.subTest(path):
                page = self.page(f"{path}?tab=settings", self.viewer)
                self.assertNotIn('href="?tab=settings"', page)
                self.assertEqual(re.findall(r'action="([^"]+)"', page), ["/logout"])

    # Server

    def test_the_server_page_sums_up_the_last_backup(self):
        core.CHECKER_STATE.write_text(json.dumps({"users": {"backup_alpha": {"result": {
            "status": "OK", "latest": hours_ago(3), "volume_bytes": 2048, "detail": "Marker vorhanden; Volumen 2.00 KB",
        }}}}), encoding="utf-8")
        self.addCleanup(core.CHECKER_STATE.unlink, missing_ok=True)
        page = self.page(f"/clients/{self.agent.id}")
        for text in ("vor 3 Std.", "2.00 KB", "<li>Marker vorhanden</li>", "<li>Volumen 2.00 KB</li>"):
            with self.subTest(text):
                self.assertIn(text, page)
        self.assertEqual(page.count('<span class="run-dot '), 14)

    def test_a_run_leads_to_its_log_by_command_or_by_run(self):
        by_command = self.add_command(self.agent.id, "success", finished_at=hours_ago(2))
        self.add_command(self.agent.id, "success", finished_at=hours_ago(3), run_id="20261130")
        self.add_command(self.agent.id, "success", finished_at=hours_ago(4), run_id="20261129")
        logs = [
            self.insert(
                "backup_run_logs", client_id=self.agent.id, command_id=command, run_id=run, upload_id=f"u{number}",
                status="success", source_hostname="alpha", finished_at=hours_ago(2), log_level="INFO",
                log_text="ok", log_bytes=2, received_at=hours_ago(2),
            )
            for number, (command, run) in enumerate(((by_command, None), (None, "20261130")))
        ]
        page = self.page(f"/clients/{self.agent.id}")
        linked = re.findall(rf'href="/clients/{self.agent.id}/logs/(\d+)"', page)
        self.assertEqual(sorted(map(int, linked)), sorted(logs))
        self.assertNotIn("/logs/", self.page(f"/clients/{self.agent.id}", self.viewer))

    def test_a_new_server_starts_with_its_deployment(self):
        fresh = self.add_client("bravo", agent_token_hash=None, source_hostname=None)
        page = self.page(f"/clients/{fresh.id}")
        self.assertIn("onboarding-steps", page)
        self.assertIn(f'action="/clients/{fresh.id}/token"', page)

    def test_only_an_orphaned_server_offers_its_removal(self):
        action = f'action="/clients/{self.agent.id}/delete"'
        self.assertIn(action, self.page(f"/clients/{self.agent.id}?tab=settings"))
        import portal_harness
        self.patch(portal_harness.portal_routes_clients, "system_account_exists", return_value=True)
        self.assertNotIn(action, self.page(f"/clients/{self.agent.id}?tab=settings"))

    # Forms lead back to the tab they came from

    def test_a_saved_form_returns_to_its_tab(self):
        policy = self.default_policy_id()
        mirror = self.add_mirror_target(next_run_at=hours_ahead(24))
        cases = (
            (f"/clients/{self.agent.id}/policy", {"policy_id": policy}, f"/clients/{self.agent.id}?tab=settings&message="),
            (f"/clients/{self.agent.id}/hostname", {"source_hostname": "neu.raven.test"},
             f"/clients/{self.agent.id}?tab=settings&message="),
            (f"/clients/{self.agent.id}/agent-config", {"agent_log_level": "INFO", "agent_log_max_kb": 64},
             f"/clients/{self.agent.id}?tab=settings&message="),
            (f"/policies/{policy}/paths", {"source_path": "/srv/app", "target_name": "app", "mode": "tar"},
             f"/policies/{policy}?tab=paths&message="),
            ("/checker/settings", {"interval_minutes": 60, "reminder_hours": 24}, "/checker?tab=settings&message="),
        )
        for path, form, target in cases:
            with self.subTest(path):
                response = self.admin.submit(path, **form)
                self.assertEqual(response.status_code, 303)
                self.assertTrue(response.headers["location"].startswith(target), response.headers["location"])
        form = self.form_values(self.page(f"/policies/{policy}?tab=settings"), f"/policies/{policy}")
        self.assertIn("?tab=settings&message=", self.admin.submit(f"/policies/{policy}", **form).headers["location"])
        form = self.form_values(self.page(f"/mirrors/{mirror}?tab=settings"), f"/mirrors/{mirror}")
        self.assertIn("?tab=settings&message=", self.admin.submit(f"/mirrors/{mirror}", **form).headers["location"])

    def form_values(self, page, action):
        """What a browser would send for a form nobody touched."""
        form = re.search(rf'<form method="post" action="{re.escape(action)}".*?</form>', page, re.S).group()
        values = {}
        for tag in re.findall(r"<input[^>]*>", form):
            name = re.search(r' name="([^"]+)"', tag)
            value = re.search(r' value="([^"]*)"', tag)
            if not name or ('type="checkbox"' in tag and " checked" not in tag):
                continue
            values[name.group(1)] = value.group(1) if value else ("on" if "checkbox" in tag else "")
        for name, options in re.findall(r'<select name="([^"]+)".*?>(.*?)</select>', form, re.S):
            values[name] = re.search(r'<option value="([^"]*)"\s+selected', options).group(1)
        return values

    def test_saving_an_untouched_form_changes_nothing(self):
        policy = self.default_policy_id()
        mirror = self.add_mirror_target(next_run_at=hours_ahead(24))
        ignored = {"updated_at", "updated_by", "next_run_at"}
        for table, record, path in (
            ("backup_policies", policy, f"/policies/{policy}"), ("mirror_targets", mirror, f"/mirrors/{mirror}"),
        ):
            with self.subTest(table):
                before = self.row(f"SELECT * FROM {table} WHERE id=?", record)
                form = self.form_values(self.page(f"{path}?tab=settings"), path)
                self.assertEqual(self.admin.submit(path, **form).status_code, 303)
                after = self.row(f"SELECT * FROM {table} WHERE id=?", record)
                self.assertEqual(
                    {key: value for key, value in before.items() if key not in ignored},
                    {key: value for key, value in after.items() if key not in ignored},
                )

    def test_the_form_for_a_new_policy_is_complete(self):
        form = self.form_values(self.page("/policies"), "/policies")
        form["name"] = "Neue Policy"
        self.assertEqual(self.admin.submit("/policies", **form).status_code, 303)
        created = self.row("SELECT * FROM backup_policies WHERE name='Neue Policy'")
        self.assertEqual((created["mail_on_failure"], created["mail_on_skipped"], created["crontab_enabled"]), (1, 0, 1))

    def test_a_stamp_reads_the_notation_of_systemd(self):
        for value, text in (("Mon 2026-11-30 17:30:57 CET", "30.11.2026 17:30"), ("Portalstart", "Portalstart"), ("", "–")):
            with self.subTest(value):
                self.assertEqual(core.format_stamp(value), text)

    def test_a_duration_is_spelled_out(self):
        for seconds, text in ((6.8, "6 s"), (312, "5 min 12 s"), (7300, "2 h 1 min"), ("x", "–"), (None, "–")):
            with self.subTest(seconds):
                self.assertEqual(rendering.duration_label(seconds), text)


if __name__ == "__main__":
    unittest.main()
