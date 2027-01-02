import base64
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
from urllib.parse import unquote
from zoneinfo import ZoneInfo

sys.path.insert(0, str(Path(__file__).resolve().parent))

from fastapi.routing import APIRoute  # noqa: E402

from portal_harness import (  # noqa: E402
    AGENT_SCRIPT, PORTAL_MODULES, WORKER_THREADS, PortalTestCase, hours_ago, hours_ahead, portal_app as app,
    portal_auth as auth, portal_core as core, portal_routes_dashboard as routes_dashboard,
    portal_routes_agent_api as agent_api, portal_workers as workers, portal_copies as copies,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import backup_check  # noqa: E402


PUBLIC_PAGES = {"/livez", "/readyz", "/healthz", "/login", "/favicon.ico"}
PAGES_FOR_EVERY_USER = {
    "/", "/manual", "/account", "/checker", "/policies", "/policies/{policy_id}", "/servers", "/clients/{client_id}",
    "/clients/{client_id}/backup",
    "/applications", "/applications/{application_id}", "/applications/policies/{policy_id}", "/applications/runs/{run_id}",
}
ADMIN_PAGES = (
    "/users", "/storage", "/snapshots", "/snapshots/accounts", "/snapshots/targets/new", "/processes", "/settings/smtp", "/settings/application",
    "/certificates", "/clients/new", "/explorer", "/applications/new", "/storage/new",
    "/backups/new", "/api-tokens",
)
LOGIN_POSTS = {"/login", "/login/passkey/options", "/login/passkey"}
POSTS_FOR_EVERY_USER = {
    "/logout", "/account/passkeys/options", "/account/passkeys", "/account/passkeys/{credential_id}/delete",
    # Adds a backup and changes nothing else.
    "/applications/{application_id}/backup",
}
# These take JSON from the passkey script, so the token travels in a header.
CSRF_HEADER_POSTS = {"/account/passkeys/options", "/account/passkeys"}
AGENT_POST_PREFIXES = ("/api/agent/", "/api/onboard/", "/api/v1/")
LATE_REPORT = "Agent hat sich seit 48 Stunden nicht gemeldet"


def routes(method):
    return [route for route in app.app.routes if isinstance(route, APIRoute) and method in route.methods]


def concrete_path(route):
    return re.sub(r"\{[^}]+\}", "1", route.path)


def required_query(route):
    return {field.name: "1" for field in route.dependant.query_params if field.field_info.is_required()}


def filled_form(route, **overrides):
    """Answer every form field; "1" passes as both a number and a string."""
    return {**{field.name: "1" for field in route.dependant.body_params}, **overrides}


def bearer(token):
    return {"Authorization": f"Bearer {token}"}


class FrozenClock(datetime):
    """Stand in for the portal's datetime so a test can step from one schedule slot to the next."""

    current = None

    @classmethod
    def now(cls, tz=None):
        return cls.current.astimezone(tz)


class AnonymousAccessTests(PortalTestCase):
    def test_every_page_outside_the_public_ones_redirects_to_login(self):
        client = self.client()
        for route in routes("GET"):
            if route.path in PUBLIC_PAGES or route.path == "/bootstrap" or route.path.startswith("/api/v1/"):
                continue
            with self.subTest(route.path):
                response = client.get(concrete_path(route), params=required_query(route))
                self.assertEqual(response.status_code, 303)
                self.assertEqual(response.headers["location"], "/login")

    def test_every_portal_post_redirects_to_login(self):
        client = self.client()
        for route in routes("POST"):
            if route.path in LOGIN_POSTS or route.path.startswith(AGENT_POST_PREFIXES):
                continue
            with self.subTest(route.path):
                response = client.post(concrete_path(route), data=filled_form(route))
                self.assertEqual(response.status_code, 303)
                self.assertEqual(response.headers["location"], "/login")

    def test_every_agent_route_needs_a_bearer_token(self):
        client = self.client()
        paths = [concrete_path(route) for route in routes("POST") if route.path.startswith(AGENT_POST_PREFIXES)]
        self.assertGreaterEqual(len(paths), 5)
        for path in paths:
            with self.subTest(path):
                self.assertEqual(client.post(path, json={}).status_code, 401)
                self.assertEqual(client.post(path, json={}, headers=bearer("wrong")).status_code, 401)
        self.assertEqual(client.get("/bootstrap").status_code, 401)

    def test_the_probes_answer_without_a_session(self):
        self.assertEqual(self.client().get("/livez").status_code, 200)

    def test_the_favicon_is_served_without_a_session(self):
        client = self.client()
        response = client.get("/favicon.ico")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["content-type"], "image/x-icon")
        login = client.get("/login").text
        self.assertIn('rel="icon" href="/static/favicon.svg?v=', login)
        self.assertEqual(client.get("/static/favicon.svg").status_code, 200)

    def test_a_request_for_a_foreign_host_is_refused(self):
        response = self.client().get("/livez", headers={"Host": "evil.raven.test"})
        self.assertEqual(response.status_code, 400)


class RoleTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha")
        self.viewer = self.session("viewer")
        self.admin = self.session("admin")

    def test_a_viewer_reaches_the_pages_open_to_every_user(self):
        for path in ("/", "/manual", "/account", "/checker", "/policies", "/servers",
                     f"/policies/{self.default_policy_id()}", f"/clients/{self.agent.id}", f"/clients/{self.agent.id}/backup"):
            with self.subTest(path):
                self.assertEqual(self.viewer.get(path).status_code, 200)

    def test_the_dashboard_links_into_the_explorer_for_admins_only(self):
        link = f'href="/clients/{self.agent.id}/explorer"'
        admin_page = self.admin.get("/").text
        self.assertIn(link, admin_page)
        self.assertNotIn(link, self.viewer.get("/").text)

    def test_every_other_page_is_forbidden_for_a_viewer(self):
        for route in routes("GET"):
            if route.path in PAGES_FOR_EVERY_USER | PUBLIC_PAGES or route.path == "/bootstrap" or route.path.startswith("/api/v1/"):
                continue
            with self.subTest(route.path):
                response = self.viewer.get(concrete_path(route), params=required_query(route))
                self.assertEqual(response.status_code, 403)

    def test_every_admin_post_is_forbidden_for_a_viewer_with_a_valid_token(self):
        for route in routes("POST"):
            if (
                route.path in LOGIN_POSTS | POSTS_FOR_EVERY_USER
                or route.path.startswith(AGENT_POST_PREFIXES)
            ):
                continue
            with self.subTest(route.path):
                response = self.viewer.post(
                    concrete_path(route), data=filled_form(route, csrf_token=self.viewer.csrf_token)
                )
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.json()["detail"], "Administratorrechte erforderlich")

    def test_a_viewer_cannot_create_a_user(self):
        response = self.viewer.submit(
            "/users", username="intruder", display_name="x", password="long enough password", role="admin"
        )
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(self.row("SELECT id FROM users WHERE username='intruder'"))

    def test_an_admin_reaches_the_admin_pages(self):
        for path in ADMIN_PAGES:
            with self.subTest(path):
                self.assertEqual(self.admin.get(path).status_code, 200)

    def test_no_template_relies_on_inline_styles_or_scripts(self):
        # The Content-Security-Policy of the portal drops both silently.
        for template in sorted((Path(app.__file__).parent / "templates").glob("*.html")):
            with self.subTest(template.name):
                self.assertNotRegex(
                    template.read_text(encoding="utf-8"),
                    r"""\sstyle=|<style|\son[a-z]+=["']|javascript:|<script(?![^>]*\ssrc=)""",
                )

    def test_the_storage_bar_shows_the_used_share(self):
        storage = {**workers.backup_target_storage(), "used_percent": 55.1}
        self.patch(routes_dashboard, "backup_target_storage", return_value=storage)
        self.assertIn('<rect width="55.1"', self.admin.get("/").text)
        # Without a quota the disk of a target says nothing about the room RAVEN has there.
        target_id = self.add_storage_target(total_bytes=1000, free_bytes=750)
        self.assertNotIn('<rect width="25.0"', self.admin.get(f"/storage/{target_id}").text)

    def test_a_quota_replaces_the_disk_the_host_exposes(self):
        gib = 1024**3
        target_id = self.add_storage_target(
            total_bytes=20000 * gib, free_bytes=19000 * gib, quota_bytes=1000 * gib, used_bytes=250 * gib,
            used_checked_at=core.now_iso(), space_checked_at=core.now_iso(),
        )
        for path in ("/storage", f"/storage/{target_id}"):
            with self.subTest(path):
                page = self.admin.get(path).text
                self.assertIn('<rect width="25.0"', page)
                self.assertIn("750.00 GB", page)
                self.assertIn("250.00 GB", page)
                self.assertNotIn("19.53 TB", page)

    def test_an_admin_reaches_the_detail_pages(self):
        target_id = self.add_storage_target()
        job_id = self.add_storage_job(target_id, "success", output="fertig")
        for path in (f"/storage/{target_id}", f"/storage/jobs/{job_id}", f"/storage/jobs/{job_id}/output"):
            with self.subTest(path):
                self.assertEqual(self.admin.get(path).status_code, 200)

    def test_an_admin_creates_a_client_without_touching_the_system(self):
        response = self.admin.submit(
            "/clients/new", slug="bravo", source_hostname="bravo.raven.test"
        )
        self.assertEqual(response.status_code, 303)
        self.provisioned.assert_called_once_with("backup_bravo", core.HOME_ROOT / "backup_bravo")
        created = self.row("SELECT * FROM clients WHERE slug='bravo'")
        self.assertEqual(created["username"], "backup_bravo")
        # Only the server; a backup is given to it afterwards.
        self.assertEqual(self.count("server_backups", "client_id=?", created["id"]), 0)
        self.assertEqual(self.subprocess_run.call_count, 0)


class CsrfTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha")
        self.admin = self.session("admin")

    def test_every_portal_post_rejects_an_invalid_token(self):
        checked = 0
        for route in routes("POST"):
            fields = filled_form(route)
            if "csrf_token" not in fields:
                continue
            checked += 1
            with self.subTest(route.path):
                response = self.admin.post(concrete_path(route), data=filled_form(route, csrf_token="wrong"))
                self.assertEqual(response.status_code, 403)
                self.assertEqual(response.json()["detail"], "Ungueltiges CSRF-Token")
        self.assertGreater(checked, 30)

    def test_every_portal_post_is_protected_by_a_token(self):
        unprotected = {
            route.path for route in routes("POST")
            if "csrf_token" not in filled_form(route)
            and route.path not in LOGIN_POSTS | CSRF_HEADER_POSTS
            and not route.path.startswith(AGENT_POST_PREFIXES)
        }
        self.assertEqual(unprotected, set())

    def test_the_passkey_routes_reject_an_invalid_header(self):
        for path in sorted(CSRF_HEADER_POSTS):
            with self.subTest(path):
                self.assertEqual(self.admin.post(path, headers={"X-CSRF-Token": "wrong"}).status_code, 403)
                self.assertEqual(self.admin.post(path).status_code, 403)

    def test_a_missing_token_is_refused(self):
        response = self.admin.post(f"/clients/{self.agent.id}/backup/trigger", data={})
        self.assertEqual(response.status_code, 422)
        self.assertEqual(self.count("backup_commands"), 0)

    def test_the_token_of_another_session_is_refused(self):
        other = self.session("admin", username="other-admin")
        response = self.admin.submit(f"/clients/{self.agent.id}/backup/trigger", csrf_token=other.csrf_token)
        self.assertEqual(response.status_code, 403)
        self.assertEqual(self.count("backup_commands"), 0)

    def test_a_rejected_post_changes_nothing(self):
        policy_id = self.add_policy("Unassigned")
        target_id = self.add_storage_target()
        self.add_server_copy(target_id)
        victim = self.add_user("victim", "viewer")
        for path in (
            f"/policies/{policy_id}/delete", f"/policies/{policy_id}/copies/{target_id}/delete", f"/storage/{target_id}/copy",
            f"/storage/{target_id}/pause",
            f"/users/{victim}/toggle", f"/clients/{self.agent.id}/delete",
            f"/clients/{self.agent.id}/backup/trigger", "/checker/run",
        ):
            with self.subTest(path):
                self.assertEqual(self.admin.submit(path, csrf_token="wrong", mode="normal", paused=1).status_code, 403)
        self.assertEqual(self.count("backup_policies", "id=?", policy_id), 1)
        self.assertEqual(self.count("backup_policy_copies"), 1)
        self.assertEqual(self.count("storage_targets", "paused=0"), 1)
        self.assertEqual(self.count("storage_jobs"), 0)
        self.assertEqual(self.row("SELECT active FROM users WHERE id=?", victim)["active"], 1)
        self.assertEqual(self.count("clients", "id=?", self.agent.id), 1)
        self.assertEqual(self.count("backup_commands"), 0)
        self.assertEqual(self.count("checker_runs"), 0)

    def test_the_right_token_is_accepted(self):
        response = self.admin.submit(f"/clients/{self.agent.id}/backup/trigger", force="1")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.count("backup_commands", "client_id=?", self.agent.id), 1)


class CsrfTokenTests(PortalTestCase):
    def test_a_token_with_special_characters_is_refused_not_an_error(self):
        admin = self.session("admin")
        self.assertEqual(admin.post("/logout", data={"csrf_token": "ü"}).status_code, 403)
        response = admin.post("/account/passkeys/options", headers={"X-CSRF-Token": "ü".encode("latin-1")})
        self.assertEqual(response.status_code, 403)

    def test_a_passkey_id_with_half_a_character_is_refused_not_an_error(self):
        self.patch(auth.time, "sleep")
        client = self.client()
        flow = client.post("/login/passkey/options").json()["flow"]
        body = json.dumps({"flow": flow, "id": "\udcfc"})
        response = client.post("/login/passkey", content=body, headers={"Content-Type": "application/json"})
        self.assertEqual(response.status_code, 401)


class SessionTests(PortalTestCase):
    PASSWORD = "correct horse battery"

    def setUp(self):
        super().setUp()
        self.add_user("operator", "admin", password=self.PASSWORD)

    def login(self, client, password=None):
        return client.post("/login", data={"username": "operator", "password": password or self.PASSWORD})

    def test_login_opens_a_session_and_logout_closes_it(self):
        client = self.client()
        response = self.login(client)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/")
        self.assertEqual(client.get("/").status_code, 200)
        session = self.row("SELECT csrf_token FROM sessions")

        response = client.post("/logout", data={"csrf_token": session["csrf_token"]})
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/login")
        self.assertEqual(self.count("sessions"), 0)
        self.assertEqual(client.get("/").status_code, 303)

    def test_the_build_label_shows_on_the_login_page_and_in_the_sidebar(self):
        info = {"version": "2.3.4", "build": "417", "commit": "abc1234", "deployed_at": "2026-11-10T09:00:00Z"}
        with tempfile.TemporaryDirectory() as directory:
            build_file = Path(directory) / "build.json"
            build_file.write_text(json.dumps(info), encoding="utf-8")
            rendering = sys.modules["rendering"]
            loaded = rendering.load_build_info(build_file)
            self.assertEqual(loaded["label"], "v2.3.4 · Build 417 · abc1234")
            self.assertEqual(rendering.load_build_info(Path(directory) / "missing.json")["label"], "Entwicklungsstand")
            build_file.write_text("not json", encoding="utf-8")
            self.assertEqual(rendering.load_build_info(build_file)["label"], "Entwicklungsstand")

            with mock.patch.dict(rendering.templates.env.globals, {"build": loaded}):
                client = self.client()
                self.assertIn("v2.3.4 · Build 417 · abc1234", client.get("/login").text)
                self.login(client)
                self.assertIn("v2.3.4 · Build 417 · abc1234", client.get("/").text)

    def test_the_session_cookie_cannot_leave_https_or_reach_scripts(self):
        cookie = self.login(self.client()).headers["set-cookie"].lower()
        self.assertIn("secure", cookie)
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=strict", cookie)

    def test_the_stored_session_does_not_contain_the_cookie_value(self):
        client = self.client()
        self.login(client)
        raw = client.cookies["backup_portal_session"]
        self.assertEqual(self.row("SELECT token_hash FROM sessions")["token_hash"], core.token_hash(raw))

    def test_a_wrong_password_opens_no_session(self):
        self.patch(time, "sleep")
        response = self.login(self.client(), "not the password")
        self.assertEqual(response.status_code, 401)
        self.assertNotIn("set-cookie", response.headers)
        self.assertEqual(self.count("sessions"), 0)

    def test_an_unknown_user_gets_the_same_answer_as_a_wrong_password(self):
        self.patch(time, "sleep")
        unknown = self.client().post("/login", data={"username": "nobody", "password": "whatever"})
        wrong = self.login(self.client(), "not the password")
        self.assertEqual(unknown.status_code, wrong.status_code)
        self.assertIn("Benutzername oder Passwort ist falsch", unknown.text)
        self.assertIn("Benutzername oder Passwort ist falsch", wrong.text)

    def test_too_many_failures_block_even_the_right_password(self):
        auth.LOGIN_FAILURES["testclient"] = [time.time()] * 8
        response = self.login(self.client())
        self.assertEqual(response.status_code, 429)
        self.assertEqual(self.count("sessions"), 0)

    def test_a_failed_passkey_does_not_hold_up_the_portal(self):
        # The route is asynchronous: a blocking sleep would stop every other request.
        self.patch(time, "sleep", side_effect=AssertionError("blocks the event loop"))
        client = self.client()
        flow = client.post("/login/passkey/options").json()["flow"]
        response = client.post("/login/passkey", json={"flow": flow, "id": "unknown"})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(len(auth.LOGIN_FAILURES["testclient"]), 1)

    def test_a_disabled_user_cannot_log_in(self):
        self.patch(time, "sleep")
        self.execute("UPDATE users SET active=0 WHERE username='operator'")
        self.assertEqual(self.login(self.client()).status_code, 401)

    def test_a_signed_in_user_is_sent_away_from_the_login_page(self):
        response = self.session("viewer").get("/login")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(response.headers["location"], "/")

    def test_an_expired_session_counts_as_anonymous(self):
        client = self.session("admin", expires_in=-10)
        self.assertEqual(client.get("/").status_code, 303)
        self.assertEqual(self.count("sessions"), 0)

    def test_a_disabled_user_loses_an_open_session(self):
        client = self.session("viewer")
        self.execute("UPDATE users SET active=0 WHERE id=?", client.user_id)
        self.assertEqual(client.get("/").status_code, 303)

    def test_logout_without_a_valid_token_keeps_the_session(self):
        client = self.session("viewer")
        self.assertEqual(client.post("/logout", data={"csrf_token": "wrong"}).status_code, 403)
        self.assertEqual(client.get("/").status_code, 200)


class UserFormTests(PortalTestCase):
    def test_a_short_password_is_refused_with_a_reason(self):
        admin = self.session("admin")
        target = self.add_user("operator", "viewer")
        for path, form in (
            ("/users", {"username": "newcomer", "display_name": "New", "role": "viewer"}),
            (f"/users/{target}/password", {}),
        ):
            with self.subTest(path):
                response = admin.submit(path, password="kurz", **form)
                self.assertEqual(response.status_code, 400)
                self.assertIn("mindestens 12 Zeichen", response.text)
        self.assertEqual(self.count("users", "username='newcomer'"), 0)
        self.assertEqual(self.row("SELECT password_hash FROM users WHERE id=?", target)["password_hash"], "!")


class ActivityFeedTests(PortalTestCase):
    def test_the_feed_shows_local_time(self):
        moment = datetime(2026, 7, 1, 21, 30, tzinfo=timezone.utc)
        self.insert("audit_log", action="logout", target="x", details="", created_at=moment.isoformat())
        entry = routes_dashboard.activity_feed("admin")[0]
        self.assertEqual(entry["when"], moment.astimezone().strftime("%d.%m. %H:%M"))

    def test_every_audited_action_has_a_label(self):
        sources = Path(core.__file__).parent.glob("*.py")
        actions = {
            action for source in sources
            for action in re.findall(r'audit\(\s*(?:request|None),\s*"([a-z_.]+)"', source.read_text(encoding="utf-8"))
        }
        self.assertGreater(len(actions), 30)
        self.assertEqual(actions - set(routes_dashboard.AUDIT_LABELS), set())

    def test_a_refused_passkey_counts_as_a_failure(self):
        self.insert("audit_log", action="login.passkey_failed", target="x", details="", created_at=core.now_iso())
        self.assertEqual(routes_dashboard.activity_feed("admin")[0]["status"], "failure")


class AuthorizedKeyTests(unittest.TestCase):
    """The home belongs to the backup account, so root must not follow what lies in it."""

    OLD = "restrict ssh-ed25519 AAAAold raven-client:7"
    NEW = "restrict ssh-ed25519 AAAAnew raven-client:7"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.account = SimpleNamespace(pw_dir=str(self.home), pw_uid=os.getuid(), pw_gid=os.getgid())
        self.keys = self.home / ".ssh" / "authorized_keys"

    def install(self):
        core.install_authorized_key(self.account, self.NEW, "raven-client:7")

    def test_the_key_is_written_for_the_account_alone(self):
        self.install()
        self.assertEqual(self.keys.read_text(), self.NEW + "\n")
        self.assertEqual(self.keys.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.keys.parent.stat().st_mode & 0o777, 0o700)

    def test_only_the_key_of_the_client_is_replaced(self):
        self.keys.parent.mkdir()
        self.keys.write_text(f"ssh-ed25519 AAAAother jemand\n{self.OLD}\n")
        self.install()
        self.assertEqual(self.keys.read_text().splitlines(), ["ssh-ed25519 AAAAother jemand", self.NEW])
        self.assertEqual([path.name for path in self.keys.parent.iterdir()], ["authorized_keys"])

    def test_a_linked_key_file_is_refused_and_its_target_left_alone(self):
        victim = self.root / "root-keys"
        victim.write_text("victim\n")
        victim.chmod(0o644)
        self.keys.parent.mkdir()
        self.keys.symlink_to(victim)
        with self.assertRaises(RuntimeError):
            self.install()
        self.assertEqual(victim.read_text(), "victim\n")
        self.assertEqual(victim.stat().st_mode & 0o777, 0o644)

    def test_a_linked_ssh_directory_is_refused(self):
        victim = self.root / "root-ssh"
        victim.mkdir(mode=0o755)
        (self.home / ".ssh").symlink_to(victim)
        with self.assertRaises(RuntimeError):
            self.install()
        self.assertEqual(list(victim.iterdir()), [])
        self.assertEqual(victim.stat().st_mode & 0o777, 0o755)

    def test_a_pipe_in_place_of_the_key_file_is_refused(self):
        self.keys.parent.mkdir()
        os.mkfifo(self.keys)
        with self.assertRaises(RuntimeError):
            self.install()


class OnboardingTests(PortalTestCase):
    KEY = "ssh-ed25519 " + base64.b64encode(b"k" * 51).decode()

    def setUp(self):
        super().setUp()
        self.agent = self.add_client("alpha", agent_token_hash=None)
        self.home = self.scratch / "home"
        self.home.mkdir()
        account = SimpleNamespace(pw_dir=str(self.home), pw_uid=os.getuid(), pw_gid=os.getgid())
        self.patch(pwd, "getpwnam", return_value=account)
        host_key = self.scratch / "host.pub"
        host_key.write_text("ssh-ed25519 AAAAhost root@target\n")
        self.patch(agent_api, "Path", side_effect=lambda path: host_key if "ssh_host_" in str(path) else Path(path))
        self.insert(
            "deployment_tokens", token_hash=core.token_hash("deploy"), client_id=self.agent.id,
            expires_at=core.now_ts() + 600, created_at=core.now_iso(),
        )

    def register(self):
        return self.client().post(
            "/api/onboard/register", headers=bearer("deploy"),
            json={"public_key": self.KEY, "source_hostname": "alpha.test", "has_mariadb": False},
        )

    def test_a_first_backup_starts_only_if_the_server_has_one(self):
        for columns, expected in (({"active": 1}, True), ({"active": 0}, False), (None, False)):
            with self.subTest(columns):
                self.execute("DELETE FROM server_backups")
                if columns:
                    self.add_server_backup(self.agent.id, **columns)
                self.execute("UPDATE deployment_tokens SET used_at=NULL")
                self.execute("UPDATE clients SET run_initial_backup=1")
                self.assertIs(self.register().json()["run_initial_backup"], expected)

    def test_a_source_registers_its_key_once(self):
        response = self.register()
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            (self.home / ".ssh" / "authorized_keys").read_text(),
            f"restrict {self.KEY} raven-client:{self.agent.id}\n",
        )
        self.assertEqual(self.register().status_code, 401)

    def test_a_linked_key_file_stops_the_registration(self):
        victim = self.scratch / "victim"
        victim.write_text("victim\n")
        (self.home / ".ssh").mkdir()
        (self.home / ".ssh" / "authorized_keys").symlink_to(victim)
        self.assertEqual(self.register().status_code, 409)
        self.assertEqual(victim.read_text(), "victim\n")
        row = self.row("SELECT agent_token_hash FROM clients WHERE id=?", self.agent.id)
        self.assertIsNone(row["agent_token_hash"])


class AgentTestCase(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.http = self.client()
        self.agent = self.add_client("alpha")
        self.other = self.add_client("bravo")

    def poll(self, agent=None, **payload):
        agent = agent or self.agent
        body = {"hostname": agent.hostname, "config_version": 1, **payload}
        return self.http.post("/api/agent/poll", json=body, headers=agent.headers)

    def report(self, event, agent=None, **payload):
        agent = agent or self.agent
        return self.http.post("/api/agent/status", json={"event": event, "payload": payload}, headers=agent.headers)

    def set_command_state(self, command_id, agent=None, **body):
        agent = agent or self.agent
        return self.http.post(f"/api/agent/commands/{command_id}", json=body, headers=agent.headers)

    def command(self, command_id):
        return self.row("SELECT * FROM backup_commands WHERE id=?", command_id)

    def client_row(self, agent=None):
        return self.row("SELECT * FROM clients WHERE id=?", (agent or self.agent).id)

    def events(self, agent=None):
        return self.rows("SELECT * FROM status_events WHERE client_id=? ORDER BY id", (agent or self.agent).id)

    def commands_in(self, status, agent=None):
        return self.count("backup_commands", "client_id=? AND status=?", (agent or self.agent).id, status)


class AgentPollTests(AgentTestCase):
    def test_a_bad_token_is_refused(self):
        response = self.http.post("/api/agent/poll", json={}, headers=bearer("wrong"))
        self.assertEqual(response.status_code, 401)
        self.assertIsNone(self.client_row()["last_poll_at"])

    def test_a_missing_token_is_refused(self):
        self.assertEqual(self.http.post("/api/agent/poll", json={}).status_code, 401)

    def test_the_token_of_a_deactivated_client_is_refused(self):
        self.execute("UPDATE clients SET active=0 WHERE id=?", self.agent.id)
        self.assertEqual(self.poll().status_code, 401)

    def test_a_good_token_gets_an_empty_answer_with_the_schedule(self):
        response = self.poll()
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["action"], "none")
        self.assertEqual(body["schedule"]["hour"], 2)
        self.assertEqual(body["schedule"]["interval_hours"], 24)
        self.assertNotIn("config_update", body)
        self.assertIsNotNone(self.client_row()["last_poll_at"])

    def test_a_body_that_is_no_json_still_counts_as_a_poll(self):
        response = self.http.post("/api/agent/poll", content=b"nonsense", headers=self.agent.headers)
        self.assertEqual(response.status_code, 200)

    def test_a_hostname_mismatch_is_refused_and_remembered(self):
        response = self.poll(hostname="renamed.raven.test")
        self.assertEqual(response.status_code, 409)
        row = self.client_row()
        self.assertEqual(row["reported_hostname"], "renamed.raven.test")
        self.assertIsNone(row["last_poll_at"])

    def test_a_hostname_mismatch_claims_no_command(self):
        command_id = self.add_command(self.agent.id)
        self.assertEqual(self.poll(hostname="renamed.raven.test").status_code, 409)
        self.assertEqual(self.command(command_id)["status"], "queued")

    def test_a_hostname_mismatch_keeps_an_invalid_name_out_of_the_database(self):
        self.assertEqual(self.poll(hostname="not a host name").status_code, 409)
        self.assertIsNone(self.client_row()["reported_hostname"])

    def test_the_matching_hostname_clears_a_remembered_mismatch(self):
        self.poll(hostname="renamed.raven.test")
        self.assertEqual(self.poll().status_code, 200)
        self.assertIsNone(self.client_row()["reported_hostname"])

    def test_a_queued_command_is_claimed_and_returned(self):
        policy = {"id": 7, "name": "Snapshot", "paths": []}
        command_id = self.add_command(
            self.agent.id, force=1, reason="schedule", due_at="2026-10-31T02:00:00+00:00",
            policy_snapshot=json.dumps(policy),
        )
        body = self.poll().json()
        self.assertEqual(body["action"], "backup")
        self.assertEqual(body["command_id"], command_id)
        self.assertEqual(body["reason"], "schedule")
        self.assertIs(body["force"], True)
        self.assertEqual(body["due_at"], "2026-10-31T02:00:00+00:00")
        self.assertEqual(body["policy"], policy)
        row = self.command(command_id)
        self.assertEqual(row["status"], "claimed")
        self.assertIsNotNone(row["claimed_at"])

    def test_a_claimed_command_is_not_handed_out_twice(self):
        self.add_command(self.agent.id)
        self.assertEqual(self.poll().json()["action"], "backup")
        self.assertEqual(self.poll().json()["action"], "none")

    def test_the_oldest_queued_command_comes_first(self):
        first = self.add_command(self.agent.id)
        self.add_command(self.agent.id)
        self.assertEqual(self.poll().json()["command_id"], first)

    def test_a_poll_never_returns_the_command_of_another_client(self):
        command_id = self.add_command(self.other.id)
        self.assertEqual(self.poll().json()["action"], "none")
        self.assertEqual(self.command(command_id)["status"], "queued")

    def test_a_stale_claim_is_handed_out_again(self):
        command_id = self.add_command(self.agent.id, status="claimed", claimed_at=hours_ago(1))
        body = self.poll().json()
        self.assertEqual(body["action"], "backup")
        self.assertEqual(body["command_id"], command_id)

    def test_a_fresh_claim_stays_with_the_agent(self):
        command_id = self.add_command(self.agent.id, status="claimed", claimed_at=core.now_iso())
        self.assertEqual(self.poll().json()["action"], "none")
        self.assertEqual(self.command(command_id)["status"], "claimed")

    def test_a_running_policy_cleanup_holds_the_command_back(self):
        command_id = self.add_command(self.agent.id)
        self.insert(
            "policy_cleanup_runs", policy_id=self.default_policy_id(), policy_name="x", status="running",
            requested_at=core.now_iso(),
        )
        self.assertEqual(self.poll().json()["action"], "none")
        self.assertEqual(self.command(command_id)["status"], "queued")

    def test_a_config_update_is_sent_on_a_version_mismatch(self):
        self.execute("UPDATE clients SET agent_config_version=5 WHERE id=?", self.agent.id)
        update = self.poll(config_version=4).json()["config_update"]
        self.assertEqual(update["version"], 5)
        config = core.tomllib.loads(base64.b64decode(update["content_b64"]).decode("utf-8"))
        self.assertEqual(config["backup"]["config_version"], 5)
        self.assertEqual(config["backup"]["expected_source_hostname"], self.agent.hostname)
        self.assertEqual(config["status"]["token"], self.agent.token)
        self.assertEqual(
            [item["target_name"] for item in config["backup_paths"]], ["etc", "home"]
        )
        self.assertEqual(config["backup"]["exclude_patterns"], [])

    def test_no_config_update_is_sent_on_a_matching_version(self):
        self.execute("UPDATE clients SET agent_config_version=5 WHERE id=?", self.agent.id)
        self.assertNotIn("config_update", self.poll(config_version=5).json())

    def test_a_poll_without_a_version_gets_the_config(self):
        response = self.http.post("/api/agent/poll", json={}, headers=self.agent.headers)
        self.assertEqual(response.json()["config_update"]["version"], 1)

    def test_a_config_update_stays_readable_with_a_quote_in_the_smtp_password(self):
        # build_agent_config pastes the password into the TOML without escaping
        # it. The agent then receives a file it cannot parse.
        self.execute(
            "UPDATE smtp_settings SET password_ciphertext=?", core.encrypt_deployment_token('pa"ss\\word')
        )
        update = self.poll(config_version=0).json()["config_update"]
        config = core.tomllib.loads(base64.b64decode(update["content_b64"]).decode("utf-8"))
        self.assertEqual(config["smtp"]["password"], 'pa"ss\\word')

    def test_a_different_script_digest_gets_the_current_script(self):
        update = self.poll(script_sha256="0" * 64).json()["script_update"]
        self.assertEqual(base64.b64decode(update["content_b64"]), AGENT_SCRIPT)
        self.assertEqual(self.poll(script_sha256=update["sha256"]).json().get("script_update"), None)

    def test_a_malformed_script_digest_is_refused(self):
        self.assertEqual(self.poll(script_sha256="xyz").status_code, 400)


class AgentTriggerTests(AgentTestCase):
    """A server orders the backup of itself."""

    def trigger(self, agent=None, **body):
        return self.http.post("/api/agent/commands/trigger", json={"force": True, "claim": True, "features": [], **body},
                              headers=(agent or self.agent).headers)

    def query(self, command_id, agent=None):
        return self.http.post(f"/api/agent/commands/{command_id}/query", json={}, headers=(agent or self.agent).headers)

    def test_only_an_agent_may_ask(self):
        self.assertEqual(self.http.post("/api/agent/commands/trigger", json={}).status_code, 401)
        self.execute("UPDATE clients SET active=0")
        self.assertEqual(self.trigger().status_code, 401)
        self.assertEqual(self.count("backup_commands"), 0)

    def test_an_order_is_handed_out_at_once_like_one_from_a_poll(self):
        answer = self.trigger().json()
        command = self.command(answer["command_id"])
        self.assertEqual((command["client_id"], command["reason"], command["status"], command["force"], command["requested_by"]),
                         (self.agent.id, "local", "claimed", 1, None))
        self.assertEqual(answer["action"], "backup")
        self.execute("UPDATE backup_commands SET status='queued'")
        polled = self.poll(features=[]).json()
        self.assertEqual(set(polled) - set(answer), {"server_time"})
        self.assertEqual({key: answer[key] for key in ("policy", "direct", "receiver", "force", "reason")},
                         {key: polled[key] for key in ("policy", "direct", "receiver", "force", "reason")})
        self.assertIn(self.agent.slug, self.row("SELECT * FROM audit_log WHERE action='backup.trigger'")["details"])

    def test_the_ticket_stays_the_only_way_in(self):
        self.execute("UPDATE clients SET receiver='only'")
        self.assertEqual(self.trigger(features=["receiver"]).json()["receiver"], "only")
        self.assertEqual(self.row("SELECT receiver FROM clients WHERE id=?", self.agent.id)["receiver"], "only")

    def test_an_order_that_waits_already_is_taken_and_forced(self):
        waiting = self.add_command(self.agent.id)
        self.assertEqual(self.trigger().json()["command_id"], waiting)
        self.assertEqual(self.command(waiting)["force"], 1)
        self.assertEqual(self.count("backup_commands"), 1)

    def test_during_a_backup_the_order_goes_behind_it(self):
        running = self.add_command(self.agent.id, status="running")
        answer = self.trigger(claim=False).json()
        self.assertEqual((answer["action"], answer["run"]["status"], answer["run"]["finished"]), ("none", "queued", False))
        self.assertNotEqual(answer["run"]["id"], running)
        self.assertEqual(self.command(running)["status"], "running")
        # Asking again adds nothing.
        self.assertEqual(self.trigger(claim=False).json()["run"]["id"], answer["run"]["id"])

    def test_what_a_dead_agent_left_behind_does_not_stand_in_the_way(self):
        dead = self.add_command(self.agent.id, status="running")
        self.assertEqual(self.trigger().json()["action"], "backup")
        self.assertEqual(self.command(dead)["status"], "failure")

    def test_an_order_taken_and_never_begun_is_handed_out_again(self):
        taken = self.add_command(self.agent.id, status="claimed", claimed_at=core.now_iso())
        self.assertEqual(self.trigger().json()["command_id"], taken)

    def test_it_waits_for_a_cleanup_of_its_policy(self):
        self.insert("policy_cleanup_runs", policy_id=self.default_policy_id(), policy_name="x", status="running",
                    requested_at=core.now_iso())
        answer = self.trigger().json()
        self.assertEqual((answer["action"], answer["run"]["status"]), ("none", "queued"))

    def test_a_paused_backup_can_be_asked_for_and_none_cannot(self):
        self.execute("UPDATE server_backups SET active=0")
        self.assertEqual(self.trigger().json()["action"], "backup")
        self.execute("DELETE FROM backup_commands")
        self.execute("DELETE FROM server_backups")
        response = self.trigger()
        self.assertEqual(response.status_code, 409)
        self.assertIn("keine Sicherung", response.text)
        self.assertEqual(self.count("backup_commands"), 0)

    def test_a_server_sees_only_its_own_orders(self):
        command = self.trigger().json()["command_id"]
        self.assertFalse(self.query(command).json()["run"]["finished"])
        self.assertEqual(self.query(command, self.other).status_code, 404)
        self.set_command_state(command, status="success", run_id="20260101000000000", message="fertig")
        run = self.query(command).json()["run"]
        self.assertEqual((run["status"], run["finished"], run["message"]), ("success", True, "fertig"))

    def test_the_pages_say_where_the_order_came_from(self):
        self.trigger()
        admin = self.session("admin")
        for path in (f"/clients/{self.agent.id}/backup?tab=history", "/processes?tab=runs"):
            self.assertIn("Aufruf am Server", admin.get(path).text)


class AgentCommandStateTests(AgentTestCase):
    def test_running_records_the_start(self):
        command_id = self.add_command(self.agent.id, status="claimed")
        response = self.set_command_state(command_id, status="running", run_id="run-1", message="los")
        self.assertEqual(response.status_code, 200)
        row = self.command(command_id)
        self.assertEqual(row["status"], "running")
        self.assertEqual(row["run_id"], "run-1")
        self.assertEqual(row["message"], "los")
        self.assertIsNotNone(row["started_at"])
        self.assertIsNone(row["finished_at"])

    def test_every_final_state_records_the_end_and_keeps_the_run_id(self):
        for status in ("success", "failure", "skipped"):
            with self.subTest(status):
                command_id = self.add_command(self.agent.id, status="running", run_id="run-1")
                self.assertEqual(self.set_command_state(command_id, status=status).status_code, 200)
                row = self.command(command_id)
                self.assertEqual(row["status"], status)
                self.assertEqual(row["run_id"], "run-1")
                self.assertIsNotNone(row["finished_at"])

    def test_a_skipped_slot_that_a_backup_already_covered_counts_as_done(self):
        # Onboarding: the scheduler queues today's slot, then the initial backup fulfils it.
        self.execute(
            "UPDATE clients SET last_success_at=? WHERE id=?", "2026-12-08T09:53:58+00:00", self.agent.id
        )
        command_id = self.add_command(
            self.agent.id, status="claimed", reason="schedule", due_at="2026-12-08T00:00:00+01:00"
        )
        message = "Intervall nicht abgelaufen: Termin ist durch das Backup bereits erfuellt"
        self.assertEqual(self.set_command_state(command_id, status="skipped", message=message).status_code, 200)
        row = self.command(command_id)
        self.assertEqual(row["status"], "satisfied")
        self.assertEqual(row["message"], "Termin ist durch das Backup bereits erfuellt")
        self.assertIsNotNone(row["finished_at"])

    def test_a_skip_stays_a_refusal_unless_a_backup_covered_the_slot(self):
        cases = {
            "manual trigger": {"reason": "manual", "due_at": "2026-12-08T00:00:00+01:00"},
            "older backup": {"reason": "schedule", "due_at": "2026-12-09T00:00:00+01:00"},
        }
        self.execute(
            "UPDATE clients SET last_success_at=? WHERE id=?", "2026-12-08T09:53:58+00:00", self.agent.id
        )
        for name, columns in cases.items():
            with self.subTest(name):
                command_id = self.add_command(self.agent.id, status="claimed", **columns)
                self.set_command_state(command_id, status="skipped", message="Intervall nicht abgelaufen: x")
                row = self.command(command_id)
                self.assertEqual(row["status"], "skipped")
                self.assertEqual(row["message"], "Intervall nicht abgelaufen: x")

    def test_a_final_state_takes_a_new_run_id(self):
        command_id = self.add_command(self.agent.id, status="running")
        self.set_command_state(command_id, status="success", run_id="run-2")
        self.assertEqual(self.command(command_id)["run_id"], "run-2")

    def test_a_status_outside_the_contract_is_refused(self):
        command_id = self.add_command(self.agent.id)
        for status in ("queued", "claimed", "satisfied", ""):
            with self.subTest(status):
                self.assertEqual(self.set_command_state(command_id, status=status).status_code, 400)
        self.assertEqual(self.command(command_id)["status"], "queued")

    def test_a_body_that_is_no_json_is_refused(self):
        command_id = self.add_command(self.agent.id)
        response = self.http.post(
            f"/api/agent/commands/{command_id}", content=b"nonsense", headers=self.agent.headers
        )
        self.assertEqual(response.status_code, 400)

    def test_an_unknown_command_is_not_found(self):
        self.assertEqual(self.set_command_state(99, status="running").status_code, 404)

    def test_a_client_cannot_touch_the_command_of_another_client(self):
        command_id = self.add_command(self.other.id, status="claimed")
        for status in ("running", "success", "failure", "skipped"):
            with self.subTest(status):
                response = self.set_command_state(command_id, agent=self.agent, status=status, run_id="forged")
                self.assertEqual(response.status_code, 404)
        row = self.command(command_id)
        self.assertEqual(row["status"], "claimed")
        self.assertIsNone(row["run_id"])


class AgentStatusTests(AgentTestCase):
    def test_a_bad_token_is_refused(self):
        response = self.http.post("/api/agent/status", json={"event": "started"}, headers=bearer("wrong"))
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.count("status_events"), 0)

    def test_an_unknown_event_is_refused(self):
        self.assertEqual(self.report("exploded").status_code, 400)
        self.assertEqual(self.count("status_events"), 0)

    def test_a_body_that_is_no_json_is_refused(self):
        response = self.http.post("/api/agent/status", content=b"nonsense", headers=self.agent.headers)
        self.assertEqual(response.status_code, 400)

    def test_a_payload_that_is_no_object_is_refused(self):
        # The overview reads fields from every stored payload.
        for payload in (["x"], "x", 5):
            with self.subTest(payload):
                response = self.http.post(
                    "/api/agent/status", json={"event": "success", "payload": payload}, headers=self.agent.headers
                )
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.count("status_events"), 0)
        self.assertEqual(self.session("admin").get("/").status_code, 200)

    def test_a_body_that_is_no_object_is_refused_everywhere(self):
        command_id = self.add_command(self.agent.id, status="running")
        for path in ("status", "logs", f"commands/{command_id}"):
            with self.subTest(path):
                response = self.http.post(f"/api/agent/{path}", json=["x"], headers=self.agent.headers)
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.http.post("/api/agent/poll", json=["x"], headers=self.agent.headers).status_code, 200)

    def test_an_older_payload_that_is_no_object_does_not_break_the_pages(self):
        self.insert(
            "status_events", client_id=self.agent.id, event="success", payload='["x"]', created_at=core.now_iso()
        )
        self.execute("UPDATE clients SET last_event='success',last_payload='[1]' WHERE id=?", self.agent.id)
        admin = self.session("admin")
        for path in ("/", f"/clients/{self.agent.id}"):
            self.assertEqual(admin.get(path).status_code, 200, path)

    def test_a_file_name_that_is_no_utf8_does_not_lose_the_report(self):
        # The agent names such files with half characters, which SQLite refuses.
        name = "/srv/k\udcfcche.db"
        body = json.dumps({"event": "success", "payload": {"sqlite": [name], "note": "ä 😀"}})
        response = self.http.post("/api/agent/status", content=body, headers=self.agent.headers)
        self.assertEqual(response.status_code, 200)
        payload = json.loads(self.client_row()["last_payload"])
        self.assertEqual((payload["sqlite"], payload["note"]), (["/srv/k?che.db"], "ä 😀"))
        self.assertIsNotNone(self.client_row()["last_success_at"])
        response = self.http.post("/api/agent/logs", headers=self.agent.headers, content=json.dumps({
            "upload_id": "a" * 32, "status": "success", "source_hostname": self.client_row()["source_hostname"],
            "log_text": name, "report": {"file": name},
        }))
        self.assertEqual(response.status_code, 200, response.text)

    def test_a_run_id_that_is_no_text_does_not_break_the_report(self):
        self.assertEqual(self.report("success", run_id={"a": 1}).status_code, 200)

    def test_started_opens_the_command_and_the_client(self):
        command_id = self.add_command(self.agent.id, status="claimed")
        self.assertEqual(self.report("started", command_id=command_id, run_id="run-1").status_code, 200)
        row = self.command(command_id)
        self.assertEqual(row["status"], "running")
        self.assertEqual(row["run_id"], "run-1")
        self.assertIsNotNone(row["started_at"])
        self.assertEqual(self.client_row()["last_event"], "started")
        self.assertEqual([event["event"] for event in self.events()], ["started"])

    def test_started_keeps_the_time_the_command_state_recorded(self):
        started_at = hours_ago(1)
        command_id = self.add_command(self.agent.id, status="running", started_at=started_at)
        self.report("started", command_id=command_id)
        self.assertEqual(self.command(command_id)["started_at"], started_at)

    def test_success_closes_the_command_and_records_the_success(self):
        command_id = self.add_command(self.agent.id, status="running")
        self.report("success", command_id=command_id, run_id="run-1")
        row = self.command(command_id)
        self.assertEqual(row["status"], "success")
        self.assertIsNotNone(row["finished_at"])
        client = self.client_row()
        self.assertEqual(client["last_event"], "success")
        self.assertIsNotNone(client["last_success_at"])

    def test_failure_closes_the_command_without_recording_a_success(self):
        command_id = self.add_command(self.agent.id, status="running")
        self.report("failure", command_id=command_id, error="kaputt")
        self.assertEqual(self.command(command_id)["status"], "failure")
        client = self.client_row()
        self.assertEqual(client["last_event"], "failure")
        self.assertIsNone(client["last_success_at"])

    def test_a_heartbeat_leaves_the_command_alone(self):
        command_id = self.add_command(self.agent.id, status="running")
        self.report("heartbeat", command_id=command_id)
        self.assertEqual(self.command(command_id)["status"], "running")

    def test_the_payload_is_stored_with_the_event(self):
        self.report("success", run_id="run-1", logical_run_bytes=4096)
        event = self.events()[0]
        self.assertEqual(event["run_id"], "run-1")
        self.assertEqual(json.loads(event["payload"])["logical_run_bytes"], 4096)
        self.assertEqual(json.loads(self.client_row()["last_payload"])["logical_run_bytes"], 4096)

    def test_a_client_cannot_touch_the_command_of_another_client(self):
        command_id = self.add_command(self.other.id, status="running", run_id="genuine")
        for event in ("started", "success", "failure"):
            with self.subTest(event):
                response = self.report(event, agent=self.agent, command_id=command_id, run_id="forged")
                self.assertEqual(response.status_code, 200)
                row = self.command(command_id)
                self.assertEqual(row["status"], "running")
                self.assertEqual(row["run_id"], "genuine")
                self.assertIsNone(row["finished_at"])
        self.assertEqual(self.events(self.other), [])
        self.assertIsNone(self.client_row(self.other)["last_event"])


class CloseDeadRunTests(AgentTestCase):
    def open_run(self, **columns):
        self.execute(
            "UPDATE clients SET last_event='started',last_event_at=? WHERE id=?", hours_ago(1), self.agent.id
        )
        return self.add_command(self.agent.id, status="running", started_at=hours_ago(1), **columns)

    def test_a_poll_closes_the_run_of_a_dead_agent(self):
        command_id = self.open_run(run_id="run-1")
        self.assertEqual(self.poll().status_code, 200)
        row = self.command(command_id)
        self.assertEqual(row["status"], "failure")
        self.assertEqual(row["message"], "Agent hat den Lauf ohne Abschlussmeldung beendet")
        self.assertIsNotNone(row["finished_at"])
        self.assertEqual(self.client_row()["last_event"], "failure")

    def test_a_poll_writes_one_event_for_the_closed_run(self):
        self.open_run()
        self.poll()
        events = self.events()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event"], "failure")
        self.assertEqual(
            json.loads(events[0]["payload"]), {"error": "Agent hat den Lauf ohne Abschlussmeldung beendet"}
        )

    def test_the_next_poll_writes_no_second_event(self):
        self.open_run()
        self.poll()
        self.poll()
        self.assertEqual(len(self.events()), 1)

    def test_a_poll_with_nothing_open_writes_no_event(self):
        self.execute(
            "UPDATE clients SET last_event='success',last_event_at=? WHERE id=?", hours_ago(1), self.agent.id
        )
        self.add_command(self.agent.id, status="success")
        self.assertEqual(self.poll().status_code, 200)
        self.assertEqual(self.events(), [])
        self.assertEqual(self.client_row()["last_event"], "success")

    def test_a_host_without_any_history_writes_no_event(self):
        self.poll()
        self.assertEqual(self.events(), [])
        self.assertIsNone(self.client_row()["last_event"])

    def test_a_started_event_without_a_command_is_closed_too(self):
        self.execute(
            "UPDATE clients SET last_event='started',last_event_at=? WHERE id=?", hours_ago(1), self.agent.id
        )
        self.poll()
        self.assertEqual(self.client_row()["last_event"], "failure")
        self.assertEqual(len(self.events()), 1)

    def test_a_running_command_without_a_started_event_is_closed_too(self):
        command_id = self.add_command(self.agent.id, status="running", started_at=hours_ago(1))
        self.poll()
        self.assertEqual(self.command(command_id)["status"], "failure")
        self.assertEqual(len(self.events()), 1)

    def test_a_queued_or_claimed_command_is_no_open_run(self):
        claimed = self.add_command(self.agent.id, status="claimed", claimed_at=core.now_iso())
        queued = self.add_command(self.agent.id, status="queued")
        self.poll()
        self.assertEqual(self.command(claimed)["status"], "claimed")
        self.assertEqual(self.command(queued)["status"], "claimed")
        self.assertEqual(self.events(), [])

    def test_the_run_of_another_host_stays_open(self):
        self.open_run()
        other_command = self.add_command(self.other.id, status="running", started_at=hours_ago(1))
        self.poll()
        self.assertEqual(self.command(other_command)["status"], "running")
        self.assertEqual(self.events(self.other), [])

    def test_the_host_gets_a_scheduled_command_afterwards(self):
        self.open_run()
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands_in("queued"), 0)
        self.assertEqual(self.poll().json()["action"], "none")
        workers.enqueue_due_schedules()
        body = self.poll().json()
        self.assertEqual(body["action"], "backup")
        self.assertEqual(body["reason"], "schedule")

    def test_the_host_gets_a_manual_command_afterwards(self):
        self.open_run()
        admin = self.session("admin")
        trigger = f"/clients/{self.agent.id}/backup/trigger"
        self.assertEqual(admin.submit(trigger, force="1").status_code, 409)
        self.poll()
        self.assertEqual(admin.submit(trigger, force="1").status_code, 303)
        self.assertEqual(self.poll().json()["action"], "backup")


class ReleaseSilentAgentsTests(AgentTestCase):
    SILENT = workers.SILENT_AGENT_HOURS + 1
    RECENT = workers.SILENT_AGENT_HOURS - 1

    def silent_run(self, hours):
        self.execute(
            "UPDATE clients SET last_event='started',last_event_at=? WHERE id=?", hours_ago(hours), self.agent.id
        )
        return self.add_command(self.agent.id, status="running", started_at=hours_ago(hours))

    def test_a_run_older_than_the_limit_is_closed(self):
        command_id = self.silent_run(self.SILENT)
        workers.release_silent_agents()
        row = self.command(command_id)
        self.assertEqual(row["status"], "failure")
        self.assertEqual(row["message"], LATE_REPORT)
        self.assertEqual(self.client_row()["last_event"], "failure")
        self.assertEqual([event["event"] for event in self.events()], ["failure"])

    def test_a_younger_run_stays_open(self):
        command_id = self.silent_run(self.RECENT)
        workers.release_silent_agents()
        self.assertEqual(self.command(command_id)["status"], "running")
        self.assertEqual(self.client_row()["last_event"], "started")
        self.assertEqual(self.events(), [])

    def test_a_silent_command_alone_is_enough(self):
        command_id = self.add_command(self.agent.id, status="running", started_at=hours_ago(self.SILENT))
        workers.release_silent_agents()
        self.assertEqual(self.command(command_id)["status"], "failure")

    def test_a_silent_started_event_alone_is_enough(self):
        self.execute(
            "UPDATE clients SET last_event='started',last_event_at=? WHERE id=?",
            hours_ago(self.SILENT), self.agent.id,
        )
        workers.release_silent_agents()
        self.assertEqual(self.client_row()["last_event"], "failure")

    def test_only_the_silent_host_is_closed(self):
        command_id = self.silent_run(self.SILENT)
        other_command = self.add_command(self.other.id, status="running", started_at=hours_ago(self.RECENT))
        workers.release_silent_agents()
        self.assertEqual(self.command(command_id)["status"], "failure")
        self.assertEqual(self.command(other_command)["status"], "running")

    def test_running_it_twice_writes_one_event(self):
        self.silent_run(self.SILENT)
        workers.release_silent_agents()
        workers.release_silent_agents()
        self.assertEqual(len(self.events()), 1)

    def test_a_closed_host_is_free_for_the_next_command(self):
        self.silent_run(self.SILENT)
        workers.release_silent_agents()
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands_in("queued"), 1)

    def test_a_late_success_report_overrides_the_closure(self):
        command_id = self.silent_run(self.SILENT)
        workers.release_silent_agents()
        self.assertEqual(self.report("success", command_id=command_id, run_id="run-1").status_code, 200)
        row = self.command(command_id)
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["run_id"], "run-1")
        client = self.client_row()
        self.assertEqual(client["last_event"], "success")
        self.assertIsNotNone(client["last_success_at"])
        self.assertEqual([event["event"] for event in self.events()], ["failure", "success"])

    def test_a_late_command_state_overrides_the_closure(self):
        command_id = self.silent_run(self.SILENT)
        workers.release_silent_agents()
        self.set_command_state(command_id, status="success", message="Backup erfolgreich")
        row = self.command(command_id)
        self.assertEqual(row["status"], "success")
        self.assertEqual(row["message"], "Backup erfolgreich")

    def test_a_late_success_satisfies_the_slot(self):
        command_id = self.silent_run(self.SILENT)
        workers.release_silent_agents()
        self.report("success", command_id=command_id)
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands_in("queued"), 0)
        self.assertEqual(self.commands_in("satisfied"), 1)


class EnqueueDueSchedulesTests(AgentTestCase):
    def setUp(self):
        super().setUp()
        self.execute("DELETE FROM clients WHERE id=?", self.other.id)

    def queued(self):
        return self.rows("SELECT * FROM backup_commands WHERE status='queued' ORDER BY id")

    def freeze(self, moment):
        FrozenClock.current = moment
        for module in PORTAL_MODULES:
            if hasattr(module, "datetime"):
                self.patch(module, "datetime", new=FrozenClock)

    def test_a_due_host_gets_a_command_with_the_policy(self):
        workers.enqueue_due_schedules()
        commands = self.queued()
        self.assertEqual(len(commands), 1)
        self.assertEqual(commands[0]["client_id"], self.agent.id)
        self.assertEqual(commands[0]["reason"], "schedule")
        self.assertEqual(commands[0]["force"], 0)
        self.assertEqual(commands[0]["schedule_key"].split(":", 1)[0], str(self.agent.id))
        policy = json.loads(commands[0]["policy_snapshot"])
        self.assertEqual(policy["id"], self.default_policy_id())

    def test_every_pass_of_one_slot_creates_one_command(self):
        for _ in range(3):
            workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands"), 1)

    def test_a_failed_command_is_not_repeated_within_its_slot(self):
        workers.enqueue_due_schedules()
        self.execute("UPDATE backup_commands SET status='failure'")
        workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands"), 1)

    def test_the_next_slot_creates_the_next_command(self):
        start = datetime(2026, 10, 30, 12, 0, tzinfo=timezone.utc)
        self.freeze(start)
        workers.enqueue_due_schedules()
        self.execute("UPDATE backup_commands SET status='failure'")
        FrozenClock.current = start + timedelta(hours=24)
        workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands"), 2)
        self.assertEqual(len(self.queued()), 1)

    def test_every_host_gets_its_own_command(self):
        self.add_client("charlie")
        workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands", "status='queued'"), 2)

    def test_a_host_with_an_open_command_is_skipped(self):
        for status in ("queued", "claimed", "running"):
            with self.subTest(status):
                self.execute("DELETE FROM backup_commands")
                self.add_command(self.agent.id, status=status)
                workers.enqueue_due_schedules()
                self.assertEqual(self.count("backup_commands"), 1)
                self.assertEqual(self.count("backup_commands", "reason='schedule'"), 0)

    def test_a_host_with_a_started_run_is_skipped(self):
        self.execute("UPDATE clients SET last_event='started' WHERE id=?", self.agent.id)
        workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands"), 0)

    def test_a_skipped_host_gets_its_command_once_the_run_ended(self):
        self.execute("UPDATE clients SET last_event='started' WHERE id=?", self.agent.id)
        workers.enqueue_due_schedules()
        self.execute("UPDATE clients SET last_event='failure' WHERE id=?", self.agent.id)
        workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands", "status='queued'"), 1)

    def test_a_host_during_a_policy_cleanup_is_skipped(self):
        self.insert(
            "policy_cleanup_runs", policy_id=self.default_policy_id(), policy_name="x", status="queued",
            requested_at=core.now_iso(),
        )
        workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands"), 0)

    def test_a_successful_host_only_gets_a_bookkeeping_row(self):
        self.execute("UPDATE clients SET last_success_at=? WHERE id=?", core.now_iso(), self.agent.id)
        workers.enqueue_due_schedules()
        workers.enqueue_due_schedules()
        rows = self.rows("SELECT status FROM backup_commands")
        self.assertEqual([row["status"] for row in rows], ["satisfied"])

    def test_inactive_and_unboarded_hosts_are_left_out(self):
        self.add_client("charlie", active=0)
        self.add_client("delta", agent_token_hash=None)
        self.execute("UPDATE clients SET active=0 WHERE id=?", self.agent.id)
        workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands"), 0)

    def host_with_jitter(self, slot, wanted, **columns):
        """Add a host of a spread 12:00 policy whose stable jitter for this slot suits the test."""
        policy_id = self.add_policy("Spread", schedule_hour=12, start_offset_minutes=60)
        jitter, slug = next(
            (workers.backup_schedule.slot_jitter(slug, slot, 60), slug)
            for slug in (f"host{index}" for index in range(200))
            if wanted(workers.backup_schedule.slot_jitter(slug, slot, 60))
        )
        return self.add_client(slug, policy_id=policy_id, **columns), jitter

    def test_a_positive_start_offset_holds_the_command_until_its_planned_moment(self):
        slot = datetime(2026, 10, 30, 12, 0).astimezone()
        host, jitter = self.host_with_jitter(slot, lambda minutes: minutes >= 30)
        self.freeze(slot + timedelta(minutes=jitter - 1))
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands_in("queued", host), 0)
        FrozenClock.current = slot + timedelta(minutes=jitter)
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands_in("queued", host), 1)

    def test_a_negative_start_offset_starts_the_host_before_the_wish_time(self):
        # The policy form promises "± Minuten um die Wunschzeit".
        slot = datetime(2026, 10, 30, 12, 0).astimezone()
        previous_success = (slot - timedelta(hours=23)).isoformat()
        host, jitter = self.host_with_jitter(
            slot, lambda minutes: minutes <= -30, last_success_at=previous_success
        )
        self.freeze(slot + timedelta(minutes=jitter + 1))
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands_in("queued", host), 1)

    def test_an_inactive_policy_does_not_stop_the_other_hosts(self):
        self.freeze(datetime(2026, 7, 10, 23, 0, tzinfo=timezone.utc))
        active = self.add_policy("Aktiv")
        inactive = self.add_policy("Inaktiv")
        self.execute("UPDATE backup_policies SET active=0 WHERE id=?", inactive)
        self.execute("UPDATE server_backups SET policy_id=? WHERE client_id=?", inactive, self.agent.id)
        other = self.add_client("beta", policy_id=active)
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands_in("queued", self.agent), 0)
        self.assertEqual(self.commands_in("queued", other), 1)

    def test_the_night_the_clocks_go_back_gets_one_backup(self):
        self.patch(workers.backup_schedule, "system_zone", return_value=ZoneInfo("Europe/Vienna"))
        policy_id = self.add_policy("Nachts", schedule_hour=2)
        self.execute("UPDATE server_backups SET policy_id=? WHERE client_id=?", policy_id, self.agent.id)
        self.freeze(datetime(2026, 10, 25, 0, 1, tzinfo=timezone.utc))  # 02:01 summer time
        workers.enqueue_due_schedules()
        self.assertEqual(self.commands_in("queued"), 1)
        self.execute("UPDATE backup_commands SET status='success'")
        self.execute(
            "UPDATE clients SET last_event='success',last_success_at=? WHERE id=?",
            "2026-10-25T00:20:00+00:00", self.agent.id,
        )
        for hour in range(1, 20):
            FrozenClock.current = datetime(2026, 10, 25, hour, 30, tzinfo=timezone.utc)
            workers.enqueue_due_schedules()
        self.assertEqual(self.count("backup_commands"), 1)


class PolicyUpdateTests(AgentTestCase):
    FORM = {
        "name": "Geaenderte Policy", "schedule_hour": 3, "schedule_minute": 15, "interval_hours": 12,
        "retention_days": 14, "minimum_snapshots_to_keep": 3,
    }

    def setUp(self):
        super().setUp()
        self.policy_id = self.add_policy("Assigned")
        self.bystander = self.other
        self.execute("UPDATE server_backups SET policy_id=? WHERE client_id=?", self.policy_id, self.agent.id)
        self.second = self.add_client("charlie", policy_id=self.policy_id, agent_config_version=7)
        self.admin = self.session("admin")

    def versions(self):
        return {
            agent.slug: self.client_row(agent)["agent_config_version"]
            for agent in (self.agent, self.second, self.bystander)
        }

    def test_saving_a_policy_bumps_its_assigned_clients(self):
        response = self.admin.submit(f"/policies/{self.policy_id}", **self.FORM)
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.versions(), {"alpha": 2, "charlie": 8, "bravo": 1})
        self.assertIsNotNone(self.client_row()["agent_config_updated_at"])
        self.assertIsNone(self.client_row(self.bystander)["agent_config_updated_at"])

    def test_crontab_backup_is_on_by_default_and_follows_the_form(self):
        query = "SELECT crontab_enabled FROM backup_policies WHERE id=?"
        self.assertEqual(self.row(query, self.policy_id)["crontab_enabled"], 1)
        with closing(core.db()) as connection:
            self.assertTrue(workers.policy_payload(connection, self.policy_id)["crontab_enabled"])
        self.admin.submit(f"/policies/{self.policy_id}", **self.FORM)
        self.assertEqual(self.row(query, self.policy_id)["crontab_enabled"], 0)
        with closing(core.db()) as connection:
            self.assertFalse(workers.policy_payload(connection, self.policy_id)["crontab_enabled"])
        self.admin.submit(f"/policies/{self.policy_id}", **self.FORM, crontab_enabled="on")
        self.assertEqual(self.row(query, self.policy_id)["crontab_enabled"], 1)

    def test_sqlite_and_volumes_are_off_until_a_policy_asks_for_them(self):
        query = "SELECT sqlite_enabled,docker_volumes_enabled FROM backup_policies WHERE id=?"

        def stored(policy_id):
            return tuple(self.row(query, policy_id).values())

        self.assertEqual(stored(self.policy_id), (0, 0))
        self.admin.submit(f"/policies/{self.policy_id}", **self.FORM, sqlite_enabled="on", docker_volumes_enabled="on")
        self.assertEqual(stored(self.policy_id), (1, 1))
        with closing(core.db()) as connection:
            payload = workers.policy_payload(connection, self.policy_id)
        self.assertEqual((payload["sqlite_enabled"], payload["docker_volumes_enabled"]), (True, True))
        body = self.poll(config_version=1).json()
        config = core.tomllib.loads(base64.b64decode(body["config_update"]["content_b64"]).decode("utf-8"))
        self.assertTrue(config["backup"]["sqlite_enabled"] and config["backup"]["docker_volumes_enabled"])
        response = self.admin.submit(f"/policies/{self.policy_id}/duplicate", name="Assigned Kopie")
        self.assertEqual(stored(int(response.headers["location"].split("/")[2].split("?")[0])), (1, 1))
        self.admin.submit(f"/policies/{self.policy_id}", **self.FORM)
        self.assertEqual(stored(self.policy_id), (0, 0))

    def test_the_paths_tab_knows_exclusions_of_docker_volumes(self):
        self.admin.submit(f"/policies/{self.policy_id}/exclusions", pattern="/var/lib/docker/volumes/models")
        path = f"/policies/{self.policy_id}?tab=paths"
        self.assertIn("keinen Ordner dieser Policy", self.admin.get(path).text)
        self.admin.submit(f"/policies/{self.policy_id}", **self.FORM, docker_volumes_enabled="on")
        self.assertIn("<code>/var/lib/docker/volumes/models</code></td><td>Docker-Volumes</td>", self.admin.get(path).text)

    def test_adding_a_path_bumps_its_assigned_clients(self):
        response = self.admin.submit(
            f"/policies/{self.policy_id}/paths", source_path="/srv/data", target_name="data"
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.versions(), {"alpha": 2, "charlie": 8, "bravo": 1})
        path = self.row("SELECT * FROM policy_paths WHERE policy_id=?", self.policy_id)
        self.assertEqual((path["source_path"], path["target_name"], path["mode"]), ("/srv/data", "data", "tar"))

    def test_removing_a_path_bumps_its_assigned_clients(self):
        path_id = self.insert(
            "policy_paths", policy_id=self.policy_id, source_path="/srv", target_name="srv", mode="tar"
        )
        response = self.admin.submit(f"/policies/{self.policy_id}/paths/{path_id}/delete")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.versions(), {"alpha": 2, "charlie": 8, "bravo": 1})

    def test_a_refused_change_bumps_nothing(self):
        before = self.versions()
        cases = (
            (f"/policies/{self.policy_id}", {**self.FORM, "schedule_hour": 25}),
            (f"/policies/{self.policy_id}", {**self.FORM, "interval_hours": 5}),
            (f"/policies/{self.policy_id}", {**self.FORM, "name": "x"}),
            (f"/policies/{self.policy_id}/paths", {"source_path": "/", "target_name": "x"}),
            (f"/policies/{self.policy_id}/paths", {"source_path": "/srv/../etc", "target_name": "x"}),
        )
        for path, form in cases:
            with self.subTest(path, form=form):
                self.assertEqual(self.admin.submit(path, **form).status_code, 400)
        self.assertEqual(self.versions(), before)

    def test_an_exclusion_reaches_the_agent_and_bumps_its_clients(self):
        response = self.admin.submit(
            f"/policies/{self.policy_id}/exclusions", pattern=" /etc/compose/app/data/backups/ "
        )
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.versions(), {"alpha": 2, "charlie": 8, "bravo": 1})
        self.admin.submit(f"/policies/{self.policy_id}/exclusions", pattern="*.tmp")
        with closing(core.db()) as connection:
            payload = workers.policy_payload(connection, self.policy_id)
        self.assertEqual(payload["exclude_patterns"], ["/etc/compose/app/data/backups", "*.tmp"])
        self.assertEqual(self.admin.submit(f"/policies/{self.policy_id}/exclusions", pattern="*.tmp").status_code, 409)
        exclusion = self.row("SELECT id FROM policy_exclusions WHERE pattern='*.tmp'")
        self.admin.submit(f"/policies/{self.policy_id}/exclusions/{exclusion['id']}/delete")
        self.assertEqual(self.versions(), {"alpha": 4, "charlie": 10, "bravo": 1})
        self.assertEqual(self.admin.submit(f"/policies/{self.policy_id}/exclusions/{exclusion['id']}/delete").status_code, 404)

    def test_unsafe_exclusions_are_refused(self):
        before = self.versions()
        for pattern in ("/", "/etc/../root", "/etc/**/cache", "a\\b", "a//b"):
            with self.subTest(pattern):
                response = self.admin.submit(f"/policies/{self.policy_id}/exclusions", pattern=pattern)
                self.assertEqual(response.status_code, 400)
        self.assertEqual(self.versions(), before)

    def test_the_paths_tab_says_which_folder_an_exclusion_hits(self):
        self.insert("policy_paths", policy_id=self.policy_id, source_path="/etc", target_name="etc", mode="tar")
        for pattern in ("/etc/compose/*/cache", "/srv/data", "node_modules"):
            self.admin.submit(f"/policies/{self.policy_id}/exclusions", pattern=pattern)
        page = self.admin.get(f"/policies/{self.policy_id}?tab=paths").text
        self.assertIn("<code>/etc/compose/*/cache</code></td><td>etc</td>", page)
        self.assertIn("keinen Ordner dieser Policy", page)
        self.assertIn("alle Ordner, in jeder Tiefe", page)

    def test_a_duplicated_policy_keeps_its_exclusions(self):
        self.admin.submit(f"/policies/{self.policy_id}/exclusions", pattern="terrain-cache")
        response = self.admin.submit(f"/policies/{self.policy_id}/duplicate", name="Assigned Kopie")
        new_id = int(response.headers["location"].split("/")[2].split("?")[0])
        self.assertEqual(self.row("SELECT pattern FROM policy_exclusions WHERE policy_id=?", new_id)["pattern"], "terrain-cache")

    def test_removing_a_path_that_does_not_exist_bumps_nothing(self):
        # policy_path_delete commits the version bump before it answers 404, so
        # a double click on "remove" makes every agent rewrite its config.
        before = self.versions()
        self.assertEqual(self.admin.submit(f"/policies/{self.policy_id}/paths/999/delete").status_code, 404)
        self.assertEqual(self.versions(), before)

    def test_a_duplicate_path_is_refused(self):
        form = {"source_path": "/srv/data", "target_name": "data"}
        self.admin.submit(f"/policies/{self.policy_id}/paths", **form)
        before = self.versions()
        self.assertEqual(self.admin.submit(f"/policies/{self.policy_id}/paths", **form).status_code, 409)
        self.assertEqual(self.versions(), before)

    def test_an_unknown_policy_is_not_found(self):
        self.assertEqual(self.admin.submit("/policies/999", **self.FORM).status_code, 404)

    def test_the_next_poll_delivers_the_new_config_and_schedule(self):
        self.admin.submit(f"/policies/{self.policy_id}", **self.FORM)
        body = self.poll(config_version=1).json()
        self.assertEqual(body["config_update"]["version"], 2)
        self.assertEqual(body["schedule"]["hour"], 3)
        self.assertEqual(body["schedule"]["minute"], 15)
        self.assertEqual(body["schedule"]["interval_hours"], 12)
        config = core.tomllib.loads(base64.b64decode(body["config_update"]["content_b64"]).decode("utf-8"))
        self.assertEqual(config["schedule"], {"hour": 3, "minute": 15, "interval_hours": 12})


class DefaultPolicyTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")
        self.seeded = self.default_policy_id()
        self.server = self.add_client("bravo", policy_id=None)
        # Sorts before "Standard Zstd Archive", which used to win the preselection.
        self.alphabetical_first = self.add_policy("Aaa Webserver")

    def defaults(self):
        return [row["id"] for row in self.rows("SELECT id FROM backup_policies WHERE is_default=1")]

    def selected_option(self):
        match = re.search(r'<option value="(\d+)"\s+selected', self.admin.get("/backups/new").text)
        return int(match.group(1)) if match else None

    def test_the_seeded_policy_is_the_default(self):
        self.assertEqual(self.defaults(), [self.seeded])

    def test_an_installation_without_the_flag_keeps_its_old_preselection(self):
        self.execute("DROP INDEX idx_backup_policies_default")
        self.execute("ALTER TABLE backup_policies DROP COLUMN is_default")
        core.init_db()
        self.assertEqual(self.defaults(), [self.alphabetical_first])

    def test_renaming_the_seeded_policy_does_not_recreate_it_on_restart(self):
        self.execute("UPDATE backup_policies SET name='Standard Backup' WHERE id=?", self.seeded)
        core.init_db()
        core.init_db()
        self.assertEqual(self.rows("SELECT id FROM backup_policies WHERE name='Standard Zstd Archive'"), [])
        self.assertEqual(self.defaults(), [self.seeded])

    def test_a_new_backup_preselects_the_default_and_not_the_first_by_name(self):
        self.assertEqual(self.selected_option(), self.seeded)

    def test_choosing_another_default_moves_the_flag_and_the_preselection(self):
        response = self.admin.submit(f"/policies/{self.alphabetical_first}/default")
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.defaults(), [self.alphabetical_first])
        self.assertEqual(self.selected_option(), self.alphabetical_first)

    def test_a_backup_created_with_the_preselection_gets_the_default(self):
        self.admin.submit(f"/policies/{self.alphabetical_first}/default")
        self.admin.submit("/backups/new", client_id=self.server.id, policy_id=self.selected_option())
        self.assertEqual(
            self.row("SELECT policy_id FROM server_backups")["policy_id"], self.alphabetical_first
        )

    def test_an_inactive_or_unknown_policy_cannot_become_the_default(self):
        inactive = self.add_policy("Inaktiv", active=0)
        self.assertEqual(self.admin.submit(f"/policies/{inactive}/default").status_code, 400)
        self.assertEqual(self.admin.submit("/policies/999/default").status_code, 404)
        self.assertEqual(self.defaults(), [self.seeded])

    def test_the_default_policy_cannot_be_deleted_until_another_one_is_chosen(self):
        self.assertEqual(self.admin.submit(f"/policies/{self.seeded}/delete").status_code, 409)
        self.assertEqual(self.count("backup_policies", "id=?", self.seeded), 1)
        self.admin.submit(f"/policies/{self.alphabetical_first}/default")
        self.assertEqual(self.admin.submit(f"/policies/{self.seeded}/delete").status_code, 303)
        self.assertEqual(self.defaults(), [self.alphabetical_first])

    def test_a_copy_of_the_default_is_not_a_second_default(self):
        self.admin.submit(f"/policies/{self.seeded}/duplicate", name="Kopie der Standard-Policy")
        self.assertEqual(self.defaults(), [self.seeded])

    def test_the_pages_show_which_policy_is_the_default(self):
        self.assertIn('<span class="status ok">Standard</span>', self.admin.get("/policies").text)
        self.assertNotIn("Als Standard festlegen", self.admin.get(f"/policies/{self.seeded}").text)
        self.assertIn("Als Standard festlegen", self.admin.get(f"/policies/{self.alphabetical_first}").text)


class StartupTests(PortalTestCase):
    def start_and_stop(self):
        app.startup()
        app.shutdown()

    def interrupted(self, **columns):
        target_id = self.add_storage_target()
        copy_id = self.add_server_copy(target_id, last_status="success", **columns)
        job_id = self.add_storage_job(target_id, "running", (copy_id,), started_at=hours_ago(1))
        self.start_and_stop()
        return self.row("SELECT * FROM storage_jobs WHERE id=?", job_id), self.row("SELECT * FROM backup_policy_copies WHERE id=?", copy_id)

    def test_a_job_that_was_cut_short_is_closed_and_repeated_sooner(self):
        job, copy = self.interrupted(next_run_at=hours_ahead(216))
        self.assertEqual((job["status"], job["summary"]), ("interrupted", "Portal wurde waehrend des Laufs beendet"))
        self.assertIsNotNone(job["finished_at"])
        self.assertEqual((copy["last_status"], copy["last_message"]), ("interrupted", job["summary"]))
        self.assertIsNotNone(copy["last_run_at"])
        distance = datetime.fromisoformat(copy["next_run_at"]) - datetime.now(timezone.utc)
        self.assertLess(abs(distance - timedelta(hours=copies.RETRY_HOURS)), timedelta(minutes=1))

    def test_a_copy_that_is_due_sooner_never_moves_later(self):
        for next_run_at in (None, hours_ahead(1)):
            _job, copy = self.interrupted(next_run_at=next_run_at)
            self.assertEqual(copy["next_run_at"], next_run_at)
            self.execute("DELETE FROM storage_jobs")
            self.execute("DELETE FROM backup_policy_copies")
            self.execute("DELETE FROM storage_targets")

    def test_other_copies_and_jobs_stay_as_they_are(self):
        next_run_at = hours_ahead(216)
        target_id = self.add_storage_target()
        copy_id = self.add_server_copy(target_id, next_run_at=next_run_at, last_status="success")
        queued = self.add_storage_job(target_id, "queued", (copy_id,))
        finished = self.add_storage_job(target_id, "success", (copy_id,))
        self.start_and_stop()
        self.assertEqual(
            [self.row("SELECT status FROM storage_jobs WHERE id=?", job)["status"] for job in (queued, finished)],
            ["queued", "success"])
        copy = self.row("SELECT * FROM backup_policy_copies WHERE id=?", copy_id)
        self.assertEqual((copy["last_status"], copy["next_run_at"]), ("success", next_run_at))

    def test_startup_starts_the_workers_and_shutdown_ends_them(self):
        app.startup()
        threads = [
            app.SCHEDULER_THREAD, app.CHECKER_THREAD, app.COPY_THREAD, app.SNAPSHOT_THREAD, app.STORAGE_THREAD,
            app.APPLICATION_THREAD,
        ]
        self.assertEqual({thread.name for thread in threads}, WORKER_THREADS)
        app.shutdown()
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertFalse(WORKER_THREADS & {thread.name for thread in threading.enumerate()})

    def test_startup_leaves_the_credential_directory_to_the_harness(self):
        self.start_and_stop()
        self.discard_credentials.assert_called_once_with()


class ImportExistingClientsTests(PortalTestCase):
    """The portal reads every backup home at its start, and each belongs to its source server."""

    def setUp(self):
        super().setUp()
        self.patch(pwd, "getpwnam", side_effect=lambda name: SimpleNamespace(pw_dir=str(core.HOME_ROOT / name)))

    def manifest(self, slug, content, run="20261220020000000"):
        directory = core.HOME_ROOT / f"backup_{slug}" / run
        directory.mkdir(parents=True)
        path = directory / "manifest.json"
        if content is not None:
            path.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode("ascii"))
        return path

    def import_clients(self):
        """Return the result of the import; a pipe without a writer would block it for good."""
        outcome = []
        thread = threading.Thread(target=lambda: outcome.append(core.import_existing_clients()), daemon=True)
        thread.start()
        thread.join(5)
        if thread.is_alive():
            for pipe in core.HOME_ROOT.glob("*/*/manifest.json"):
                os.close(os.open(pipe, os.O_RDWR | os.O_NONBLOCK))
            thread.join(5)
            self.fail("the import waited for a pipe")
        self.assertEqual(len(outcome), 1, "the import ended in an exception")
        return outcome[0]

    def hostname(self, slug):
        return self.row("SELECT source_hostname FROM clients WHERE slug=?", slug)["source_hostname"]

    def test_the_newest_manifest_names_the_source_server(self):
        self.manifest("web", {"source_hostname": "old.raven.test"}, run="20261219020000000")
        self.manifest("web", {"source_hostname": "web.raven.test"})
        self.assertEqual(self.import_clients(), 1)
        self.assertEqual(self.hostname("web"), "web.raven.test")
        self.assertEqual(self.import_clients(), 0)

    def test_a_manifest_that_names_no_host_is_passed_over(self):
        cases = {
            "object": {"source_hostname": {"a": 1}}, "surrogate": {"source_hostname": "\ud800"},
            "line break": {"source_hostname": "web.raven.test\n"}, "markup": {"source_hostname": "<b>web</b>"},
            "number": {"source_hostname": 7}, "list": [], "deep": b"[" * 200_000, "digits": b"1" * 5000,
        }
        for label, content in cases.items():
            slug = label.replace(" ", "")
            with self.subTest(label):
                for home in core.HOME_ROOT.iterdir():
                    shutil.rmtree(home)
                self.manifest(slug, {"source_hostname": f"{slug}.raven.test"}, run="20261219020000000")
                self.manifest(slug, content)
                self.assertEqual(self.import_clients(), 1)
                self.assertEqual(self.hostname(slug), f"{slug}.raven.test")

    def test_a_pipe_does_not_hold_the_start(self):
        os.mkfifo(self.manifest("web", None))
        self.assertEqual(self.import_clients(), 1)
        self.assertIsNone(self.hostname("web"))

    def test_a_home_that_cannot_be_opened_does_not_stop_the_start(self):
        self.manifest("evil", {})
        self.manifest("web", {"source_hostname": "web.raven.test"})
        real = Path.is_dir

        def is_dir(path, **kwargs):
            if path == core.HOME_ROOT / "backup_evil":
                raise PermissionError(13, "Permission denied", str(path))
            return real(path, **kwargs)

        self.patch(Path, "is_dir", new=is_dir)
        with self.assertLogs(core.LOG, "ERROR"):
            self.assertEqual(self.import_clients(), 2)
        self.assertEqual(self.hostname("web"), "web.raven.test")

    def test_a_folder_in_place_of_a_manifest_costs_no_descriptor(self):
        for index in range(9):
            self.manifest("web", None, run=f"2026122002000000{index}").mkdir()
        before = len(os.listdir("/proc/self/fd"))
        self.assertIsNone(core.manifest_hostname(core.HOME_ROOT / "backup_web"))
        self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_only_the_newest_manifests_are_read(self):
        # The size of each is limited, but a home can hold any number of them.
        self.manifest("web", {"source_hostname": "web.raven.test"}, run="20261101020000000")
        for day in range(1, 31):
            self.manifest("web", {}, run=f"202612{day:02d}020000000")
        self.assertEqual(self.import_clients(), 1)
        self.assertIsNone(self.hostname("web"))

    def test_an_imported_server_takes_part_in_the_cleanup_at_once(self):
        self.manifest("web", {"source_hostname": "web.raven.test"})
        self.import_clients()
        self.assertEqual(self.row("SELECT policy_id FROM server_backups")["policy_id"], self.default_policy_id())
        self.assertIn("backup_web", workers.checker_cleanup_policies())

    def test_a_link_is_not_followed(self):
        elsewhere = self.scratch / "elsewhere.json"
        elsewhere.write_text(json.dumps({"source_hostname": "other.raven.test"}), encoding="utf-8")
        self.manifest("web", None).symlink_to(elsewhere)
        self.assertEqual(self.import_clients(), 1)
        self.assertIsNone(self.hostname("web"))

    def test_only_a_bounded_part_of_a_manifest_is_read(self):
        self.manifest("web", {"source_hostname": "web.raven.test"})
        self.patch(core, "MANIFEST_LIMIT", new=20)
        self.assertEqual(self.import_clients(), 1)
        self.assertIsNone(self.hostname("web"))

    def test_the_home_of_a_known_server_is_not_read_again(self):
        self.add_client("web")
        self.manifest("web", {"source_hostname": "other.raven.test"})
        opened = self.patch(core, "manifest_hostname", side_effect=AssertionError("read again"))
        self.assertEqual(self.import_clients(), 0)
        opened.assert_not_called()

    def test_one_home_that_fails_does_not_keep_the_others_out(self):
        self.manifest("broken", {"source_hostname": "broken.raven.test"})
        self.manifest("web", {"source_hostname": "web.raven.test"})
        real = core.manifest_hostname

        def read(home):
            if home.name == "backup_broken":
                raise OSError("I/O error")
            return real(home)

        self.patch(core, "manifest_hostname", side_effect=read)
        self.assertEqual(self.import_clients(), 2)
        self.assertIsNone(self.hostname("broken"))
        self.assertEqual(self.hostname("web"), "web.raven.test")


class RemoveServerTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.session("admin")
        self.server = self.add_client("web")

    def page(self):
        return self.admin.get(f"/clients/{self.server.id}?tab=settings").text

    def remove(self):
        response = self.admin.submit(f"/clients/{self.server.id}/delete")
        self.assertEqual(response.status_code, 303)
        return unquote(response.headers["location"])

    def copied_to(self, *names):
        for name in names:
            self.insert("backups", kind="server", slug="backup_web", run_id="20261231020000000", state="stored",
                        target_id=self.add_storage_target(name), first_seen_at=core.now_iso(), seen_at=core.now_iso())

    def test_the_copies_that_stay_are_named(self):
        self.copied_to("Box", "Zweitkopie")
        self.assertIn("Die Kopien auf Box, Zweitkopie bleiben", self.page())
        self.assertIn("die Stände auf Box, Zweitkopie bleiben", self.remove())
        target = self.row("SELECT id FROM storage_targets WHERE name='Box'")["id"]
        page = self.admin.get(f"/storage/{target}").text
        self.assertIn("nicht mehr im Portal", page)
        self.assertIn(f'action="/storage/{target}/accounts/backup_web/delete"', page)

    def test_there_is_no_hint_without_a_copy(self):
        self.assertNotIn("Die Kopien auf", self.page())
        self.assertNotIn("die Kopien auf", self.remove())


class CheckerCopyStateTests(PortalTestCase):
    def setUp(self):
        super().setUp()
        self.add_client("web")

    def states(self):
        return {state["name"]: state for state in copies.checker_copy_states()["copies"]}

    def test_the_states_are_wrapped_for_the_checker(self):
        self.assertEqual(copies.checker_copy_states(), {"copies": []})

    def test_held_targets_and_policies_without_servers_are_not_reported(self):
        self.add_server_copy(self.add_storage_target("box1"))
        self.add_server_copy(self.add_storage_target("box2", paused=1))
        self.add_server_copy(self.add_storage_target("box3"), self.add_policy("Leer"))
        self.assertEqual(list(self.states()), ["box1"])

    def test_every_field_of_the_alarm_is_reported(self):
        self.add_server_copy(self.add_storage_target(), every_hours=216, last_status="failure",
                             last_message="rsync endete mit Status 10", last_run_at="x")
        self.assertEqual(self.states()["box1"], {
            "name": "box1", "interval_hours": 216, "last_status": "failure", "last_message": "rsync endete mit Status 10",
            "last_run_at": "x", "last_success_at": None, "missing": 0,
        })

    def test_the_worst_copy_speaks_for_its_target(self):
        target, other = self.add_storage_target(), self.add_policy("Zweite")
        self.add_client("db", policy_id=other)
        good = self.add_server_copy(target, last_status="success", last_success_at=hours_ago(1))
        late = self.add_server_copy(target, other, last_status="success", last_success_at=hours_ago(90))
        self.assertEqual(self.states()["box1"]["last_success_at"],
                         self.row("SELECT last_success_at FROM backup_policy_copies WHERE id=?", late)["last_success_at"])
        self.execute("UPDATE backup_policy_copies SET last_status='failure' WHERE id=?", good)
        self.assertEqual(self.states()["box1"]["last_status"], "failure")

    def test_the_checker_reads_what_the_portal_hands_over(self):
        self.add_server_copy(self.add_storage_target("healthy"), last_status="success", last_success_at=hours_ago(1))
        self.add_server_copy(self.add_storage_target("broken"), last_status="failure", last_message="rsync endete mit Status 10")
        results = {result.user: result for result in backup_check.copy_results(
            copies.checker_copy_states()["copies"], datetime.now(timezone.utc))}
        self.assertEqual(results["COPY_healthy"].status, "OK")
        self.assertEqual(results["COPY_broken"].status, "ERROR")
        self.assertIn("rsync endete mit Status 10", results["COPY_broken"].detail)


class MissingHomeAlarmTests(PortalTestCase):
    """From the registered server through the real checker process to the page somebody looks at."""

    REAL_PROCESS = {"run": subprocess.run, "Popen": subprocess.Popen}

    def setUp(self):
        super().setUp()
        self.subprocess_run.side_effect = self.REAL_PROCESS["run"]
        self.subprocess_popen.side_effect = self.REAL_PROCESS["Popen"]
        config = self.scratch / "backup-check.toml"
        config.write_text(
            f"[monitor]\nhome_root = {json.dumps(str(core.HOME_ROOT))}\nssh_activity_for_mirrors = false\n"
            f"[smtp]\n[alerts]\nstate_file = {json.dumps(str(core.CHECKER_STATE))}\n"
            f"[storage]\npath = {json.dumps(str(self.scratch))}\nminimum_free_percent = 0\n",
            encoding="utf-8",
        )
        self.patch(workers, "CHECKER_SCRIPT", new=Path(backup_check.__file__).resolve())
        self.patch(workers, "CHECKER_CONFIG_PATH", new=config)
        self.addCleanup(core.CHECKER_STATE.unlink, missing_ok=True)
        self.execute("UPDATE checker_settings SET mail_on_problem=0,mail_on_recovery=0")
        self.server = self.add_client("web")

    def check(self):
        workers.enqueue_checker_run("normal")
        workers.execute_checker_run(workers.claim_checker_run())
        return self.row("SELECT * FROM checker_runs ORDER BY id DESC LIMIT 1")

    def test_a_registered_server_without_its_home_shows_as_an_error(self):
        run = self.check()
        self.assertEqual((run["status"], run["exit_code"]), ("problems", 1), run["output"])
        # The daily cleanup joins in during its hour, so only the problems are counted.
        self.assertIn(" 1 problems", run["summary"])
        # Without its Linux account the overview shows an error anyway.
        self.patch(routes_dashboard, "system_account_exists", return_value=True)
        browser = self.session()
        self.assertIn(f"Home-Verzeichnis {core.HOME_ROOT / 'backup_web'}", browser.get(f"/clients/{self.server.id}/backup").text)
        self.assertIn("1 Sicherung mit Fehler", browser.get("/").text)

    def test_a_removed_server_leaves_no_alarm_behind(self):
        self.check()
        self.execute("DELETE FROM clients")
        run = self.check()
        self.assertEqual((run["status"], run["exit_code"]), ("success", 0), run["output"])
        self.assertEqual(set(json.loads(core.CHECKER_STATE.read_text(encoding="utf-8"))["users"]),
                         {"BACKUP_TARGET_STORAGE"})


class ErrorPageTests(PortalTestCase):
    HTML = {"accept": "text/html,application/xhtml+xml,*/*;q=0.8"}

    def test_a_browser_gets_a_page_and_everything_else_json(self):
        admin = self.session("admin")
        form = {"csrf_token": admin.csrf_token, "name": "x"}
        page = admin.post("/storage", data={**form, "adapter": "<b>"}, headers=self.HTML)
        self.assertEqual(page.status_code, 400)
        self.assertIn("Eingabe ungültig", page.text)
        self.assertIn("data-history-back", page.text)
        self.assertIn("detail", admin.post("/storage", data={**form, "adapter": "x"}).json())
        missing = admin.post("/storage", data=form, headers=self.HTML)
        self.assertEqual(missing.status_code, 422)
        self.assertIn("Eine Angabe fehlt", missing.text)
        unknown = admin.get("/gibt-es-nicht", headers=self.HTML)
        self.assertEqual(unknown.status_code, 404)
        self.assertIn("Diese Seite gibt es nicht", unknown.text)

    def test_the_way_to_the_login_and_the_api_stay_as_they_were(self):
        self.assertEqual(self.client().get("/policies", headers=self.HTML).status_code, 303)
        answer = self.session("admin").get("/api/v1/applications", headers=self.HTML)
        self.assertEqual(answer.status_code, 401)
        self.assertEqual(answer.headers["www-authenticate"], "Bearer")
        self.assertIn("detail", answer.json())


if __name__ == "__main__":
    unittest.main()
