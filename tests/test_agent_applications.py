"""Application backups in the agent: order, sources, outcome and the call on the server itself."""

import io
import json
import logging
import os
import sys
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_agent_flow import (  # noqa: E402
    AgentTestCase, COMMAND_URL, FakeHost, FakePortal, POLL_URL, STATUS_URL, backup_command, backup_job, finished,
)

APP_URL = "https://portal.test/api/applications"
TARGET = "/home/app-backups/shop"


def order(*sources, **values):
    return {
        "id": 5, "reason": "manual", "application": {"id": 1, "slug": "shop", "name": "Shop"},
        "policy": {"id": 2, "name": "Dreimal"}, "target": TARGET, "sources": list(sources), "exclude_patterns": [],
        "mail_on_success": False, "mail_on_failure": True, **values,
    }


def source(kind, value, container="", **values):
    return {"kind": kind, "value": value, "container": container, **values}


class ApplicationHost(FakeHost):
    target_answer = TARGET
    containers = ("shop-db", "shop-web")
    mounts: list = []

    def subprocess_run(self, args, **kwargs):
        if args[:2] == ["/usr/bin/docker", "ps"]:
            return finished(args, stdout="".join(f"id-{name}\t{name}\n" for name in self.containers))
        if args[:2] == ["/usr/bin/docker", "inspect"]:
            return finished(args, stdout=json.dumps([
                {"Image": "sha256:1", "Config": {"Image": "shop:1"}, "Mounts": self.mounts}]))
        return super().subprocess_run(args, **kwargs)

    def remote_shell(self, args, input_text):
        if args[-1].startswith("cd -- "):
            self.remote_commands.append(args[-1])
            return finished(args, stdout=f"{self.target_answer}\n/dev/sda 1 1 {10 ** 12} 1% /\n")
        if args[-1].startswith("zstdcat "):
            return finished(args, stdout="3\n")
        return super().remote_shell(args, input_text)


class ApplicationPortal(FakePortal):
    def __init__(self):
        super().__init__()
        self.answers = {}

    def urlopen(self, request, timeout=None):
        answer = self.answers.get(request.full_url)
        if isinstance(answer, list):
            answer = answer.pop(0) if answer else None
        if isinstance(answer, int):
            self.requests.append((request.full_url, json.loads(request.data.decode("utf-8"))))
            raise urllib.error.HTTPError(request.full_url, answer, "nein", {}, io.BytesIO(b'{"detail": "abgelehnt"}'))
        if answer is None:
            return super().urlopen(request, timeout)
        self.requests.append((request.full_url, json.loads(request.data.decode("utf-8"))))
        response = io.BytesIO(json.dumps(answer).encode("utf-8"))
        response.status = 200
        return response

    def reports(self):
        return self.bodies(f"{APP_URL}/runs/5")


@unittest.skipUnless(os.name == "posix", "the agent runs on POSIX")
class ApplicationAgentTestCase(AgentTestCase):
    def setUp(self):
        super().setUp()
        self.host, self.portal = ApplicationHost(), ApplicationPortal()
        self.start(mock.patch.object(backup_job.subprocess, "run", self.host.subprocess_run))
        self.start(mock.patch.object(backup_job, "run_pipeline", self.host.run_pipeline))
        self.start(mock.patch.object(backup_job.urllib.request, "urlopen", self.portal.urlopen))
        self.databases = (["other", "shop"], {"other": 50, "shop": 70})
        backup_job.local_mariadb_server.return_value = "/usr/sbin/mariadbd"
        for name, value in (
            ("local_mariadb_tools", ("/usr/bin/mariadb", "/usr/bin/mariadb-dump")), ("check_local_mariadb", "12-MariaDB"),
            ("command_exists", True), ("docker_volume_users", {}),
        ):
            self.start(mock.patch.object(backup_job, name, return_value=value))
        self.start(mock.patch.object(backup_job, "database_inventory", side_effect=lambda instance=None: self.databases))

    def run_order(self, *sources, expected=0, **values):
        self.portal.poll_answer = {"action": "none", "application_run": order(*sources, **values)}
        self.assertEqual(self.run_main("--poll"), expected, self.portal.reports())
        return self.portal.reports()[-1]

    def manifest(self):
        (path,) = self.host.markers()
        self.assertTrue(path.startswith(TARGET + "/"))
        return json.loads(self.host.written[path])

    def assert_failed(self, text, *sources, **values):
        report = self.run_order(*sources, expected=2, **values)
        self.assertEqual(report["status"], "failure")
        self.assertIn(text, report["message"])
        self.assertEqual(self.host.markers(), [])
        return report


class OrderTests(ApplicationAgentTestCase):
    def test_the_agent_says_that_it_knows_applications(self):
        self.run_main("--poll")
        self.assertEqual(self.portal.bodies(POLL_URL)[0]["features"], ["applications", "receiver"])

    def test_only_the_named_database_is_dumped_and_the_server_state_stays(self):
        report = self.run_order(source("mariadb", "shop"))
        self.assertEqual(report["status"], "success")
        self.assertEqual(report["size_bytes"], 4096)
        self.assertEqual(report["report"]["mariadb"], {"lokale MariaDB": ["shop"]})
        self.assertIn("APPLIKATIONS-BACKUP OK", report["log_text"])
        manifest = self.manifest()
        self.assertEqual((manifest["status"], manifest["run_id"]), ("ok", report["run_id"]))
        self.assertEqual(list(manifest["content_hashes"]), ["database/shop/data.sql.zst", "database/shop/schema.sql.zst"])
        self.assertEqual(self.host.write_order, ["manifest.json", ".backup-ok"])
        self.assertFalse(self.state_path.exists())
        self.assertEqual(self.portal.bodies(STATUS_URL), [])
        self.assertFalse([command for command in self.host.remote_commands if command.startswith("rm -rf")])
        self.send_mail.assert_not_called()

    def test_all_databases_bring_their_users_along(self):
        self.run_order(source("mariadb", "*"))
        self.assertIn("database/system/users-and-grants.sql.zst", self.manifest()["content_hashes"])
        self.assertEqual(self.manifest()["mariadb"]["lokale MariaDB"]["database_count"], 2)

    def test_a_server_backup_comes_before_the_application(self):
        self.portal.poll_answer = backup_command(application_run=order(source("mariadb", "shop")))
        with mock.patch.object(backup_job, "execute_backup", return_value={"run_id": "1", "logical_run_bytes": 1}), \
                mock.patch.object(backup_job, "run_application") as run_application:
            self.assertEqual(self.run_main("--poll"), 0)
        run_application.assert_not_called()

    def test_folders_volumes_and_containers_end_up_in_one_run(self):
        volume = self.root / "volumes" / "shop_data" / "_data"
        volume.mkdir(parents=True)
        (volume / "file").write_text("x", encoding="utf-8")
        self.host.mounts = [
            {"Type": "volume", "Name": "shop_data", "Source": str(volume)},
            {"Type": "bind", "Source": str(self.source / "upload")}, {"Type": "bind", "Source": "/etc/localtime"},
        ]
        listed = [{"Name": "shop_data", "Mountpoint": str(volume), "Driver": "local"},
                  {"Name": "foreign", "Mountpoint": "/x", "Driver": "local"}]
        with mock.patch.object(backup_job, "docker_volume_list", return_value=(listed, None)), \
                mock.patch.object(backup_job, "docker_mariadb_instances", return_value=([], [])) as mariadb, \
                mock.patch.object(backup_job, "postgres_instances", return_value=([], [])) as postgres:
            report = self.run_order(
                source("path", str(self.source), target_name="data"), source("container", "shop-web"),
                exclude_patterns=["cache"])
        mariadb.assert_called_once_with({"shop-web"})
        postgres.assert_called_once_with({"shop-web"})
        manifest = self.manifest()
        self.assertEqual(
            {name for name in manifest["content_hashes"]},
            {"filesystem/data.tar.zst", "volumes/shop_data.tar.zst", "containers/shop-web.json.zst"})
        self.assertEqual(manifest["warnings"], ["shop-web: eingehaengter Ordner /etc/localtime gehoert nicht zu den Quellen"])
        self.assertIn("Warnung", report["message"])
        self.assertTrue(any("--exclude=cache" in pipeline for pipeline in self.host.pipelines))
        self.assertIn("[App-Backup-WARNUNG]", self.send_mail.call_args.args[1])

    def test_postgres_databases_are_looked_for_in_every_cluster(self):
        clusters = [{"name": "local", "label": "A"}, {"name": "local-5433", "label": "B"}]
        names = {"A": ({"x"}, {"x": 1}), "B": ({"shop", "x"}, {"shop": 5, "x": 1})}
        with mock.patch.object(backup_job, "postgres_instances", return_value=(clusters, [])), \
                mock.patch.object(backup_job, "postgres_database_inventory", side_effect=lambda item: names[item["label"]]), \
                mock.patch.object(backup_job, "dump_postgres_instance", return_value={"databases": {"shop": {}}}) as dump:
            self.run_order(source("postgresql", "shop"))
            self.assertEqual([call.args[2:] for call in dump.call_args_list], [(clusters[1], ["shop"])])
            self.host.written.clear()
            self.assert_failed("PostgreSQL-Datenbank fehlt auf dem Server: nope", source("postgresql", "nope"))


class FailureTests(ApplicationAgentTestCase):
    def test_whatever_is_missing_fails_the_run_before_anything_is_written(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        with mock.patch.object(backup_job, "docker_volume_list", return_value=([], None)):
            for text, item in (
                ("Datenbank fehlt auf lokale MariaDB: gone", source("mariadb", "gone")),
                ("Ordner fehlt", source("path", str(self.root / "gone"), target_name="gone")),
                ("ist ein Link auf", source("path", str(link), target_name="link")),
                ("Docker-Volume fehlt: gone", source("volume", "gone")),
                ("Docker-Container fehlt: gone", source("container", "gone")),
                ("Docker-Container fehlt: gone", source("mariadb", "shop", "gone")),
            ):
                with self.subTest(text):
                    self.assert_failed(text, item)
        self.assert_failed("keine Quelle")
        self.assertEqual(self.host.pipelines, [])
        self.assertFalse([command for command in self.host.remote_commands if "mkdir" in command])

    def test_a_container_with_a_database_that_was_not_found_is_not_passed_over(self):
        def details(running=True, env=("POSTGRES_PASSWORD=x", "PGDATA=/data")):
            return {"Config": {"Env": list(env)}, "State": {"Running": running}}

        for answer, text in ((finished("", 1), "antwortet nicht"), (finished("", 0, "postgres\npostgres\ngeprueft\n"), "nicht dumpen")):
            with self.subTest(text), mock.patch.object(backup_job, "run", return_value=answer), \
                    self.assertRaisesRegex(RuntimeError, text):
                backup_job.unserved_database("db", details())
        with mock.patch.object(backup_job, "run", return_value=finished("", 0, "geprueft\n")):
            self.assertEqual(backup_job.unserved_database("db", details(env=("MYSQL_HOST=db",))), [])
        with mock.patch.object(backup_job, "run", return_value=finished("", 126)):
            self.assertIn("ohne Shell", backup_job.unserved_database("db", details())[0])
        with mock.patch.object(backup_job, "run", side_effect=AssertionError):
            self.assertEqual(backup_job.unserved_database("web", details(env=("PATH=/bin",))), [])
            self.assertIn("laeuft nicht", backup_job.unserved_database("db", details(running=False))[0])

    def test_a_server_that_refuses_the_login_fails_the_run(self):
        refused = ([], [{"instance": "Docker-Container shop-db", "reason": "access denied"}])
        with mock.patch.object(backup_job, "docker_mariadb_instances", return_value=refused):
            self.assert_failed("access denied", source("mariadb", "shop", "shop-db"))

    def test_a_target_that_is_not_the_expected_folder_is_refused(self):
        self.host.target_answer = "/somewhere"
        self.assert_failed("nicht nutzbar", source("mariadb", "shop"))

    def test_a_broken_dump_leaves_nothing_behind_and_is_mailed(self):
        self.host.pipeline_results = [finished("pipeline", 1, stderr="boom")] * 20
        report = self.assert_failed("boom", source("mariadb", "shop"))
        self.assertEqual(report["phase"], "mariadb")
        self.assertIn(f"rm -rf -- {TARGET}/{report['run_id']}", self.host.remote_commands)
        self.assertIn("[App-Backup-FEHLER] Shop", self.send_mail.call_args.args[1])
        self.assertEqual(self.portal.bodies(STATUS_URL), [])

    def test_no_mail_without_the_wish_for_one(self):
        self.assert_failed("fehlt", source("mariadb", "gone"), mail_on_failure=False)
        self.send_mail.assert_not_called()
        self.run_order(source("mariadb", "shop"), mail_on_success=True)
        self.assertIn("[App-Backup-OK]", self.send_mail.call_args.args[1])

    def test_an_order_the_portal_took_back_is_not_carried_out(self):
        self.portal.answers[f"{APP_URL}/runs/5"] = 409
        self.portal.poll_answer = {"action": "none", "application_run": order(source("mariadb", "shop"))}
        self.assertEqual(self.run_main("--poll"), 2)
        self.assertEqual(self.host.pipelines, [])

    def test_the_outcome_is_repeated_until_the_portal_takes_it(self):
        self.portal.answers[f"{APP_URL}/runs/5"] = [{"ok": True}, 502, 502, 502, 502, 502]
        self.run_order(source("mariadb", "shop"))
        outcomes = [report for report in self.portal.reports() if report["status"] == "success"]
        self.assertGreater(len(outcomes), 1)
        self.assertEqual(len({report["run_id"] for report in outcomes}), 1)


class LocalCallTests(ApplicationAgentTestCase):
    def call(self, *flags):
        with mock.patch.object(sys, "stdout", io.StringIO()) as out, mock.patch.object(sys, "stderr", io.StringIO()) as err:
            code = self.run_main(*flags)
        return code, out.getvalue() + err.getvalue()

    def queued(self, **values):
        return {"run": {"id": 5, "status": "queued", "finished": False}, "application_run": None,
                "server_backup_waiting": True, **values}

    def test_a_call_runs_the_backup_at_once(self):
        self.portal.answers[f"{APP_URL}/trigger"] = self.queued(application_run=order(source("mariadb", "shop")))
        self.assertEqual(self.call("--application", "Shop")[0], 0)
        self.assertEqual(self.portal.bodies(f"{APP_URL}/trigger"), [
            {"application": "shop", "claim": True, "features": ["applications", "receiver"]}])
        self.assertEqual(self.portal.reports()[-1]["status"], "success")
        self.assertTrue(self.manifest())

    def test_a_call_during_a_server_backup_is_queued(self):
        backup_job.acquire_local_lock.return_value = None
        self.portal.answers[f"{APP_URL}/trigger"] = self.queued()
        code, output = self.call("--app", "shop")
        self.assertEqual(code, 3)
        self.assertIn("Backup des Servers hat Vorrang", output)
        self.assertFalse(self.portal.bodies(f"{APP_URL}/trigger")[0]["claim"])
        self.assertEqual(self.host.pipelines, [])

    def test_waiting_returns_the_outcome(self):
        for status, expected in (("success", 0), ("failure", 2)):
            with self.subTest(status):
                self.portal.answers[f"{APP_URL}/trigger"] = self.queued()
                self.portal.answers[f"{APP_URL}/runs/5/query"] = [
                    {"run": {"status": "running", "finished": False}}, 502,
                    {"run": {"status": status, "finished": True, "message": "Ende"}},
                ]
                code, output = self.call("--application", "shop", "--wait")
                self.assertEqual(code, expected)
                self.assertIn("Ende", output)

    def test_a_refusal_is_shown_and_not_taken_for_a_failed_server_backup(self):
        self.portal.answers[f"{APP_URL}/trigger"] = 404
        code, output = self.call("--application", "shop")
        self.assertEqual(code, 2)
        self.assertIn("abgelehnt", output)
        self.assertIn("ungueltiger Kurzname", self.call("--application", "../etc")[1])
        self.send_mail.assert_not_called()
        self.assertEqual(self.portal.bodies(STATUS_URL), [])

    def test_the_applications_are_listed(self):
        self.portal.answers[APP_URL] = {"applications": [
            {"slug": "shop", "name": "Shop", "schedule": "täglich 06:00", "last_success_at": None}]}
        code, output = self.call("--list-applications")
        self.assertEqual(code, 0)
        self.assertIn("shop\tShop\ttäglich 06:00", output)


TRIGGER_URL = f"{COMMAND_URL}/trigger"


class LocalServerBackupTests(ApplicationAgentTestCase):
    """The backup of the whole server, called for on the server itself."""

    call = LocalCallTests.call
    waiting = {"action": "none", "run": {"id": 7, "status": "queued", "finished": False}}

    def test_a_forced_call_gets_an_order_and_runs_it(self):
        self.remember_recent_success()
        self.portal.answers[TRIGGER_URL] = backup_command(force=True, reason="local")
        self.assertEqual(self.call("--force")[0], 0)
        self.assertEqual(self.portal.bodies(TRIGGER_URL), [
            {"force": True, "claim": True, "features": ["applications", "receiver"]}])
        self.assertEqual(self.portal.bodies(f"{COMMAND_URL}/7")[-1]["status"], "success")
        self.assertEqual(self.portal.bodies(POLL_URL), [])

    def test_the_order_says_how_the_backup_gets_to_its_place(self):
        self.portal.answers[TRIGGER_URL] = backup_command(force=True, receiver="only", direct=True)
        report = {"run_id": "1", "logical_run_bytes": 0}
        with mock.patch.object(backup_job, "execute_backup", return_value=report) as execute:
            self.assertEqual(self.call("--force")[0], 0)
        self.assertEqual(execute.call_args.args[2:], (True, "only"))

    def test_without_force_a_backup_that_is_not_due_orders_nothing(self):
        self.remember_recent_success()
        self.assertEqual(self.call()[0], 0)
        self.assertEqual(self.portal.requests, [])

    def test_without_force_a_due_backup_is_ordered_as_such(self):
        self.portal.answers[TRIGGER_URL] = backup_command(reason="local")
        self.assertEqual(self.call()[0], 0)
        self.assertFalse(self.portal.bodies(TRIGGER_URL)[0]["force"])

    def test_a_call_during_another_backup_is_queued(self):
        backup_job.acquire_local_lock.return_value = None
        self.portal.answers[TRIGGER_URL] = self.waiting
        code, output = self.call("--force")
        self.assertEqual(code, 3)
        self.assertIn("Auftrag 7", output)
        self.assertIn("anderes Backup", output)
        self.assertFalse(self.portal.bodies(TRIGGER_URL)[0]["claim"])
        self.assertEqual(self.host.pipelines, [])

    def test_waiting_lets_go_of_the_lock_and_returns_the_outcome(self):
        for status, expected in (("success", 0), ("failure", 2), ("skipped", 2)):
            with self.subTest(status):
                lock = backup_job.acquire_local_lock.return_value = mock.Mock()
                self.portal.answers[TRIGGER_URL] = self.waiting
                self.portal.answers[f"{COMMAND_URL}/7/query"] = [
                    502, {"run": {"status": status, "finished": True, "message": "Ende"}}]
                code, output = self.call("--force", "--wait")
                self.assertEqual(code, expected)
                self.assertIn("Cleanup", output)
                self.assertIn("Ende", output)
                lock.close.assert_called()

    def test_a_refusal_is_shown_and_not_taken_for_a_failed_backup(self):
        self.portal.answers[TRIGGER_URL] = 409
        code, output = self.call("--force")
        self.assertEqual(code, 2)
        self.assertIn("abgelehnt", output)
        self.send_mail.assert_not_called()
        self.assertEqual(self.portal.bodies(STATUS_URL), [])

    def test_an_agent_without_a_portal_backs_up_by_itself(self):
        self.cfg["status"]["enabled"] = False
        self.assertEqual(self.call("--force")[0], 0)
        self.assertEqual(len(self.host.markers()), 1)
        self.assertEqual(self.portal.bodies(TRIGGER_URL), [])


class CheckOnlyTests(ApplicationAgentTestCase):
    """--preflight-only looks at everything that needs no access to the backup server and tells only the caller."""

    call = LocalCallTests.call

    def setUp(self):
        super().setUp()
        self.portal.answers[APP_URL] = {"applications": []}
        self.banner = b"SSH-2.0-OpenSSH_10.0\r\n"
        self.connect = self.start(mock.patch.object(backup_job.socket, "create_connection"))
        self.connect.return_value.__enter__.return_value.recv.side_effect = lambda _size: self.banner

    def assert_nobody_was_told(self):
        self.send_mail.assert_not_called()
        self.assertEqual({url for url, _body in self.portal.requests} - {APP_URL}, set())
        self.assertEqual(self.host.remote_commands, [])
        self.assertEqual(self.host.pipelines, [])

    def test_a_good_server_passes_without_signing_in(self):
        code, output = self.call("--preflight-only")
        self.assertEqual(code, 0, output)
        self.assertIn("1000 B", output)
        self.assertIn("--force", output)
        self.assertEqual(self.connect.call_args.args[0], ("target.test", 22))
        self.assert_nobody_was_told()

    def test_every_problem_is_named_and_none_is_mailed(self):
        self.portal.answers[APP_URL] = 401
        self.banner = b""
        self.source.rmdir()
        code, output = self.call("--preflight-only")
        self.assertEqual(code, 2)
        self.assertIn("abgelehnt", output)
        self.assertIn("kein SSH-Dienst", output)
        self.assertIn(str(self.source), output)
        self.assertNotIn("Traceback", output)
        self.assert_nobody_was_told()

    def test_a_server_without_a_backup_is_told_so(self):
        self.cfg["backup"].update({"policy_id": 0, "sources": []})
        code, output = self.call("--preflight-only")
        self.assertEqual(code, 0, output)
        self.assertIn("keine Sicherung", output)
        self.assertNotIn("--force", output)

    def test_a_backup_server_out_of_reach_fails_the_check(self):
        self.connect.side_effect = TimeoutError("timed out")
        code, output = self.call("--preflight-only")
        self.assertEqual(code, 2)
        self.assertIn("timed out", output)
        self.assert_nobody_was_told()

    def test_a_database_that_refuses_is_named_but_a_backup_would_still_run(self):
        self.cfg["backup"]["postgresql_databases_enabled"] = True
        refused = {"instance": "Docker-Container shop-db", "reason": "password required"}
        with mock.patch.object(backup_job, "postgres_instances", return_value=([], [refused])):
            code, output = self.call("--preflight-only")
        self.assertEqual(code, 0, output)
        self.assertIn("Docker-Container shop-db", output)
        self.assertIn("password required", output)

    def test_an_agent_without_a_portal_signs_in_with_its_own_key(self):
        self.cfg["status"]["enabled"] = False
        self.assertEqual(self.call("--preflight-only")[0], 0)
        self.assertTrue(self.host.remote_commands[0].startswith("hostname;"))
        self.cfg["backup"]["min_remote_free_bytes"] = 10 ** 18
        code, output = self.call("--preflight-only")
        self.assertEqual(code, 2)
        self.assertIn("zu wenig freier Zielspeicher", output)
        self.assertEqual(self.portal.requests, [])
        self.send_mail.assert_not_called()


class SelectionTests(unittest.TestCase):
    def test_all_wins_over_a_name_whatever_the_order(self):
        for sources in ([source("mariadb", "a"), source("mariadb", "*")], [source("mariadb", "*"), source("mariadb", "a")]):
            self.assertEqual(backup_job.wanted_databases(order(*sources), "mariadb", []), {"": None})
        self.assertEqual(
            backup_job.wanted_databases(order(source("mariadb", "a", "db"), source("mariadb", "b")), "mariadb", ["db"]),
            {"db": None, "": ["b"]})


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    unittest.main()
