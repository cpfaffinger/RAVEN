"""What the installer copies, and how the bootstrap edits the files of a source server."""

from __future__ import annotations

import ast
import subprocess
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
BOOTSTRAP = ROOT / "portal" / "assets" / "bootstrap_agent.py"


def bootstrap_functions():
    """Load the functions of the bootstrap without running it: it acts on import."""
    tree = ast.parse(BOOTSTRAP.read_text(encoding="utf-8"))
    tree.body = [node for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef))]
    namespace: dict = {}
    exec(compile(tree, str(BOOTSTRAP), "exec"), namespace)
    return namespace


class InstallerTests(unittest.TestCase):
    def test_every_portal_module_is_checked_for_and_installed(self):
        script = (ROOT / "install.sh").read_text(encoding="utf-8")
        for module in sorted((ROOT / "portal").glob("*.py")):
            with self.subTest(module.name):
                self.assertIn(f'"portal/{module.name}"', script)
                self.assertIn(f'"${{PROJECT_ROOT}}/portal/{module.name}" "$APP_DIR/{module.name}"', script)


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.bootstrap = bootstrap_functions()

    def read_crontab(self, returncode, stdout="", stderr=""):
        result = subprocess.CompletedProcess([], returncode, stdout, stderr)
        with mock.patch.object(subprocess, "run", return_value=result):
            return self.bootstrap["read_root_crontab"]()

    def test_an_existing_crontab_is_read(self):
        self.assertEqual(self.read_crontab(0, "0 3 * * * /bin/true\n"), "0 3 * * * /bin/true\n")

    def test_no_crontab_counts_as_empty(self):
        self.assertEqual(self.read_crontab(1, "", "no crontab for root\n"), "")

    def test_an_unreadable_crontab_stops_the_setup(self):
        # Taken as empty, the jobs of the host would be replaced by the backup job alone.
        for stderr in ("crontab: Permission denied", ""):
            with self.subTest(stderr), self.assertRaises(SystemExit):
                self.read_crontab(1, "", stderr)

    def test_the_crontab_is_read_before_the_token_is_spent(self):
        source = BOOTSTRAP.read_text(encoding="utf-8")
        body = source[source.index("ensure_backup_dependencies()\nif"):]
        self.assertLess(body.index("read_root_crontab()"), body.index("ensure_ssh_identity("))

    def test_only_the_block_of_this_client_is_removed(self):
        other = "# BEGIN RAVEN BACKUP web2\nzwei\n# END RAVEN BACKUP web2"
        for marker in ("RAVEN", "PULSEONE"):
            own = f"# BEGIN {marker} BACKUP web\neins\n# END {marker} BACKUP web"
            text = f"davor\n{own}\n{other}\ndanach\n"
            cleaned = self.bootstrap["without_client_block"](text, "web")
            self.assertNotIn("eins", cleaned)
            self.assertEqual([line for line in cleaned.splitlines() if line], ["davor", *other.splitlines(), "danach"])

    def test_text_without_a_block_is_left_alone(self):
        text = "eins\n\n\nzwei"
        self.assertEqual(self.bootstrap["without_client_block"](text, "web"), text)


if __name__ == "__main__":
    unittest.main()
