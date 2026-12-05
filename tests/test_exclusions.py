"""Per-policy exclusions in the agent: validation, per-source split, tar and rsync."""

import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


for module_name in ("fcntl", "pwd"):
    try:
        __import__(module_name)
    except ModuleNotFoundError:  # pragma: no cover - Windows test runner compatibility
        sys.modules[module_name] = types.ModuleType(module_name)

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backupscript"))

import backup_job  # noqa: E402


TAR = shutil.which("tar")
RSYNC = shutil.which("rsync")


class PatternTests(unittest.TestCase):
    def test_valid_patterns_are_normalized(self):
        cases = {
            "/etc/compose/chargeglobe/data/backups/": "/etc/compose/chargeglobe/data/backups",
            " terrain-cache ": "terrain-cache",
            "*.tmp": "*.tmp",
            "/etc/compose/*/data/[ab]ackups": "/etc/compose/*/data/[ab]ackups",
            "cache/": "cache",
        }
        for raw, expected in cases.items():
            with self.subTest(raw):
                self.assertEqual(backup_job.normalized_exclude_pattern(raw), expected)

    def test_unsafe_or_ambiguous_patterns_are_refused(self):
        for raw in ("", "/", "  ", "/etc/../root", "./x", "a//b", "/etc/**/cache", "a\\b", "x\ny", "x" * 301):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    backup_job.normalized_exclude_pattern(raw)

    def test_configured_patterns_drop_duplicates(self):
        cfg = {"backup": {"exclude_patterns": ["cache", "cache/", "/etc/x"]}}
        self.assertEqual(backup_job.configured_exclude_patterns(cfg), ["cache", "/etc/x"])
        self.assertEqual(backup_job.configured_exclude_patterns({"backup": {}}), [])

    def test_command_policy_carries_the_patterns(self):
        cfg = {"backup": {}}
        backup_job.apply_command_policy(
            cfg, {"policy": {"id": 3, "name": "Web", "paths": [], "exclude_patterns": ["/etc/a"]}}
        )
        self.assertEqual(cfg["backup"]["exclude_patterns"], ["/etc/a"])


class SplitTests(unittest.TestCase):
    PATTERNS = [
        "/etc/compose/chargeglobe/data/backups",
        "/etc/compose/*/terrain-cache",
        "/home/user/tmp",
        "*.tmp",
        "node_modules",
    ]

    def test_absolute_patterns_become_relative_to_their_source(self):
        below, anywhere, applied = backup_job.exclusions_for_source("/etc", self.PATTERNS)
        self.assertEqual(below, ["compose/chargeglobe/data/backups", "compose/*/terrain-cache"])
        self.assertEqual(anywhere, ["*.tmp", "node_modules"])
        self.assertNotIn("/home/user/tmp", applied)

    def test_a_deeper_source_takes_the_rest_of_a_wildcard_pattern(self):
        below, _anywhere, _applied = backup_job.exclusions_for_source("/etc/compose/chargeglobe", self.PATTERNS)
        self.assertEqual(below, ["data/backups", "terrain-cache"])

    def test_a_pattern_that_covers_the_source_is_skipped_with_a_warning(self):
        with self.assertLogs(backup_job.LOG, "WARNING") as logs:
            below, anywhere, applied = backup_job.exclusions_for_source("/etc/compose", ["/etc", "/etc/*", "compose"])
        self.assertEqual((below, anywhere, applied), ([], [], []))
        self.assertEqual(len(logs.records), 3)

    def test_tar_arguments_keep_the_data_directory_rule_exact(self):
        args = backup_job.tar_exclude_args("etc", ["compose/db/data"], ["compose/*/cache"], ["*.tmp"])
        self.assertEqual(args, [
            "--anchored", "--no-wildcards", "--exclude=etc/compose/db/data",
            "--wildcards", "--no-wildcards-match-slash",
            "--anchored", "--exclude=etc/compose/*/cache",
            "--no-anchored", "--exclude=*.tmp",
        ])
        self.assertEqual(backup_job.tar_exclude_args("etc", [], [], []), [])

    def test_rsync_gets_anchored_and_floating_rules(self):
        calls = []
        cfg = {"backup": {"ssh_target": "t"}}
        with mock.patch.object(backup_job, "ssh_options", return_value=[]), \
                mock.patch.object(backup_job, "retry", lambda _name, _attempts, action: action()), \
                mock.patch.object(backup_job, "run", lambda args, **_kwargs: calls.append(args)):
            backup_job.rsync_source(cfg, "/srv", "/r/current/srv", None, 1, ["db/data"], ["app/cache"], ["*.tmp"])
        args = calls[0]
        self.assertIn("--delete-excluded", args)
        self.assertEqual(
            [arg for arg in args if arg.startswith("--exclude=")],
            ["--exclude=/db/data/", "--exclude=/app/cache", "--exclude=*.tmp"],
        )


def tree(root: Path) -> None:
    for name in (
        "etc/compose/chargeglobe/data/backups/dump.sql",
        "etc/compose/chargeglobe/data/routing/graph.bin",
        "etc/compose/chargeglobe/terrain-cache/tile",
        "etc/compose/other/terrain-cache/tile",
        "etc/compose/other/data/backups/keep",
        "etc/compose/other/run.tmp",
        "etc/compose/db/data/PG_VERSION",
        "etc/hosts",
    ):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")


EXPECTED = {
    "etc/compose/chargeglobe/data/routing/graph.bin",
    "etc/compose/other/data/backups/keep",
    "etc/hosts",
}
PATTERNS = ["/etc/compose/chargeglobe/data/backups", "/etc/compose/*/terrain-cache", "*.tmp"]


@unittest.skipUnless(TAR, "tar is required")
class RealTarTests(unittest.TestCase):
    def test_tar_leaves_out_exactly_what_the_policy_says(self):
        with tempfile.TemporaryDirectory() as root:
            tree(Path(root))
            # The tree lies below a temp directory, but tar only sees "etc/...",
            # exactly as for the real /etc.
            below, anywhere, _ = backup_job.exclusions_for_source("/etc", PATTERNS)
            args = backup_job.tar_exclude_args("etc", ["compose/db/data"], below, anywhere)
            archive = subprocess.run([TAR, *args, "-C", root, "-cf", "-", "etc"], capture_output=True, check=True)
            names = subprocess.run([TAR, "-tf", "-"], input=archive.stdout, capture_output=True, check=True)
        files = {name for name in names.stdout.decode().split() if not name.endswith("/")}
        self.assertEqual(files, EXPECTED)


@unittest.skipUnless(RSYNC, "rsync is required")
class RealRsyncTests(unittest.TestCase):
    def test_rsync_leaves_out_the_same_files_and_drops_them_from_the_mirror(self):
        with tempfile.TemporaryDirectory() as root:
            tree(Path(root))
            target = Path(root) / "mirror"
            stale = target / "compose" / "other" / "run.tmp"
            stale.parent.mkdir(parents=True)
            stale.write_text("old")
            below, anywhere, _ = backup_job.exclusions_for_source("/etc", PATTERNS)
            args = [RSYNC, "-a", "--delete", "--delete-excluded", "--exclude=/compose/db/data/"]
            args += [f"--exclude=/{pattern}" for pattern in below] + [f"--exclude={pattern}" for pattern in anywhere]
            subprocess.run([*args, f"{root}/etc/", f"{target}/"], check=True)
            files = {
                "etc/" + path.relative_to(target).as_posix() for path in target.rglob("*") if path.is_file()
            }
        self.assertEqual(files, EXPECTED)


if __name__ == "__main__":
    unittest.main()
