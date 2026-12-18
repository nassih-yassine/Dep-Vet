#!/usr/bin/env python3
"""Offline tests for scripts/cli-matrix.py. Run: python3 scripts/test_cli_matrix.py."""

import importlib.util
import json
import pathlib
import sys
import tempfile
import time
import types
import unittest
import urllib.error
import urllib.request
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("cli_matrix", ROOT / "scripts" / "cli-matrix.py")
matrix = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = matrix
SPEC.loader.exec_module(matrix)


class LoaderTests(unittest.TestCase):
    def test_loaded_module_is_registered_in_sys_modules(self):
        self.assertIs(sys.modules.get("cli_matrix"), matrix)


class CoverageTests(unittest.TestCase):
    def test_real_cli_surface_is_fully_covered(self):
        self.assertEqual(matrix.check_cli_coverage(matrix.scens()), [])

    def test_missing_subcommand_is_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "src").mkdir()
            (root / "src" / "cli.rs").write_text(
                "pub enum Command {\n    Npm,\n    NewCommand,\n}\n"
                "pub enum HookAction {\n    Claude,\n}\n"
                "pub enum CacheAction {\n    Info,\n}\n",
                encoding="utf-8",
            )
            scenarios = [matrix.Scenario("a", "npm", ["npm", "x"], covers=("npm",))]
            missing = matrix.check_cli_coverage(scenarios, root)
            self.assertIn("new-command", missing)
            self.assertIn("hook claude", missing)
            self.assertIn("cache info", missing)

    def test_every_base_override_is_mapped(self):
        self.assertEqual(matrix.check_base_coverage(), [])
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "src").mkdir()
            (root / "src" / "new.rs").write_text('let x = "DEPVET_NEW_BASE";', encoding="utf-8")
            self.assertEqual(matrix.check_base_coverage(root), ["DEPVET_NEW_BASE"])


class StatsAndReportTests(unittest.TestCase):
    def test_median_p95_handles_empty_single_and_multiple(self):
        self.assertEqual(matrix.median_p95([]), (0.0, 0.0))
        self.assertEqual(matrix.median_p95([0.5]), (0.5, 0.5))
        median, p95 = matrix.median_p95([0.4, 0.1, 0.2, 0.3])
        self.assertEqual(median, 0.25)
        self.assertEqual(p95, 0.4)
        self.assertEqual(matrix.median_p95([1.0, 2.0, 3.0]), (2.0, 3.0))

    def test_report_escapes_pipes_and_lists_failures(self):
        scenario = matrix.Scenario(
            "dummy|case",
            "npm",
            ["npm", "clean-pkg"],
            stdout_has=("missing",),
        )
        result = matrix.RunResult(scenario, 0, b'{"kind":"package"}', b"", 0.05, False, [])
        matrix.validate_result(result, pathlib.Path("/tmp"))
        self.assertTrue(result.errors)
        report = matrix.render_report(
            pathlib.Path("target/release/dep-vet"),
            [result],
            [{
                "id": "perf",
                "argv": ["audit", "x"],
                "samples": 2,
                "median_seconds": 0.1,
                "p95_seconds": 0.2,
                "min_seconds": 0.05,
                "max_seconds": 0.2,
                "output_bytes_median": 42,
                "errors": [],
            }],
            "dep-vet 1.0.0",
            "abc123",
            ["found and fixed a tree depth bug"],
        )
        self.assertIn("dummy\\|case", report)
        self.assertIn("missing", report)
        self.assertIn("Performance", report)
        self.assertIn("found and fixed a tree depth bug", report)
        self.assertNotIn("dummy|case", report)

    def test_validate_checks_exit_json_and_output_file(self):
        with tempfile.TemporaryDirectory() as directory:
            cwd = pathlib.Path(directory)
            (cwd / "out.txt").write_text("created", encoding="utf-8")
            scenario = matrix.Scenario(
                "json",
                "audit",
                ["audit", "x", "--json"],
                expected_exits=(0,),
                json_expect={"kind": "audit", "packages.0.name": "a"},
                stderr_has=("warn",),
                expect_file="out.txt",
            )
            good = matrix.RunResult(
                scenario,
                0,
                json.dumps({"kind": "audit", "packages": [{"name": "a"}]}).encode(),
                b"warn",
                0.01,
                False,
                [],
            )
            matrix.validate_result(good, cwd)
            self.assertEqual(good.errors, [])
            bad = matrix.RunResult(
                scenario,
                3,
                b'{"kind":"audit","packages":[{"name":"b"}]}',
                b"",
                0.01,
                False,
                [],
            )
            matrix.validate_result(bad, cwd)
            self.assertTrue(any("exit 3" in error for error in bad.errors))
            self.assertTrue(any("json packages.0.name" in error for error in bad.errors))
            self.assertTrue(any("stderr missing" in error for error in bad.errors))

    def test_fixture_builders_create_isolated_files(self):
        for name in ("audit_clean", "tree_lock", "sbom_lock", "lock_repo", "workflows_bad", "init_existing"):
            with tempfile.TemporaryDirectory() as directory:
                work = pathlib.Path(directory)
                matrix.prepare_fixture(name, work)
                self.assertTrue((work / "cwd").is_dir())
                self.assertTrue((work / "cache").is_dir())
                self.assertTrue((work / "home").is_dir())
        with tempfile.TemporaryDirectory() as directory:
            work = pathlib.Path(directory)
            matrix.prepare_fixture("lock_repo", work)
            self.assertTrue((work / "cwd" / ".git").is_dir())
            self.assertIn("fix-pkg", (work / "cwd" / "package-lock.json").read_text())


class MockServerTests(unittest.TestCase):
    def test_mock_server_serves_fixtures_and_records_requests(self):
        with matrix.MockServer() as server:
            body = urllib.request.urlopen(server.base + "/clean-pkg", timeout=5).read()
            self.assertEqual(json.loads(body)["name"], "clean-pkg")
            request = urllib.request.Request(
                server.base + "/v1/querybatch",
                data=json.dumps({"queries": [{"package": {"name": "advised-pkg"}}]}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            results = json.loads(urllib.request.urlopen(request, timeout=5).read())["results"]
            self.assertEqual(results[0]["vulns"][0]["id"], "GHSA-test-0001")
            with self.assertRaises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(server.base + "/missing", timeout=5)
            self.assertEqual(caught.exception.code, 404)
            caught.exception.close()
            paths = [target for _, target, _ in server.state.requests]
            self.assertIn("/clean-pkg", paths)
            self.assertIn("/v1/querybatch", paths)

    def test_mock_base_env_covers_read_names(self):
        env = matrix.all_base_env("http://127.0.0.1:1234")
        self.assertEqual(env["DEPVET_REGISTRY_BASE"], "http://127.0.0.1:1234")
        self.assertTrue(env["DEPVET_DOWNLOADS_BASE"].endswith("/downloads"))
        self.assertTrue(env["DEPVET_KEV_BASE"].endswith("/kev.json"))


class RunnerTests(unittest.TestCase):
    def test_timeout_kills_child_and_reports_timeout(self):
        started = time.perf_counter()
        code, _, _, _, timed_out = matrix.run_command(
            pathlib.Path(matrix.sys.executable),
            ["-c", "import time; time.sleep(5)"],
            {},
            pathlib.Path.cwd(),
            0.2,
        )
        self.assertTrue(timed_out)
        self.assertIsNone(code)
        self.assertLess(time.perf_counter() - started, 3.0)

    def test_timeout_falls_back_when_killpg_is_unavailable(self):
        with mock.patch.object(matrix.os, "killpg", None, create=True):
            code, _, _, _, timed_out = matrix.run_command(
                pathlib.Path(matrix.sys.executable),
                ["-c", "import time; time.sleep(5)"],
                {},
                pathlib.Path.cwd(),
                0.2,
            )
        self.assertTrue(timed_out)
        self.assertIsNone(code)

    def test_timeout_handles_windows_missing_posix_signals(self):
        # Windows has neither os.killpg nor signal.SIGKILL; a timeout must
        # still terminate the child instead of failing with AttributeError.
        with mock.patch.object(matrix.os, "killpg", None, create=True), mock.patch.object(
            matrix, "signal", types.SimpleNamespace()
        ):
            code, _, _, _, timed_out = matrix.run_command(
                pathlib.Path(matrix.sys.executable),
                ["-c", "import time; time.sleep(5)"],
                {},
                pathlib.Path.cwd(),
                0.2,
            )
        self.assertTrue(timed_out)
        self.assertIsNone(code)

    def test_kill_process_tolerates_missing_posix_signals(self):
        # Watch cleanup uses the graceful path first, then force; neither may
        # require signal.SIGTERM or signal.SIGKILL from the host platform.
        process = mock.Mock(pid=1234)
        with mock.patch.object(matrix.os, "killpg", None, create=True), mock.patch.object(
            matrix, "signal", types.SimpleNamespace()
        ):
            matrix._kill_process(process)
            matrix._kill_process(process, force=True)
        process.terminate.assert_called_once_with()
        process.kill.assert_called_once_with()

    def test_scenario_ids_are_unique(self):
        ids = [scenario.id for scenario in matrix.scens()]
        self.assertEqual(len(ids), len(set(ids)))


if __name__ == "__main__":
    unittest.main()
