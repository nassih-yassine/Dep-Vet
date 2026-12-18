#!/usr/bin/env python3
"""Offline tests for scripts/detection-corpus.py."""

import importlib.util
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location(
    "detection_corpus", ROOT / "scripts" / "detection-corpus.py"
)
corpus = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(corpus)


class DetectionCorpusTest(unittest.TestCase):
    def test_package_args(self):
        self.assertEqual(
            corpus.package_arg({"ecosystem": "pypi", "name": "requests", "version": "2.31.0"}),
            "requests==2.31.0",
        )
        self.assertEqual(
            corpus.package_arg({"ecosystem": "npm", "name": "@scope/pkg", "version": "1.0.0"}),
            "@scope/pkg@1.0.0",
        )
        self.assertEqual(
            corpus.package_arg({"ecosystem": "go", "name": "example.test/m", "version": ""}),
            "example.test/m",
        )

    def test_summary_counts_exit_three_and_timeouts(self):
        results = [
            {"ecosystem": "npm", "exit": 0, "outcome": "exit"},
            {"ecosystem": "npm", "exit": 2, "outcome": "exit"},
            {"ecosystem": "pypi", "exit": 3, "outcome": "exit"},
            {"ecosystem": "pypi", "exit": None, "outcome": "timeout"},
        ]
        summary = corpus.summarize(results, "benign")
        self.assertEqual(summary["overall"]["total"], 4)
        self.assertEqual(summary["overall"]["flagged"], 1)
        self.assertEqual(summary["overall"]["could_not_check"], 1)
        self.assertEqual(summary["overall"]["timeouts"], 1)
        self.assertEqual(summary["by_ecosystem"]["npm"]["exits"], {"0": 1, "1": 0, "2": 1, "3": 0})
        self.assertEqual(summary["by_ecosystem"]["pypi"]["flagged"], 0)
        self.assertEqual(summary["by_ecosystem"]["pypi"]["could_not_check"], 1)

    def test_run_case_inserts_option_terminator(self):
        import unittest.mock
        captured = {}
        def fake_run(command, **kwargs):
            captured["command"] = command
            class Result:
                returncode = 0
            return Result()
        with unittest.mock.patch.object(corpus.subprocess, "run", fake_run):
            row = corpus.run_case("dep-vet", {"ecosystem": "npm", "name": "--flag", "version": "1.0.0"}, "/tmp", 5)
        self.assertEqual(captured["command"][2:], ["npm", "--", "--flag@1.0.0"])

    def test_verify_malicious_rejects_short_file(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "malicious.tsv"
            path.write_text(
                "# short\n"
                "ecosystem\tname\tversion\tadvisory\turl\n"
                "npm\ta\t1.0.0\tMAL-1\thttps://osv.dev/vulnerability/MAL-1\n",
                encoding="utf-8",
            )
            with self.assertRaises(SystemExit):
                corpus.verify_malicious(path)

    def test_verify_benign_requires_five_hundred_each(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "benign.tsv"
            rows = ["ecosystem\tname\trank\tsource\n"]
            for ecosystem in corpus.ECOSYSTEMS:
                for rank in range(1, 501):
                    rows.append(f"{ecosystem}\t{ecosystem}-{rank}\t{rank}\ttest\n")
            path.write_text("".join(rows), encoding="utf-8")
            parsed, counts = corpus.verify_benign(path)
            self.assertEqual(len(parsed), 5000)
            self.assertEqual(set(counts.values()), {500})
            path.write_text("".join(rows[:-1]), encoding="utf-8")
            with self.assertRaises(SystemExit):
                corpus.verify_benign(path)


if __name__ == "__main__":
    unittest.main()
