#!/usr/bin/env python3
"""Unit tests for the CodeRabbit CI gate."""

import importlib.util
import pathlib
import unittest

MODULE_PATH = pathlib.Path(__file__).with_name("check_coderabbit.py")
SPEC = importlib.util.spec_from_file_location("check_coderabbit", MODULE_PATH)
check = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check)


def review(body, user="coderabbitai[bot]", commit_id="abc123"):
    return {"user": {"login": user}, "commit_id": commit_id, "body": body, "id": 1}


class CodeRabbitGateTests(unittest.TestCase):
    def test_selector_uses_app_identity_not_only_name(self):
        runs = [
            {
                "name": "CodeRabbit",
                "status": "completed",
                "app": {"slug": "coderabbitai"},
            },
            {
                "name": "coderabbit",
                "status": "in_progress",
                "app": {"slug": "github-actions"},
            },
        ]
        selected = [run for run in runs if check.is_coderabbit_run(run)]
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]["name"], "CodeRabbit")
        self.assertEqual(selected[0]["app"]["slug"], "coderabbitai")

    def test_selector_falls_back_to_exact_name_without_app(self):
        self.assertTrue(check.is_coderabbit_run({"name": "CodeRabbit"}))
        self.assertFalse(check.is_coderabbit_run({"name": "coderabbit"}))

    def test_review_detection_flags_actionable_markers(self):
        self.assertTrue(
            check.review_has_findings("<!-- severity:major -->\nBad thing")
        )
        self.assertTrue(
            check.review_has_findings(
                "<!-- actionable-architecture-row:start -->\nSomething"
            )
        )
        self.assertTrue(check.review_has_findings("### Architecture findings (2)"))

    def test_clean_review_passes(self):
        self.assertFalse(
            check.review_has_findings(
                "<!-- coderabbit-ai-generated:v1 -->\nNo actionable comments were generated."
            )
        )

    def test_only_current_commit_comments_and_reviews_count(self):
        comments = [
            {
                "user": {"login": "coderabbitai[bot]"},
                "commit_id": "old",
                "original_commit_id": "old",
            },
            {
                # GitHub re-anchors an old comment's commit_id as the head
                # moves; only its original commit says where it was raised.
                "user": {"login": "coderabbitai[bot]"},
                "commit_id": "abc123",
                "original_commit_id": "old",
            },
            {
                "user": {"login": "coderabbitai[bot]"},
                "commit_id": "abc123",
                "original_commit_id": "abc123",
            },
            {"user": {"login": "someone"}, "commit_id": "abc123"},
        ]
        self.assertEqual(len(check.actionable_comments(comments, "abc123")), 1)
        reviews = [
            review("<!-- severity:major -->", commit_id="old"),
            review("<!-- severity:minor -->", commit_id="abc123"),
            review("<!-- severity:major -->", user="coderabbitai[bot]", commit_id="abc123"),
        ]
        self.assertEqual(len(check.actionable_reviews(reviews, "abc123")), 2)

    def test_wait_fails_on_current_commit_findings(self):
        original_base = check.requests_base
        original_paginate = check.paginate
        try:
            check.requests_base = lambda: "https://api.test"

            def api(url):
                if "check-runs" in url:
                    return {
                        "check_runs": [
                            {
                                "name": "CodeRabbit",
                                "status": "completed",
                                "app": {"slug": "coderabbitai"},
                            },
                            {
                                "name": "coderabbit",
                                "status": "in_progress",
                                "app": {"slug": "github-actions"},
                            },
                        ]
                    }
                if "/reviews" in url:
                    return [review("<!-- severity:major -->")]
                return []

            check.paginate = lambda api_fn, url: api(url)
            with self.assertRaisesRegex(RuntimeError, "actionable issues"):
                check.wait_and_check(
                    api,
                    "o/r",
                    "7",
                    "abc123",
                    100,
                    1,
                    lambda _: None,
                    lambda: 0.0,
                )
        finally:
            check.requests_base = original_base
            check.paginate = original_paginate

    def test_wait_passes_a_clean_current_commit_review(self):
        original_base = check.requests_base
        original_paginate = check.paginate
        try:
            check.requests_base = lambda: "https://api.test"

            def api(url):
                if "check-runs" in url:
                    return {
                        "check_runs": [
                            {
                                "name": "CodeRabbit",
                                "status": "completed",
                                "app": {"slug": "coderabbitai"},
                            }
                        ]
                    }
                if "/reviews" in url:
                    return [review("No actionable comments were generated.")]
                return []

            check.paginate = lambda api_fn, url: api(url)
            check.wait_and_check(
                api,
                "o/r",
                "7",
                "abc123",
                100,
                1,
                lambda _: None,
                lambda: 0.0,
            )
        finally:
            check.requests_base = original_base
            check.paginate = original_paginate

    def test_skipped_coderabbit_check_passes_without_waiting(self):
        original_base = check.requests_base
        original_paginate = check.paginate
        try:
            check.requests_base = lambda: "https://api.test"

            def api(url):
                if "check-runs" in url:
                    return {
                        "check_runs": [
                            {
                                "name": "CodeRabbit",
                                "status": "completed",
                                "conclusion": "skipped",
                                "app": {"slug": "coderabbitai"},
                            }
                        ]
                    }
                raise AssertionError(f"unexpected review fetch: {url}")

            check.paginate = lambda api_fn, url: api(url)
            check.wait_and_check(
                api,
                "o/r",
                "7",
                "abc123",
                100,
                1,
                lambda _: None,
                lambda: 0.0,
            )
        finally:
            check.requests_base = original_base
            check.paginate = original_paginate

    def test_a_timeout_is_a_failure(self):
        original_base = check.requests_base
        original_paginate = check.paginate
        try:
            check.requests_base = lambda: "https://api.test"

            def api(url):
                if "check-runs" in url:
                    return {
                        "check_runs": [
                            {
                                "name": "CodeRabbit",
                                "status": "in_progress",
                                "app": {"slug": "coderabbitai"},
                            }
                        ]
                    }
                return []

            check.paginate = lambda api_fn, url: api(url)
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                check.wait_and_check(
                    api,
                    "o/r",
                    "7",
                    "abc123",
                    0,
                    1,
                    lambda _: None,
                    lambda: 0.0,
                )
        finally:
            check.requests_base = original_base
            check.paginate = original_paginate


if __name__ == "__main__":
    unittest.main()
