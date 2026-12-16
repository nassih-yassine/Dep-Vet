#!/usr/bin/env python3
"""Wait for CodeRabbit's current-commit review and fail on actionable findings.

A clean CodeRabbit check is not enough: the check can pass while its review
still contains Major/Minor findings or inline comments. This gate waits for the
review tied to the pull request's head commit, then fails the CI job when the
review asks for changes.
"""

import json
import os
import re
import sys
import time
import urllib.request

MARKERS = (
    "actionable-architecture-row",
    "actionable-inline",
)


def review_has_findings(body):
    lower = (body or "").lower()
    if any(marker in lower for marker in MARKERS):
        return True
    if re.search(r"severity\s*:\s*(critical|major|minor|trivial)", lower):
        return True
    return bool(re.search(r"architecture findings\s*\(\d+\)", lower))


def actionable_comments(comments, sha):
    return [
        comment
        for comment in comments
        if comment.get("user", {}).get("login") == "coderabbitai[bot]"
        and comment.get("original_commit_id", comment.get("commit_id")) == sha
    ]


def actionable_reviews(reviews, sha):
    return [
        review
        for review in reviews
        if review.get("user", {}).get("login") == "coderabbitai[bot]"
        and review.get("commit_id") == sha
        and review_has_findings(review.get("body"))
    ]


def is_coderabbit_run(run):
    """Identify CodeRabbit by its GitHub App, never by the name alone.

    The workflow defines its own job named `coderabbit`, whose check-run has
    the `github-actions` app. Matching only the name would wait for our own job.
    """
    app = run.get("app") or {}
    slug = app.get("slug")
    if slug:
        return slug.lower() == "coderabbitai"
    return run.get("name") == "CodeRabbit"


def requests_base():
    return os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")


def api(url):
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def paginate(api_fn, url):
    items = []
    page = 1
    while True:
        separator = "&" if "?" in url else "?"
        chunk = api_fn(f"{url}{separator}per_page=100&page={page}")
        if not isinstance(chunk, list):
            break
        items.extend(chunk)
        if len(chunk) < 100:
            break
        page += 1
    return items


def wait_and_check(api_fn, repo, pr, sha, deadline, interval, sleep, clock):
    check_url = f"{requests_base()}/repos/{repo}/commits/{sha}/check-runs?per_page=100"
    while True:
        runs = api_fn(check_url).get("check_runs", [])
        coderabbit = [run for run in runs if is_coderabbit_run(run)]
        if coderabbit and all(run.get("status") == "completed" for run in coderabbit):
            break
        if clock() >= deadline:
            raise RuntimeError(
                "timed out waiting for the CodeRabbit check on the current commit"
            )
        sleep(interval)

    # CodeRabbit may decline to review a commit (for example its OSS review
    # quota). There is no review on this commit to evaluate, so do not wait
    # for a review that will never arrive or count comments carried forward
    # from older commits as findings on this one.
    if all(run.get("conclusion") == "skipped" for run in coderabbit):
        return

    reviews_url = f"{requests_base()}/repos/{repo}/pulls/{pr}/reviews"
    comments_url = f"{requests_base()}/repos/{repo}/pulls/{pr}/comments"
    while True:
        reviews = paginate(api_fn, reviews_url)
        comments = paginate(api_fn, comments_url)
        matching = [
            review
            for review in reviews
            if review.get("user", {}).get("login") == "coderabbitai[bot]"
            and review.get("commit_id") == sha
        ]
        inline = actionable_comments(comments, sha)
        if matching or inline:
            findings_reviews = actionable_reviews(reviews, sha)
            if findings_reviews or inline:
                details = []
                for review in findings_reviews:
                    details.append(f"review {review.get('id')}: {review.get('html_url', '')}")
                for comment in inline:
                    details.append(
                        f"comment {comment.get('path', '')}:{comment.get('line') or comment.get('original_line')}: "
                        f"{comment.get('html_url', '')}"
                    )
                raise RuntimeError(
                    "CodeRabbit found actionable issues:\n" + "\n".join(details)
                )
            return
        if clock() >= deadline:
            raise RuntimeError(
                "timed out waiting for a CodeRabbit review of the current commit"
            )
        sleep(interval)


def main():
    if os.environ.get("EVENT", "pull_request") != "pull_request":
        print("not a pull request; skipping CodeRabbit gate")
        return 0
    repo = os.environ["REPO"]
    pr = os.environ["PR"]
    sha = os.environ["SHA"]
    timeout = int(os.environ.get("WAIT_SECONDS", "2400"))
    interval = float(os.environ.get("POLL_SECONDS", "20"))
    try:
        wait_and_check(
            api,
            repo,
            pr,
            sha,
            time.monotonic() + timeout,
            interval,
            time.sleep,
            time.monotonic,
        )
    except Exception as error:  # noqa: BLE001 - step must print a useful cause
        print(f"CodeRabbit gate failed: {error}", file=sys.stderr)
        return 1
    print("CodeRabbit found no actionable issues")
    return 0


if __name__ == "__main__":
    sys.exit(main())
