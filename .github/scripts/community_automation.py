#!/usr/bin/env python3
"""Smart Link Intelligence community automation (WOCS 2026).

Adapted from the LeadOrbit automation. It runs from GitHub Actions and talks to
GitHub through the `gh` CLI.

Issue comments
  - Welcomes first-time commenters.
  - Assigns a `wocs` issue when someone comments `/assign` (or "I'd like to work
    on this"), as long as it is unassigned; if they already hold another open
    assigned issue with no open linked PR, that earlier assignment is cancelled
    and switched to the new issue (one issue per contributor at a time).

Pull requests (targeting the contribution branch, `dev`; auto-merge disabled by default)
  - PRs opened against `main` are moved to `dev`; `main` is maintainer-only.
  - The PR must link an open issue (`Closes #N`) that is assigned to its author.
  - The PR must have a filled-in description, no merge conflicts and green CI.
  - PRs that touch maintainer-only paths (`.github/`, LICENSE, ...) are labelled
    `needs-human-review` and never auto-merged.
  - At most MAX_MERGES_PER_DAY merged PRs per contributor per UTC day.
  - Auto-merge is disabled by default (`SLI_AUTO_MERGE=false`): passing PRs receive
    a ready-for-review comment for human maintainer labeling and merge so every
    WOCS contribution counts on the leaderboard.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any

DEFAULT_REPO = os.environ.get("GITHUB_REPOSITORY", "Kuldeeep18/Smart-Link-Intelligence")
CONTRIB_BRANCH = os.environ.get("SLI_CONTRIB_BRANCH", "dev")
PROTECTED_BRANCH = os.environ.get("SLI_PROTECTED_BRANCH", "main")
ACTIVE_EPOCH_ISO = os.environ.get("SLI_ACTIVE_EPOCH", "2026-11-28T00:00:00Z")
MAX_MERGES_PER_DAY = int(os.environ.get("SLI_MAX_PRS_PER_DAY", "2"))
AUTO_MERGE_ENABLED = os.environ.get("SLI_AUTO_MERGE", "false").strip().lower() == "true"
REQUIRED_CI_CHECK_NAMES = tuple(
    name.strip()
    for name in os.environ.get("SLI_REQUIRED_CHECKS", "check (3.10),check (3.13)").split(",")
    if name.strip()
)
CONTRIBUTING_URL = f"https://github.com/{DEFAULT_REPO}/blob/{CONTRIB_BRANCH}/CONTRIBUTING.md"

ELIGIBLE_ISSUE_LABEL = "wocs"
REVIEW_LABEL = "needs-human-review"
MIN_PR_BODY_LENGTH = 30
BLOCKING_LABELS = frozenset({"hold", "do-not-merge", "wip", REVIEW_LABEL})
BOT_LOGINS = frozenset({"github-actions", "github-actions[bot]", "web-flow", "dependabot[bot]", "dependabot"})
# Checks that never block a merge (our own automation, preview deploy bots).
ADVISORY_CHECK_SUBSTRINGS = ("community automation", "netlify", "header rules", "pages changed", "redirect rules")
# Paths only the maintainer may change. Auto-merging these would let a PR
# rewrite this very automation, CI, or the project's legal/security policy.
PROTECTED_PATH_PREFIXES = (".github/",)
PROTECTED_FILES = frozenset({"LICENSE", "SECURITY.md", "CODE_OF_CONDUCT.md"})

ASSIGN_COMMAND_RE = re.compile(r"(?:^|\s)(?:/assign|/claim)(?:\s|$|[.,!?])", re.IGNORECASE)
ASSIGN_PHRASE_RE = re.compile(
    r"\b(?:please\s+assign|assign\s+(?:(?:this|the)\s+)?(?:issue\s+|it\s+)?to\s+me|assign\s+me|"
    r"i(?:'d|\s+would)\s+like\s+to\s+(?:take|work\s+on)|can\s+i\s+(?:work\s+on|take)|"
    r"want\s+to\s+work\s+on)\b",
    re.IGNORECASE,
)
NEGATIVE_ASSIGN_RE = re.compile(r"\b(?:do\s+not|don't|unassign|already\s+assigned)\b", re.IGNORECASE)
ISSUE_LINK_RE = re.compile(
    r"(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s*:?\s+"
    r"(?:https?://github\.com/[^/\s]+/[^/\s]+/issues/|#)(\d+)\b",
    re.IGNORECASE,
)
TITLE_ISSUE_RE = re.compile(r"\(#(\d+)\)")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)

MARKER_PREFIX = "<!-- sli-bot:"
STAR_NOTE = "⭐ If you enjoy working on the project, a star helps other contributors find it (totally optional)."


# --------------------------------------------------------------------------- #
# Pure helpers (unit tested)
# --------------------------------------------------------------------------- #

def is_bot_user(username: str, user_type: str = "User") -> bool:
    name = (username or "").lower()
    return not name or user_type == "Bot" or name in BOT_LOGINS or name.endswith("[bot]") or name.startswith("app/")


def wants_issue_assignment(comment_body: str) -> bool:
    text = (comment_body or "").strip()
    if not text or NEGATIVE_ASSIGN_RE.search(text):
        return False
    return bool(ASSIGN_COMMAND_RE.search(text) or ASSIGN_PHRASE_RE.search(text))


def extract_linked_issue_numbers(pr_body: str, pr_title: str = "") -> list[int]:
    """Issue numbers referenced via `Closes/Fixes/Resolves #N` (outside HTML comments) or `(#N)` in the title."""
    numbers: list[int] = []
    body = HTML_COMMENT_RE.sub("", pr_body or "")
    for match in list(ISSUE_LINK_RE.finditer(body)) + list(TITLE_ISSUE_RE.finditer(pr_title or "")):
        num = int(match.group(1))
        if num not in numbers:
            numbers.append(num)
    return numbers


def meaningful_body_length(pr_body: str) -> int:
    """Length of the PR description once template comments are stripped."""
    return len(HTML_COMMENT_RE.sub("", pr_body or "").strip())


def validate_wocs_merge_labels(label_names: list[str]) -> tuple[bool, str]:
    """Verify exact WOCS pre-merge labels (`wocs` + exactly one `level 1`/`level 2`/`level 3`)."""
    exact = set(label_names)
    if "wocs" not in exact:
        return False, "Missing exact lowercase label `wocs`."
    levels = [lbl for lbl in ("level 1", "level 2", "level 3") if lbl in exact]
    if len(levels) == 0:
        return False, "Missing exact level label (`level 1`, `level 2`, or `level 3`)."
    if len(levels) > 1:
        return False, f"Multiple level labels found ({', '.join(levels)}); keep exactly one."
    return True, levels[0]


def infer_level_label(issue: dict[str, Any] | None) -> str | None:
    if not issue:
        return None
    names = {str(lbl.get("name", "")).lower() for lbl in issue.get("labels", [])}
    for level in ("level 3", "level 2", "level 1"):
        if level in names:
            return level
    return None


def is_protected_path(path: str) -> bool:
    return path.startswith(PROTECTED_PATH_PREFIXES) or path in PROTECTED_FILES


def protected_paths_touched(paths: list[str]) -> list[str]:
    return [p for p in paths if is_protected_path(p)]


def has_marker(comments: list[dict[str, Any]], marker: str) -> bool:
    return any(marker in (c.get("body") or "") for c in comments)


def assignee_has_open_pr_for_issue(
    open_prs: list[dict[str, Any]],
    issue_number: int,
    username: str,
) -> bool:
    target = username.lower()
    for pr in open_prs:
        author = ((pr.get("author") or {}).get("login") or "").lower()
        if author != target:
            continue
        if issue_number in extract_linked_issue_numbers(pr.get("body") or "", pr.get("title") or ""):
            return True
    return False


def evaluate_ci_checks(
    check_runs: list[dict[str, Any]],
    required_checks: tuple[str, ...] = REQUIRED_CI_CHECK_NAMES,
) -> tuple[str, str]:
    """Return ("pass" | "pending" | "fail", reason)."""
    by_name: dict[str, dict[str, Any]] = {}
    for run in check_runs:
        name = str(run.get("name") or "")
        if any(sub in name.lower() for sub in ADVISORY_CHECK_SUBSTRINGS):
            continue
        by_name[name] = run

    for name, run in by_name.items():
        if run.get("status") == "completed" and run.get("conclusion") not in ("success", "neutral", "skipped"):
            if name.lower() == "wocs pre-merge label check":
                return "pending", "Waiting for maintainer to apply WOCS labels."
            return "fail", f"CI check `{name}` finished with `{run.get('conclusion')}`."

    for req in required_checks:
        run = by_name.get(req)
        if not run:
            return "pending", f"Required check `{req}` has not reported yet."
        if run.get("status") != "completed":
            return "pending", f"Required check `{req}` is still `{run.get('status')}`."

    for name, run in by_name.items():
        if run.get("status") != "completed":
            return "pending", f"CI check `{name}` is still `{run.get('status')}`."

    return "pass", "All CI checks passed."


# --------------------------------------------------------------------------- #
# GitHub client
# --------------------------------------------------------------------------- #

class GitHubClient:
    """Thin wrapper over the `gh` CLI."""

    def __init__(self, repo: str = DEFAULT_REPO, dry_run: bool = False):
        self.repo = repo
        self.dry_run = dry_run
        self.owner = repo.split("/")[0].lower()

    def run_gh(self, args: list[str]) -> str:
        result = subprocess.run(["gh", *args], capture_output=True, text=True)
        if result.returncode != 0:
            raise RuntimeError(f"gh {' '.join(args)} failed: {result.stderr.strip()}")
        return result.stdout

    def api(self, endpoint: str, paginate: bool = False) -> Any:
        args = ["api", endpoint]
        if paginate:
            args[1:1] = ["--paginate", "--slurp"]
        data = json.loads(self.run_gh(args) or "null")
        if paginate:
            flat: list[Any] = []
            for page in data or []:
                flat.extend(page if isinstance(page, list) else page.get("check_runs", [page]))
            return flat
        return data

    def mutate(self, description: str, args: list[str]) -> None:
        if self.dry_run:
            print(f"[DRY-RUN] {description}")
            return
        self.run_gh(args)

    # Reads
    def get_issue(self, number: int) -> dict[str, Any] | None:
        try:
            return self.api(f"repos/{self.repo}/issues/{number}")
        except RuntimeError:
            return None

    def get_comments(self, number: int) -> list[dict[str, Any]]:
        return self.api(f"repos/{self.repo}/issues/{number}/comments?per_page=100", paginate=True)

    def get_open_assigned_issues(self, username: str) -> list[dict[str, Any]]:
        try:
            items = self.api(f"repos/{self.repo}/issues?state=open&assignee={username}&per_page=100")
        except RuntimeError:  # GitHub answers 422 for logins it can't filter by
            return []
        return [i for i in items or [] if "pull_request" not in i]

    def is_contributor(self, username: str) -> bool:
        out = self.run_gh([
            "pr", "list", "--repo", self.repo, "--state", "all", "--author", username,
            "--limit", "1", "--json", "number",
        ])
        return bool(json.loads(out or "[]"))

    PR_FIELDS = "number,title,author,body,state,createdAt,isDraft,mergeable,mergeStateStatus,labels,headRefOid,baseRefName,files"

    def get_open_prs(self) -> list[dict[str, Any]]:
        out = self.run_gh(["pr", "list", "--repo", self.repo, "--state", "open", "--limit", "50", "--json", self.PR_FIELDS])
        return json.loads(out or "[]")

    def get_pr(self, number: int) -> dict[str, Any] | None:
        try:
            return json.loads(self.run_gh(["pr", "view", str(number), "--repo", self.repo, "--json", self.PR_FIELDS]))
        except RuntimeError:
            return None

    def merged_today_count(self, username: str, utc_day: str) -> int:
        out = self.run_gh([
            "pr", "list", "--repo", self.repo, "--state", "merged", "--author", username,
            "--limit", "20", "--json", "mergedAt",
        ])
        return sum(1 for pr in json.loads(out or "[]") if (pr.get("mergedAt") or "").startswith(utc_day))

    def get_check_runs(self, sha: str) -> list[dict[str, Any]]:
        return self.api(f"repos/{self.repo}/commits/{sha}/check-runs?per_page=100", paginate=True)

    # Writes
    def comment(self, number: int, body: str) -> None:
        self.mutate(f"Comment on #{number}: {body.splitlines()[1] if len(body.splitlines()) > 1 else body}",
                    ["issue", "comment", str(number), "--repo", self.repo, "--body", body])

    def assign(self, number: int, username: str) -> None:
        self.mutate(f"Assign #{number} to @{username}",
                    ["issue", "edit", str(number), "--repo", self.repo, "--add-assignee", username])

    def unassign(self, number: int, username: str) -> None:
        self.mutate(f"Unassign @{username} from #{number}",
                    ["issue", "edit", str(number), "--repo", self.repo, "--remove-assignee", username])

    def add_labels(self, number: int, labels: list[str]) -> None:
        if labels:
            self.mutate(f"Label #{number} with {labels}",
                        ["issue", "edit", str(number), "--repo", self.repo, "--add-label", ",".join(labels)])

    def set_base(self, number: int, base: str) -> None:
        self.mutate(f"Retarget PR #{number} to {base}",
                    ["pr", "edit", str(number), "--repo", self.repo, "--base", base])

    def merge(self, number: int, head_sha: str) -> None:
        self.mutate(f"Squash-merge PR #{number}",
                    ["pr", "merge", str(number), "--repo", self.repo, "--squash", "--match-head-commit", head_sha])


# --------------------------------------------------------------------------- #
# Issue comments
# --------------------------------------------------------------------------- #

def handle_issue_comment(client: GitHubClient, number: int, commenter: str, commenter_type: str, body: str) -> None:
    if is_bot_user(commenter, commenter_type) or commenter.lower() == client.owner:
        print(f"Skipping comment by @{commenter}.")
        return

    issue = client.get_issue(number)
    if not issue or "pull_request" in issue or issue.get("state") != "open":
        print(f"#{number} is closed or a PR; skipping.")
        return

    comments = client.get_comments(number)
    user = commenter.lower()
    asks = wants_issue_assignment(body)

    if not asks:
        marker = f"{MARKER_PREFIX}welcome:@{user} -->"
        if not has_marker(comments, marker) and not client.is_contributor(commenter):
            client.comment(number, (
                f"{marker}\n"
                f"👋 Hi @{commenter}, welcome to **Smart Link Intelligence**!\n\n"
                f"- 📖 Read the [contributing guide]({CONTRIBUTING_URL}) first.\n"
                "- 🙋 Want this issue? Comment `/assign` and I'll assign it to you if it's free "
                "(one open issue per contributor at a time).\n"
                f"- 🔀 Open your PR against the `{CONTRIB_BRANCH}` branch.\n\n"
                f"{STAR_NOTE}"
            ))
        return

    labels = {str(lbl.get("name", "")).lower() for lbl in issue.get("labels", [])}
    if ELIGIBLE_ISSUE_LABEL not in labels:
        marker = f"{MARKER_PREFIX}not-open-for-claims:@{user} -->"
        if not has_marker(comments, marker):
            client.comment(number, (
                f"{marker}\n"
                f"Hi @{commenter} 👋 — this issue isn't open for WOCS claims yet. A maintainer has to review it "
                f"and add the `{ELIGIBLE_ISSUE_LABEL}` label first. Meanwhile, feel free to pick any open issue "
                f"labelled `{ELIGIBLE_ISSUE_LABEL}`."
            ))
        return

    assignees = [a.get("login", "") for a in issue.get("assignees", []) if a.get("login")]
    if any(a.lower() == user for a in assignees):
        return
    if assignees:
        marker = f"{MARKER_PREFIX}already-assigned:@{user} -->"
        if not has_marker(comments, marker):
            client.comment(number, (
                f"{marker}\n"
                f"Hi @{commenter} 👋 — this issue is already assigned to {', '.join('@' + a for a in assignees)}. "
                "Please pick another unassigned issue so everyone gets a fair chance!"
            ))
        return

    open_assigned = [i for i in client.get_open_assigned_issues(commenter) if i.get("number") != number]
    switched_from: list[int] = []
    if open_assigned:
        open_prs = client.get_open_prs()
        with_pr = [i for i in open_assigned if assignee_has_open_pr_for_issue(open_prs, i["number"], commenter)]
        without_pr = [i for i in open_assigned if not assignee_has_open_pr_for_issue(open_prs, i["number"], commenter)]
        if with_pr:
            marker = f"{MARKER_PREFIX}one-issue-limit:@{user} -->"
            if not has_marker(comments, marker):
                nums = ", ".join(f"#{i['number']}" for i in with_pr[:3])
                client.comment(number, (
                    f"{marker}\n"
                    f"Hi @{commenter} 👋 — you already have an open assigned issue with an active PR ({nums}). "
                    "We assign **one issue at a time** to keep things fair. Finish that PR first, then `/assign` here."
                ))
            return
        for old_issue in without_pr:
            old_num = old_issue["number"]
            client.unassign(old_num, commenter)
            switched_from.append(old_num)
            client.comment(old_num, (
                f"{MARKER_PREFIX}switched-from:@{user}:{number} -->\n"
                f"Hi @{commenter} 👋 — because you requested assignment on **#{number}** without an open PR here, "
                f"your assignment on **#{old_num}** has been automatically **cancelled** so another contributor can pick it up.\n\n"
                "*(Per our 1-issue-at-a-time rule in `MERGING_RULES.md`.)*"
            ))

    handoff_note = (
        f"*(Your previous assignment on {', '.join(f'#{n}' for n in switched_from)} without an open PR was automatically cancelled and switched here.)*\n\n"
        if switched_from
        else ""
    )
    client.assign(number, commenter)
    client.comment(number, (
        f"{MARKER_PREFIX}assigned:@{user} -->\n"
        f"Hi @{commenter} 👋 — you're **assigned** to this issue! ✅\n\n"
        f"{handoff_note}"
        "Before opening your pull request:\n"
        f"- 🔀 Branch from `{CONTRIB_BRANCH}` in your fork and open the PR against `{CONTRIB_BRANCH}`.\n"
        f"- 🔗 Put `Closes #{number}` in the PR description and fill in the template.\n"
        "- 🧪 Test locally and make sure you understand every line (see the AI policy).\n"
        f"- ✅ Once CI passes, a maintainer will review, label, and merge your PR (max {MAX_MERGES_PER_DAY} merged PRs per contributor per day).\n\n"
        "Happy coding! 🚀"
    ))


# --------------------------------------------------------------------------- #
# Pull requests
# --------------------------------------------------------------------------- #

def _comment_once(client: GitHubClient, comments: list[dict[str, Any]], number: int, key: str, text: str) -> None:
    marker = f"{MARKER_PREFIX}{key} -->"
    if not has_marker(comments, marker):
        client.comment(number, f"{marker}\n{text}")


def evaluate_pr(client: GitHubClient, pr: dict[str, Any], merged_today: dict[str, int], utc_day: str) -> bool:
    """Apply the rules to one open PR. Returns True if it was merged."""
    num = pr["number"]
    author = (pr.get("author") or {}).get("login", "")
    author_type = "Bot" if (pr.get("author") or {}).get("is_bot") else "User"
    sha = pr.get("headRefOid") or ""
    short = sha[:12]

    if is_bot_user(author, author_type) or author.lower() == client.owner:
        print(f"PR #{num}: author @{author} is the maintainer or a bot; leaving it for manual review.")
        return False
    if (pr.get("createdAt") or "") < ACTIVE_EPOCH_ISO:
        print(f"PR #{num}: opened before the automation went live; skipping.")
        return False
    if pr.get("isDraft"):
        print(f"PR #{num}: draft; skipping.")
        return False

    comments = client.get_comments(num)

    # Rule 0: contributions go to dev; main is maintainer-only.
    if pr.get("baseRefName") != CONTRIB_BRANCH:
        client.set_base(num, CONTRIB_BRANCH)
        _comment_once(client, comments, num, f"retarget:{num}", (
            f"Hi @{author} 👋 — contributions are merged into the `{CONTRIB_BRANCH}` branch "
            f"(`{PROTECTED_BRANCH}` is the maintainer's release branch), so I've moved this PR to `{CONTRIB_BRANCH}`. "
            f"If GitHub now shows conflicts, rebase your branch onto `{CONTRIB_BRANCH}` and push again."
        ))
        return False  # re-evaluated on the next event once mergeability is recomputed

    labels = {str(lbl.get("name", "")).lower() for lbl in pr.get("labels", [])}
    if labels & BLOCKING_LABELS:
        print(f"PR #{num}: blocked by label(s) {sorted(labels & BLOCKING_LABELS)}.")
        return False

    # Rule 1: maintainer-only paths need a human.
    touched = protected_paths_touched([f.get("path", "") for f in pr.get("files") or []])
    if touched:
        client.add_labels(num, [REVIEW_LABEL])
        _comment_once(client, comments, num, f"protected-paths:{short}", (
            f"Hi @{author} 👋 — this PR changes maintainer-only files ({', '.join(f'`{p}`' for p in touched[:5])}), "
            "so it can't be merged automatically. A maintainer will review it by hand."
        ))
        return False

    # Rule 2: issue-first.
    linked = None
    for n in extract_linked_issue_numbers(pr.get("body") or "", pr.get("title") or ""):
        candidate = client.get_issue(n)
        if candidate and "pull_request" not in candidate:
            linked = candidate
            break
    if not linked:
        _comment_once(client, comments, num, f"missing-issue:{short}", (
            f"Hi @{author} 👋 — every PR must link the issue it solves. Get assigned to an open "
            f"`{ELIGIBLE_ISSUE_LABEL}` issue (comment `/assign` on it), then add `Closes #<issue-number>` to this PR's description."
        ))
        return False
    inum = linked["number"]
    if linked.get("state") != "open":
        _comment_once(client, comments, num, f"closed-issue:{inum}", (
            f"Hi @{author} 👋 — the linked issue #{inum} is already closed. Please link an open issue that's assigned to you."
        ))
        return False
    assignees = [a.get("login", "").lower() for a in linked.get("assignees", []) if a.get("login")]
    if author.lower() not in assignees:
        who = ", ".join("@" + a for a in assignees) if assignees else "nobody yet"
        _comment_once(client, comments, num, f"not-assigned:{inum}:@{author.lower()}", (
            f"Hi @{author} 👋 — issue #{inum} is assigned to {who}. PRs are only merged for issues assigned to their author. "
            + ("Comment `/assign` on the issue first." if not assignees else "Please pick another unassigned issue.")
        ))
        return False

    # Rule 3: a real description.
    if meaningful_body_length(pr.get("body") or "") < MIN_PR_BODY_LENGTH:
        _comment_once(client, comments, num, f"description:{short}", (
            f"Hi @{author} 👋 — please fill in the PR template: what you changed, how you tested it, and the AI usage disclosure."
        ))
        return False

    # Rule 4: no conflicts.
    mergeable, state = pr.get("mergeable"), pr.get("mergeStateStatus")
    if mergeable == "CONFLICTING" or state == "DIRTY":
        _comment_once(client, comments, num, f"conflict:{short}", (
            f"Hi @{author} 👋 — this PR has merge conflicts with `{CONTRIB_BRANCH}`. "
            f"Please rebase onto the latest `{CONTRIB_BRANCH}` and push again."
        ))
        return False

    # Rule 5: CI.
    ci_state, reason = evaluate_ci_checks(client.get_check_runs(sha))
    if ci_state == "fail":
        _comment_once(client, comments, num, f"ci-failed:{short}", (
            f"Hi @{author} 👋 — {reason} Please fix it and push a new commit; I'll check again automatically."
        ))
        return False
    if ci_state == "pending":
        print(f"PR #{num}: {reason}")
        return False
    if mergeable != "MERGEABLE" or state not in ("CLEAN", "HAS_HOOKS", "UNSTABLE"):
        print(f"PR #{num}: not mergeable yet (mergeable={mergeable}, state={state}).")
        return False

    # Rule 6: daily cap.
    key = author.lower()
    if key not in merged_today:
        merged_today[key] = client.merged_today_count(author, utc_day)
    if merged_today[key] >= MAX_MERGES_PER_DAY:
        _comment_once(client, comments, num, f"daily-cap:{utc_day}", (
            f"Hi @{author} 👋 — this PR passes every check, but you've reached the limit of {MAX_MERGES_PER_DAY} merged PRs "
            f"for {utc_day} (UTC). It stays queued for maintainer review tomorrow."
        ))
        return False

    # Bot auto-merge is disabled by default so every WOCS PR receives human maintainer review and counts on the leaderboard.
    if not AUTO_MERGE_ENABLED:
        _comment_once(client, comments, num, f"ready-for-review:{short}", (
            f"Hi @{author} 👋 — all automated checks passed!\n\n"
            f"- 🔗 Issue #{inum} assigned to you\n"
            "- ✅ CI passed, no conflicts\n"
            f"- 📊 Merged today ({utc_day} UTC): {merged_today[key]}/{MAX_MERGES_PER_DAY}\n\n"
            "Bot auto-merge is **disabled** so every WOCS contribution receives a human maintainer review and counts on the leaderboard. "
            "A maintainer will review, apply exact `wocs` + single `level 1`/`level 2`/`level 3` labels, and merge this PR!"
        ))
        print(f"PR #{num}: ready for human maintainer review/merge (auto-merge disabled).")
        return False

    # Apply and strictly verify exact WOCS + single level label BEFORE merging.
    exact_pr_labels = [str(lbl.get("name", "")) for lbl in pr.get("labels", [])]
    existing_levels = [lbl for lbl in ("level 1", "level 2", "level 3") if lbl in exact_pr_labels]
    if len(existing_levels) > 1:
        _comment_once(client, comments, num, f"multiple-levels:{short}", (
            f"Hi @{author} 👋 — this PR has multiple WOCS level labels ({', '.join(f'`{l}`' for l in existing_levels)}). "
            "Per `MERGING_RULES.md`, keep **exactly one** of `level 1`, `level 2`, or `level 3` before merging."
        ))
        return False

    level = existing_levels[0] if existing_levels else infer_level_label(linked)
    if not level:
        _comment_once(client, comments, num, f"missing-level:{inum}", (
            f"Hi @{author} 👋 — this PR passes checks, but neither this PR nor linked issue #{inum} has an exact "
            "WOCS level label (`level 1`, `level 2`, or `level 3`). Per `MERGING_RULES.md`, labels must be added "
            "**before** merging — waiting for a maintainer to set the level label."
        ))
        return False

    desired_labels = [lbl for lbl in (ELIGIBLE_ISSUE_LABEL, level) if lbl not in exact_pr_labels]
    if desired_labels:
        client.add_labels(num, desired_labels)
        if not client.dry_run:
            refreshed = client.get_pr(num)
            if refreshed is not None:
                exact_pr_labels = [str(lbl.get("name", "")) for lbl in refreshed.get("labels", [])]
        else:
            exact_pr_labels = exact_pr_labels + [l for l in desired_labels if l not in exact_pr_labels]

    labels_ok, labels_detail = validate_wocs_merge_labels(exact_pr_labels)
    if not labels_ok:
        print(f"PR #{num}: refusing to merge — pre-merge WOCS label check failed ({labels_detail}).")
        return False

    client.merge(num, sha)
    merged_today[key] += 1
    client.comment(num, (
        f"{MARKER_PREFIX}merged -->\n"
        f"🎉 Merged into `{CONTRIB_BRANCH}` — thank you @{author}!\n\n"
        f"- 🔗 Issue #{inum} assigned to you\n"
        "- ✅ CI passed, no conflicts\n"
        f"- 🏷️ `{ELIGIBLE_ISSUE_LABEL}`" + (f" + `{level}`" if level else "") + "\n"
        f"- 📊 Merged today ({utc_day} UTC): {merged_today[key]}/{MAX_MERGES_PER_DAY}\n\n"
        f"{STAR_NOTE}"
    ))
    return True


def process_prs(client: GitHubClient, pr_number: int | None = None) -> int:
    utc_day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    merged_today: dict[str, int] = {}
    if pr_number is not None:
        pr = client.get_pr(pr_number)
        prs = [pr] if pr and pr.get("state") == "OPEN" else []
    else:
        prs = sorted(client.get_open_prs(), key=lambda p: p.get("number", 0))

    merged = 0
    for pr in prs:
        if merged:
            time.sleep(3)  # let GitHub recompute mergeability after the previous merge
            pr = client.get_pr(pr["number"])
            if not pr or pr.get("state") != "OPEN":
                continue
        try:
            if evaluate_pr(client, pr, merged_today, utc_day):
                merged += 1
        except RuntimeError as exc:  # one bad PR must not stop the sweep
            print(f"PR #{pr['number']}: error: {exc}", file=sys.stderr)
    return merged


def main() -> int:
    parser = argparse.ArgumentParser(description="Smart Link Intelligence community automation.")
    parser.add_argument("--mode", choices=("issue_comment", "pr", "sweep"), required=True)
    parser.add_argument("--issue", type=int)
    parser.add_argument("--user")
    parser.add_argument("--user-type", default="User")
    parser.add_argument("--pr", type=int)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    client = GitHubClient(dry_run=args.dry_run)
    if args.mode == "issue_comment":
        if not args.issue or not args.user:
            parser.error("--issue and --user are required in issue_comment mode")
        handle_issue_comment(client, args.issue, args.user, args.user_type, os.environ.get("COMMENT_BODY", ""))
    elif args.mode == "pr":
        if not args.pr:
            parser.error("--pr is required in pr mode")
        print(f"PR #{args.pr}: merged={process_prs(client, args.pr)}")
    else:
        print(f"Sweep complete; merged {process_prs(client)} PR(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
