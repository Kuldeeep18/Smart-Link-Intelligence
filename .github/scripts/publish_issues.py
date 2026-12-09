#!/usr/bin/env python3
"""Publish queued issues from `.github/issue-queue/` every few days.

Each queue file is Markdown with a small front-matter header:

    ---
    title: Add a health-check endpoint
    labels: [wocs, level 1, enhancement, good first issue]
    ---
    ### Description
    ...

Files are published in filename order. A hidden marker
`<!-- issue-queue:<filename> -->` is appended to every published issue, so a
file is never published twice and nothing has to be committed back to the repo.
To stop a file from being published, delete it or rename it to start with `_`.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

REPO = os.environ.get("GITHUB_REPOSITORY", "Kuldeeep18/Smart-Link-Intelligence")
QUEUE_DIR = Path(os.environ.get("ISSUE_QUEUE_DIR", ".github/issue-queue"))
INTERVAL_DAYS = float(os.environ.get("ISSUE_INTERVAL_DAYS", "3"))
ISSUES_PER_RUN = int(os.environ.get("ISSUES_PER_RUN", "2"))
MARKER_RE = re.compile(r"<!-- issue-queue:([^\s>]+) -->")
EMPTY_QUEUE_MARKER = "<!-- issue-queue:empty-reminder -->"


def parse_queue_file(text: str) -> tuple[str, list[str], str]:
    """Return (title, labels, body). Raises ValueError on a malformed file."""
    match = re.match(r"^---\s*\n(.*?)\n---\s*\n(.*)$", text.lstrip("﻿"), re.DOTALL)
    if not match:
        raise ValueError("missing front matter (--- ... ---)")
    header, body = match.groups()
    fields: dict[str, str] = {}
    for line in header.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            fields[key.strip().lower()] = value.strip()
    title = fields.get("title", "").strip().strip("'\"")
    if not title:
        raise ValueError("front matter has no title")
    raw_labels = fields.get("labels", "").strip().strip("[]")
    labels = [lbl.strip().strip("'\"") for lbl in raw_labels.split(",") if lbl.strip()]
    if not body.strip():
        raise ValueError("issue body is empty")
    return title, labels, body.strip() + "\n"


def published_state(issues: list[dict[str, Any]]) -> tuple[set[str], datetime | None, set[str]]:
    """Return (published filenames, time of the latest queue publish, lowercase titles of all issues)."""
    names: set[str] = set()
    latest: datetime | None = None
    for issue in issues:
        found = [m for m in MARKER_RE.findall(issue.get("body") or "") if m != "empty-reminder"]
        if found:
            names.update(found)
            created = datetime.fromisoformat(issue["createdAt"].replace("Z", "+00:00"))
            latest = created if latest is None or created > latest else latest
    titles = {str(i.get("title", "")).strip().lower() for i in issues}
    return names, latest, titles


def is_due(latest: datetime | None, now: datetime, interval_days: float = INTERVAL_DAYS) -> bool:
    # Small tolerance so a daily cron at a fixed hour still fires on day 3.
    return latest is None or now - latest >= timedelta(days=interval_days) - timedelta(hours=1)


def queue_files(queue_dir: Path) -> list[Path]:
    if not queue_dir.is_dir():
        return []
    return sorted(p for p in queue_dir.glob("*.md") if not p.name.startswith(("_", ".")) and p.name.lower() != "readme.md")


def gh(args: list[str]) -> str:
    result = subprocess.run(["gh", *args], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--force", action="store_true", help="publish now even if the interval hasn't passed")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--count", type=int, default=ISSUES_PER_RUN)
    args = parser.parse_args()

    issues = json.loads(gh(["issue", "list", "--repo", REPO, "--state", "all", "--limit", "1000",
                            "--json", "number,title,body,createdAt,state"]) or "[]")
    published, latest, titles = published_state(issues)
    now = datetime.now(timezone.utc)

    if not args.force and not is_due(latest, now):
        print(f"Last queue publish was {latest:%Y-%m-%d %H:%M} UTC; next one is due after {INTERVAL_DAYS:g} days. Nothing to do.")
        return 0

    existing_labels = {lbl.lower() for lbl in json.loads(
        gh(["label", "list", "--repo", REPO, "--limit", "200", "--json", "name", "--jq", "[.[].name]"]) or "[]")}

    pending = [p for p in queue_files(QUEUE_DIR) if p.name not in published]
    created = 0
    for path in pending:
        if created >= args.count:
            break
        try:
            title, labels, body = parse_queue_file(path.read_text(encoding="utf-8"))
        except ValueError as exc:
            print(f"::warning file={path}::Skipping {path.name}: {exc}")
            continue
        if title.strip().lower() in titles:
            print(f"::warning file={path}::Skipping {path.name}: an issue titled '{title}' already exists. Delete the queue file.")
            continue
        unknown = [lbl for lbl in labels if lbl.lower() not in existing_labels]
        if unknown:
            print(f"::warning file={path}::Dropping unknown labels {unknown} from {path.name}.")
        labels = [lbl for lbl in labels if lbl.lower() in existing_labels]

        full_body = f"{body}\n<!-- issue-queue:{path.name} -->\n"
        if args.dry_run:
            print(f"[DRY-RUN] Would create '{title}' with labels {labels}")
            created += 1
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False, encoding="utf-8") as tmp:
            tmp.write(full_body)
        cmd = ["issue", "create", "--repo", REPO, "--title", title, "--body-file", tmp.name]
        for lbl in labels:
            cmd += ["--label", lbl]
        try:
            print(f"Created {gh(cmd).strip()} from {path.name}")
        finally:
            os.unlink(tmp.name)
        created += 1

    remaining = max(len(pending) - created, 0)
    print(f"Published {created} issue(s); {remaining} left in the queue.")

    if remaining == 0 and not args.dry_run:
        has_open_reminder = any(EMPTY_QUEUE_MARKER in (i.get("body") or "") and i.get("state") == "OPEN" for i in issues)
        if not has_open_reminder:
            owner = REPO.split("/")[0]
            body = (f"The issue queue in `{QUEUE_DIR.as_posix()}/` is empty, so no new issues will be published "
                    f"every {INTERVAL_DAYS:g} days until more files are added. See the queue's README for the format.\n\n"
                    f"Close this issue once new files are added.\n\n{EMPTY_QUEUE_MARKER}\n")
            gh(["issue", "create", "--repo", REPO, "--title", "Maintainer: issue queue is empty",
                "--body", body, "--assignee", owner])
            print("Opened an 'issue queue is empty' reminder for the maintainer.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
