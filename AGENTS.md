# Smart-Link-Intelligence Agent Instructions

Read [MERGING_RULES.md](MERGING_RULES.md) before triaging issues, reviewing PRs, or merging.

## Repository Settings
- **Repository:** `Kuldeeep18/Smart-Link-Intelligence`
- **Target branch:** `dev`
- **Required CI checks:** `check (3.10)`, `check (3.13)`, and `WOCS Pre-Merge Label Check`
- **Automation:** `.github/workflows/community-automation.yml` handles `/assign`, auto-switch on reassign without an open PR, and `ready-for-review` notices. **Bot auto-merge is disabled** (`SLI_AUTO_MERGE: "false"`); never re-enable auto-merge.

## Key Rules
- **Stargazer gate:** Always check live paginated stargazers (`gh api --paginate repos/Kuldeeep18/Smart-Link-Intelligence/stargazers --jq ".[].login"`), case-insensitively. Stars are checked **per repository**.
- **Pre-merge WOCS labels:** Apply exact lowercase `wocs` + **exactly one** of `level 1`, `level 2`, or `level 3` **before** merging (never inflate difficulty or use variants like `WOCS`/`level1`).
- **Issue-first & holds:** 1 open assigned issue per contributor at a time; auto-switch if requesting another open unassigned issue without an open PR; unassign overdue holds (>24h with no open linked PR) manually during sweeps.
- **Daily cap:** Maximum **2 merged PRs per contributor per UTC day** in this repository.
- **Code review checks:** Review full diffs for SSRF/DNS rebinding, hardcoded secret fallbacks, crypto key separation, XSS, CSV formula injection (including `\n`/whitespace variants), SQL injection, and Python 3.10 compatibility (`'Z'` timestamps in `fromisoformat`).
- **Post-merge & safety:** Confirm every linked issue is closed (close manually if still open after merging into `dev`). Never commit, print, or post secrets, tokens, or webhook URLs.
