# Contributing to Smart Link Intelligence

Thank you for your interest in contributing to **Smart Link Intelligence**! Whether this is your first open-source pull request or your fiftieth, we are excited to build with you.

This project participates in **Winter of Code Social (WOCS) 2026**. Please read this guide carefully before claiming an issue or opening a pull request.

---

## 📋 Table of Contents

- [WOCS 2026 Participation](#-wocs-2026-participation)
- [Contribution Flow (Star → Issue → PR → Merge)](#-contribution-flow-star--issue--pr--merge)
- [Setup Instructions](#-setup-instructions)
- [How to Request or Claim Issues](#-how-to-request-or-claim-issues)
- [Contribution & Pull Request Process](#-contribution--pull-request-process)
- [Code Style & Project Conventions](#-code-style--project-conventions)
- [Project-Specific Rules & AI Policy](#-project-specific-rules--ai-policy)
- [Code of Conduct](#-code-of-conduct)

---

## ❄️ WOCS 2026 Participation

1. **Register on WOCS:** Ensure you are registered at [https://woc.codesocial.tech](https://woc.codesocial.tech) so your merged PRs are tracked on the leaderboard.
2. **Join the Community:** Join the Code Social Discord server and introduce yourself in our project forum inside `#find-a-project`. Keep technical discussions public on GitHub Issues/PRs or the Discord project forum rather than private DMs.
3. **Difficulty Labels & Scoring:**
   - `wocs` + `level 1` — Smaller or beginner-friendly contributions (**2 points**)
   - `wocs` + `level 2` — Moderate contributions requiring deeper implementation or multi-file changes (**5 points**)
   - `wocs` + `level 3` — Complex or substantial architectural/feature/performance contributions (**11 points**)

> Note: Difficulty labels are assigned and finalized by Project Admins or Mentors before a PR is merged.

---

## ⭐ Contribution Flow (Star → Issue → PR → Merge)

Every contribution follows this 4-step workflow:

1. **Star the Repository:** Give ⭐ [`Kuldeeep18/Smart-Link-Intelligence`](https://github.com/Kuldeeep18/Smart-Link-Intelligence) a star on GitHub and fork it to your account.
2. **Create a New Issue (or Claim an Open One):**
   - **Create your own issue → star → submit a PR:** If you found a genuine new bug, missing test, doc gap, or enhancement that isn't covered yet, you can **create a new issue yourself** (using the Bug Report or Feature Request template), **⭐ star the repo**, and **open a Pull Request against `dev`** linking `Closes #<issue-number>`! (Maintainers review new issues for the `wocs` label before merge.)
   - **Claim an existing issue:** Browse open `wocs`-labeled issues, comment `/assign`, and confirm you are assigned (one open issue per contributor at a time).
3. **Raise a Pull Request:** Branch from `dev`, make focused changes, test locally, and open a PR against **`dev`** linking `Closes #<issue-number>`.
4. **Get Merged:** Once CI checks pass and review/automation checks succeed, your PR gets merged into `dev`!

---

## 🛠️ Setup Instructions

For complete Linux, macOS, and Windows setup steps, environment-variable
defaults, database initialization, and admin account setup, see
[`docs/SETUP.md`](docs/SETUP.md).

### Dependencies & Requirements
- **Python 3.9+** (required for standard-library `zoneinfo` in `utils.py`)
- `pip` package manager
- `git`

### Local Development Setup

1. **Fork** the repository on GitHub (`Kuldeeep18/Smart-Link-Intelligence`).
2. **Clone your fork** and add the upstream remote:
   ```bash
   git clone https://github.com/<your-username>/Smart-Link-Intelligence.git
   cd Smart-Link-Intelligence
   git remote add upstream https://github.com/Kuldeeep18/Smart-Link-Intelligence.git
   ```
3. **Create and activate a virtual environment:**
   ```bash
   python -m venv .venv

   # Windows
   .venv\Scripts\activate
   # macOS / Linux
   source .venv/bin/activate
   ```
4. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```
5. **Set up environment variables:**
   ```bash
   cp .env.example .env
   ```
   All variables in `.env.example` (`FLASK_SECRET`, `EMAIL_USER`, `EMAIL_PASS`, `IP2LOCATION_API_KEY`) have safe development fallbacks or mock console logging if left blank locally.
6. **Start the Flask server:**
   ```bash
   python app.py
   ```
   Visit `http://localhost:5000` in your browser. `ensure_db()` and `ensure_admin_tables()` run automatically on startup.

---

## 🙋 How to Request or Claim Issues

1. **Star the repository first** (⭐ [`Kuldeeep18/Smart-Link-Intelligence`](https://github.com/Kuldeeep18/Smart-Link-Intelligence)) so you can follow updates and support the project.
2. Browse open issues in the **[Issues tab](https://github.com/Kuldeeep18/Smart-Link-Intelligence/issues)** (only issues labelled `wocs` can be claimed via the bot; new ones are published every 3 days), or **create a new issue yourself** if you found an unreported bug, missing test, or useful improvement — you can star the repo and submit a PR right away linking `Closes #<issue-number>` (a maintainer will review and label/assign it for WOCS).
3. Check that the issue is **unassigned** and does not already have an active PR linked to it.
4. Comment **`/assign`** on the issue (for `level 2` or `level 3` issues, add a short outline of your approach). The bot assigns it to you right away if it's free.
5. **One issue at a time:** the bot won't assign a second issue while you still have an open one. Finish it, or comment on it to give it up.
6. **Stay active:** If you get stuck, ask in the issue comments or the Discord project forum. Inactive issues may be unassigned after a few days without updates so someone else can pick them up.

---

## 🚀 Contribution & Pull Request Process

1. **Sync `dev` and create a feature branch** (never commit directly to `dev` or `main`):
   ```bash
   git fetch upstream
   git checkout -b fix/12-login-redirect upstream/dev
   ```
   Suggested branch prefixes:
   - `fix/<issue-number>-short-description`
   - `feat/<issue-number>-short-description`
   - `docs/<issue-number>-short-description`
   - `refactor/<issue-number>-short-description`
   - `test/<issue-number>-short-description`

2. **Make focused changes** scoped strictly to the issue you claimed. Avoid unrelated formatting changes or editing files outside the issue scope.

3. **Test your changes locally:**
   - Start the app with `python app.py` and verify the affected routes/pages in the browser.
   - Check server logs for tracebacks or SQLite errors.
   - Verify `git status` before committing: **do not commit `.env`, `smart_links.db` runtime changes, or test upload files** unless the issue specifically calls for repo cleanup.

4. **Commit using clear, descriptive messages** (Conventional Commits recommended):
   ```bash
   git commit -m "fix: redirect logged-out users to auth.login"
   ```
   Common prefixes: `fix:`, `feat:`, `docs:`, `refactor:`, `test:`, `chore:`.

5. **Push to your fork and open a Pull Request:**
   - Target the **`dev`** branch of `Kuldeeep18/Smart-Link-Intelligence` (the default branch). `main` is the maintainer's release branch; PRs opened against it are moved to `dev` automatically.
   - Fill out the Pull Request template completely, including `Closes #<issue-number>`, testing steps, screenshots (for UI changes), and the AI usage disclosure.

### 🤖 Automatic merging

The community bot merges your PR into `dev` automatically once **all** of these are true:

- [ ] The PR links an open issue with `Closes #<issue-number>`, and that issue is **assigned to you**
- [ ] The PR template is filled in (summary, testing, AI disclosure)
- [ ] There are no merge conflicts with `dev`
- [ ] All CI checks pass
- [ ] It doesn't change maintainer-only files (`.github/`, `LICENSE`, `SECURITY.md`, `CODE_OF_CONDUCT.md`). Those PRs get the `needs-human-review` label and are reviewed by hand.
- [ ] You haven't already had **2 PRs merged today** (UTC). Extra PRs stay queued and merge the next day.

The bot comments on your PR to tell you what's missing. Maintainers can still review, request changes, or add a `hold` label to stop a merge.

---

## 🎨 Code Style & Project Conventions

### Python & Flask
- Follow **PEP 8** naming and formatting conventions.
- Use **parameterized SQLite queries** (`?` placeholders via `query_db` / `execute_db`) — never build SQL queries via string formatting with user input.
- Catch **specific exceptions** (e.g., `ValueError`, `sqlite3.IntegrityError`) rather than bare `except:`.
- Reuse shared constants and helpers from `config.py`, `database.py`, and `utils.py` instead of duplicating paths or validation regexes.
- Keep route handlers and helper functions focused and readable with clear docstrings.

### Templates & JavaScript
- Escape untrusted/user-provided strings properly (never bypass escaping with `| safe` on user-controlled input).
- Follow existing **Bootstrap 5** layout and alert/toast UI patterns.
- Remove any temporary `print()` or `console.log()` debug statements before opening a PR.

---

## 📜 Project-Specific Rules & AI Policy

### AI Usage Policy (Allowed With Restrictions)
Smart Link Intelligence **allows AI-assisted contributions with specific restrictions**:
- **Permitted:** Using AI tools for documentation, test writing, learning the codebase, or small boilerplate assistance.
- **Required Disclosure:** You **must** disclose whether and how AI tools were used in the Pull Request template.
- **Verification & Understanding:** You must manually review, test locally, and understand every line of code in your PR. If you cannot explain how your code works during review, the PR will not be merged.
- **Prohibited:** Blindly submitting unreviewed AI-generated code or opening spam PRs. Violations may be closed and reported to Team Code Social, which can result in a WOCS point reset.

### Creating New Issues
Contributors are welcome to **create a new issue, ⭐ star the repository, and submit a Pull Request** (`Closes #<issue-number>`) for genuine new bugs, tests, docs, or feature enhancements. Use the repository's **Bug Report** or **Feature Request** issue templates with clear reproduction steps and expected outcomes — do not create duplicate or trivial issues solely for leaderboard activity. Maintainers will review and apply the appropriate `wocs` / level labels and assignment so your contribution counts properly.

---

## 🤝 Code of Conduct

All contributors, mentors, and maintainers are expected to follow our [Code of Conduct](CODE_OF_CONDUCT.md). Be respectful, welcoming, and constructive in all interactions.
