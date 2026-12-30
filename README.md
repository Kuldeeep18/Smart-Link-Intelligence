# 🔗 Smart Link Intelligence

<div align="center">

![Smart Link Intelligence](https://img.shields.io/badge/Smart%20Link-Intelligence-blue?style=for-the-badge&logo=link&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0.3-000000?style=for-the-badge&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-07405E?style=for-the-badge&logo=sqlite&logoColor=white)
![Bootstrap](https://img.shields.io/badge/Bootstrap-5.3-563D7C?style=for-the-badge&logo=bootstrap&logoColor=white)
![WOCS 2026](https://img.shields.io/badge/WOCS-2026-0ea5e9?style=for-the-badge)

**Behavior-aware smart link shortener with adaptive routing, visitor analytics, custom ads, and DDoS protection.**

[What It Does](#-what-it-does--why-it-matters) • [Tech Stack](#️-technologies-used) • [Local Setup](#️-local-installation--setup) • [Where to Start](#-where-contributors-should-start) • [Find Issues](#-where-to-find-available-issues) • [AI Policy](#-ai-policy)

</div>

---

## 🌟 What It Does & Why It Matters

Traditional URL shorteners always send every visitor to the same static URL and only count raw clicks. **Smart Link Intelligence** turns short links into behavior-aware routing endpoints that adapt to visitor engagement while giving creators visibility and protection against abusive traffic.

### Core Capabilities
- **Behavior-Based Smart Routing:** Classifies visitors (`Curious`, `Interested`, `Highly engaged`) using configurable visit windows and click thresholds, routing them to a Primary URL, Returning URL, or CTA URL.
- **Visitor & Geographic Analytics:** Tracks device, browser, OS, ISP, referrer (including social apps like WhatsApp, Instagram, and LinkedIn), hourly/daily trends, and supports CSV and Excel exports.
- **Link Access & Social Branding:** Supports custom short aliases, password-protected links (`/p/<code>`), membership-based link expiration, and Open Graph previews (`og_preview.html`) with custom logos, titles, and descriptions.
- **Multi-Layer DDoS Protection:** Provides per-IP and per-link rate limiting, burst detection, configurable security profiles (Elite Pro), and automatic link protection escalation.
- **Personalized Ads & Admin Panel:** Includes an interstitial ad display system, user dashboard, rule-based chatbot assistant, and a dedicated `/admin` portal for managing users, ads, notifications, feedback, and maintenance mode.

```mermaid
graph TD
    A[Visitor Clicks /r/code] --> B{Password or Expired?}
    B -->|Password Protected| C[Password Prompt /p/code]
    B -->|Active Link| D{DDoS & Rate Limit Check}
    D -->|Blocked / Rate Limited| E[Protection Screen]
    D -->|Allowed| F[Behavior Classification]
    F -->|Curious| G[Primary URL]
    F -->|Interested| H[Returning URL]
    F -->|Highly Engaged| I[CTA URL]
    G --> J[Analytics & Visit Logging]
    H --> J
    I --> J
```

---

## 🛠️ Technologies Used

- **Backend:** Python 3.9+, Flask (`3.0.3`), Jinja2 (`3.1.4`), Werkzeug (`3.0.3`)
- **Database:** SQLite (with WAL mode via Python's built-in `sqlite3`)
- **Frontend:** HTML5, CSS3, JavaScript, Bootstrap 5, Chart.js
- **Configuration & Integrations:** `python-dotenv`, `requests`, Python `zoneinfo` (standard library, Python 3.9+), SMTP email support

---

## ⚙️ Local Installation & Setup

For complete Linux, macOS, and Windows commands—including environment
variables, database initialization, and admin account setup—see
[`docs/SETUP.md`](docs/SETUP.md).

### Prerequisites
- **Python 3.9 or higher** (required for standard-library `zoneinfo`)
- `pip` and `git`

### Step-by-Step Setup

```bash
# 1. Clone the repository (or your fork)
git clone https://github.com/Kuldeeep18/Smart-Link-Intelligence.git
cd Smart-Link-Intelligence

# 2. Create and activate a virtual environment
python -m venv .venv

# Windows (PowerShell / CMD)
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment variables
cp .env.example .env
# Edit .env if you want custom secrets, SMTP credentials, or geolocation keys

# 5. Run the application
python app.py
```

Open `http://localhost:5000` in your browser.

### Environment Variables

All optional configuration lives in `.env` (see [`.env.example`](.env.example)):

| Variable | Purpose |
|---|---|
| `FLASK_SECRET` | Flask session signing key (falls back to a dev default if unset) |
| `EMAIL_USER` | SMTP email address for outgoing emails (emails are mocked/skipped if unset) |
| `EMAIL_PASS` | SMTP app password for outgoing emails |
| `SMTP_HOST` | SMTP server hostname (defaults to `smtp.gmail.com`) |
| `SMTP_PORT` | SMTP server port (defaults to `587`) |
| `SMTP_TIMEOUT` | SMTP socket timeout in seconds (defaults to `10`) |
| `ADMIN_PASSWORD` | Password for `/admin/login` (required unless `ADMIN_PASSWORD_HASH` or an active `admin_users` row is configured) |
| `ADMIN_PASSWORD_HASH` | Pre-hashed Werkzeug password hash for `/admin/login` (takes precedence over `ADMIN_PASSWORD`) |
| `IP2LOCATION_API_KEY` | Optional IP2Location API key for detailed IP geolocation (skips IP2Location and falls back to `ip-api.com` when unset) |
| `SMARTLINK_DB` | Optional path to the SQLite database file (defaults to `smart_links.db` in the project root; use an absolute path) |
| `AUTH_RATE_LIMIT_ENABLED` | Set to `0`/`false` to disable sliding-window throttling on auth and `/contact` routes (enabled by default) |
| `AUTH_RATE_LIMIT_BYPASS` | Set to `1`/`true` to bypass auth/contact rate limits in automated test environments |
| `AUTH_RATE_LIMIT_MAX_KEYS` | Maximum in-memory sliding-window buckets retained per worker process (defaults to `10000`) |
| `AUTH_LIMIT_<ACTION>_MAX` / `_WINDOW` | Override default limit and window seconds for `LOGIN` (`5/60s`), `ADMIN_LOGIN` (`5/300s`), `SIGNUP` (`5/300s`), `FORGOT_PASSWORD` (`5/300s`), `RESET_PASSWORD` (`5/300s`), or `CONTACT` (`5/300s`) |
| `RATE_LIMIT_BACKEND` | Shared storage backend for `AuthRateLimiter` and `DDoSProtection`: `sqlite` (default, WAL table shared across workers), `redis`, or `memory` |
| `RATE_LIMIT_STORAGE_URL` / `REDIS_URL` | Redis connection URL when `RATE_LIMIT_BACKEND=redis` (optional; requires installing `redis`) |

> **Multi-worker note:** Both `DDoSProtection` and `AuthRateLimiter` share sliding-window counters across Gunicorn/WSGI workers by default via SQLite WAL mode (`RATE_LIMIT_BACKEND=sqlite`), with an optional Redis backend (`RATE_LIMIT_BACKEND=redis`) for multi-host deployments and an in-memory backend (`RATE_LIMIT_BACKEND=memory`) for isolated tests.

### Retention pruning

Expired analytics visits are removed only when pruning runs. Run it manually or from cron:

```bash
flask --app app prune-visits
flask --app app prune-visits --user-id 123
```

The optional `--user-id` limits pruning to one user. Without it, every link owner is pruned according to their saved analytics retention preference. A daily cron example:

```cron
15 3 * * * cd /path/to/Smart-Link-Intelligence && /path/to/.venv/bin/flask --app app prune-visits
```

Admins can also trigger the same maintenance action with an authenticated, CSRF-protected `POST /admin/maintenance/prune-visits` request. Pass `user_id` to limit it to one user; the response reports the deleted row count and the action is written to the admin activity log.

---

## Running Tests

```bash
pip install -r requirements-dev.txt
pytest
```

Tests use temporary SQLite databases, so your `smart_links.db` is not touched.

## 🧭 Where Contributors Should Start

If this is your first time contributing to Smart Link Intelligence:

1. **Read [`CONTRIBUTING.md`](CONTRIBUTING.md)** for full setup steps, branch/commit conventions, and the pull request workflow.
2. **Explore the codebase structure** below to locate the module relevant to your issue:

```text
Smart-Link-Intelligence/
├── app.py                  # Flask app factory, blueprints registration, maintenance mode
├── config.py               # Configuration constants, membership tiers, upload settings
├── database.py             # SQLite connection helpers and schema initialization (ensure_db)
├── decorators.py           # login_required and login_or_admin_required decorators
├── admin_panel.py          # /admin blueprint, admin auth, user/ad/feedback management
├── ddos_protection.py      # /ddos-protection blueprint, rate limiting, security profiles
├── chatbot.py              # Intent-based support chatbot powered by intents.json
├── utils.py                # Behavior classification, IP/UA parsing, geolocation, email
├── routes/
│   ├── main.py             # Landing page, /dashboard, /maintenance, /contact, /chat
│   ├── auth.py             # /signup, /login, /logout, availability checks
│   ├── links.py            # /create, /r/<code>, /p/<code>, /ads/<code>, /links/<code>, exports
│   ├── user.py             # /settings, /notifications, /upgrade, /behavior-rules
│   └── ads.py              # /create-ad, ad toggling/deletion, image uploads
├── templates/              # Jinja2 HTML templates (user pages, admin/, emails/, partials/)
├── static/                 # CSS, JavaScript (main.js, admin/, etc.), images, uploads
└── requirements.txt        # Runtime Python dependencies
```

3. **Start with foundational beginner issues (`level 1`):** Look for issues labeled `wocs` + `level 1` (and `good first issue`) to fix quick bugs, clean up code, or improve onboarding before tackling multi-file `level 2` or `level 3` enhancements.

---

## 🎯 Where to Find Available Issues

All open tasks and bug reports are tracked in the **[GitHub Issues tab](https://github.com/Kuldeeep18/Smart-Link-Intelligence/issues)**.

### Winter of Code Social (WOCS) 2026
This project participates in **Winter of Code Social (WOCS) 2026**:
- **Register as a contributor:** [https://woc.codesocial.tech](https://woc.codesocial.tech)
- **Community & Help:** Join the Code Social Discord server and visit our project forum under `#find-a-project`.
- **Issue & PR Labels:** Eligible WOCS issues and PRs use `wocs` paired with one difficulty label:
  - [`level 1`](https://github.com/Kuldeeep18/Smart-Link-Intelligence/issues?q=is%3Aissue+is%3Aopen+label%3Awocs+label%3A%22level+1%22) — Beginner-friendly / smaller scoped changes (2 points)
  - [`level 2`](https://github.com/Kuldeeep18/Smart-Link-Intelligence/issues?q=is%3Aissue+is%3Aopen+label%3Awocs+label%3A%22level+2%22) — Moderate multi-file changes or security/logic fixes (5 points)
  - [`level 3`](https://github.com/Kuldeeep18/Smart-Link-Intelligence/issues?q=is%3Aissue+is%3Aopen+label%3Awocs+label%3A%22level+3%22) — Complex features, performance optimizations, or architectural improvements (11 points)

> **Before starting work:** Comment `/assign` on an unassigned `wocs` issue and the bot assigns it to you (one issue at a time). Open your PR against the **`dev`** branch; it merges automatically once CI passes and the [auto-merge rules](CONTRIBUTING.md#-automatic-merging) are met. New issues are published every 3 days.

---

## 🤖 AI Policy

This repository **allows AI-assisted contributions with specific restrictions**:

- **Allowed uses:** You may use AI tools to help draft documentation, write unit/smoke tests, scaffold small boilerplate, or learn how parts of the codebase work.
- **Mandatory disclosure:** Any use of AI tools must be clearly disclosed in your Pull Request description.
- **Full ownership & verification:** You must read, test locally, and understand every single line of code you submit. Maintainers may ask you to explain your implementation during review.
- **No unreviewed AI spam:** Low-effort, copy-pasted, or unverified AI-generated PRs will be closed immediately, and repeated violations will be reported to Team Code Social under WOCS guidelines.

---

## 🤝 Code of Conduct & License

- Please follow our [Code of Conduct](CODE_OF_CONDUCT.md) in all GitHub and Discord interactions.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for full contribution guidelines.
- This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.

---

<div align="center">

⭐ **If you find Smart Link Intelligence useful, consider starring the repo. It helps other contributors find the project!**

</div>
