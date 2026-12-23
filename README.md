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

All optional configuration lives in `.env` (see [`.env.example`](.env.example)).

| Variable | Purpose |
|---|---|
| `FLASK_SECRET` | Flask session-signing key. Defaults to a development-only secret if unset. Set a long, random secret in production. |
| `REQUIRE_FLASK_SECRET` | Set to `1` to enable strict validation and prevent startup with the default development secret. |
| `FLASK_SECRET_STRICT` | Alias for `REQUIRE_FLASK_SECRET`. |
| `SESSION_COOKIE_SECURE` | Set to `1` when serving over HTTPS to enable the Secure flag on session cookies. |
| `FLASK_DEBUG` | Enables debug-mode handling during secret-key validation. Do not enable debug mode in production. |
| `TRUST_PROXY_HEADERS` | Set to `1` only when running behind a trusted reverse proxy. Defaults to `0`. |
| `PROXY_HOP_COUNT` | Number of trusted proxy hops used when resolving the client IP. Defaults to `1`. |
| `EMAIL_USER` | Gmail SMTP address used to send emails. |
| `EMAIL_PASS` | Gmail SMTP app password. If either email credential is missing, emails are mocked and printed to the console. |
| `IP2LOCATION_API_KEY` | Optional API key for IP geolocation lookups. |
| `SMARTLINK_DB` | Optional path to the SQLite database file. Defaults to `smart_links.db` in the project root. |

### Password Reset

The application supports password reset through the following files:

- `routes/auth.py` — Handles the forgot-password and reset-password routes.
- `templates/forgot_password.html` — Forgot-password form.
- `templates/reset_password.html` — Form for setting a new password.
- `templates/emails/password_reset.html` — HTML password-reset email template.

Password-reset emails are sent using the configured SMTP credentials. If email credentials are missing, email sending is mocked and the message is printed to the console.

Password-reset links expire after **one hour**.

---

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
