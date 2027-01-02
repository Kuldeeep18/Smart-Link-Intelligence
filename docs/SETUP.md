# Local Setup

This guide takes a fresh clone from zero to a running local app on Linux,
macOS, or Windows. It also explains database initialization and admin account
setup.

## Prerequisites

- Git
- Python 3.9 or newer
- `pip` (included with standard Python installations)

Check the tools before continuing:

```bash
git --version
python3 --version
```

On Windows, use `py --version` instead of `python3 --version`.

## 1. Clone the repository

```bash
git clone https://github.com/Kuldeeep18/Smart-Link-Intelligence.git
cd Smart-Link-Intelligence
```

If you are working from a fork, clone your fork URL instead.

## 2. Create and activate a virtual environment

### Linux and macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Windows PowerShell

```powershell
py -3 -m venv .venv
.venv\Scripts\Activate.ps1
```

If PowerShell blocks the activation script, either open Command Prompt and
use the CMD instructions below, or allow scripts for the current PowerShell
process:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.venv\Scripts\Activate.ps1
```

### Windows Command Prompt

```bat
py -3 -m venv .venv
.venv\Scripts\activate.bat
```

The prompt should now show `(.venv)`.

## 3. Install dependencies

Linux and macOS:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Windows:

```bat
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
```

## 4. Create the local environment file

Linux and macOS:

```bash
cp .env.example .env
```

Windows PowerShell or Command Prompt:

```bat
copy .env.example .env
```

The app loads `.env` from the repository root. The example file contains safe
development defaults. For a local setup, the only value that should normally
be changed is `FLASK_SECRET`.

Generate a random value:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

On Windows, use `py -c "import secrets; print(secrets.token_hex(32))"`.
Copy the output into `.env`:

```dotenv
FLASK_SECRET=<the-generated-value>
```

Do not commit `.env`.

## 5. Initialize the database

There is no separate migration command in this repository. The application
calls `ensure_db()` and `ensure_admin_tables()` during startup, which creates
missing tables and columns, and seeds an admin row only when admin credentials
are explicitly configured (see section 7).

To initialize the database before starting the server, run:

```bash
python -c "from app import appl; print('Database initialized')"
```

On Windows, use `py -c "from app import appl; print('Database initialized')"`.
This import creates the app and runs the same initialization as server
startup.

The default database is `smart_links.db` in the repository root. A clone may
already contain a populated database. To use a separate empty database for
development, set `SMARTLINK_DB` in `.env` to an absolute path, for example:

```dotenv
SMARTLINK_DB=/home/you/dev/smart-links.db
```

On Windows, use a forward-slash absolute path:

```dotenv
SMARTLINK_DB=C:/Users/you/dev/smart-links.db
```

The directory containing the database file must already exist.

## 6. Start the app

Linux and macOS:

```bash
python app.py
```

Windows:

```bat
py app.py
```

Open <http://localhost:5000>. The server listens on all interfaces and uses
port `5000`.

## 7. Configure and log in to the admin account

There is no hardcoded default admin password. `admin_panel.py` reads
`ADMIN_PASSWORD` or `ADMIN_PASSWORD_HASH` from `.env` (or the process
environment) and seeds **zero** admin accounts when neither is set.

Set one of these in `.env` before starting the app:

```dotenv
# Option A: plaintext password (hashed on startup when seeding admin_users)
ADMIN_PASSWORD=change-me-to-a-strong-password

# Option B: a pre-generated Werkzeug password hash (takes precedence over ADMIN_PASSWORD)
# ADMIN_PASSWORD_HASH=scrypt:32768:8:1$...
```

`ADMIN_PASSWORD_HASH` wins if both are set. When `admin_users` is empty and
one of the two is configured, startup inserts an admin row with username
`admin` and the hashed password. If `admin_users` already contains a row,
startup does not replace it; to start from a clean admin account, point
`SMARTLINK_DB` at a new database file as described above and restart the app.

Open <http://localhost:5000/admin/login>, enter the password you configured,
and sign in. If neither variable is set, the login page shows
"Admin authentication is not configured. Set ADMIN_PASSWORD or
ADMIN_PASSWORD_HASH." Use a strong, unique password in any shared or deployed
environment.

## Environment variables

The app loads variables from `.env` in the repository root. Boolean values
are enabled by `1`, `true`, `yes`, or `on` (case-insensitive). Any other
value is disabled.

### Core application variables

| Variable | Default | Description |
|---|---|---|
| `FLASK_SECRET` | `dev-secret-change-me` | Signs Flask session cookies. Replace it for any shared or deployed environment. |
| `REQUIRE_FLASK_SECRET` | `0` | Set to `1` to refuse startup if `FLASK_SECRET` is unset or still the public development value. |
| `FLASK_SECRET_STRICT` | `0` | Alias for `REQUIRE_FLASK_SECRET`. |
| `SESSION_COOKIE_SECURE` | `0` | Set to `1` only when the app is served over HTTPS. |
| `FLASK_DEBUG` | `0` | Suppresses the public-secret warning in debug runs; `python app.py` already runs in debug mode. |
| `SMARTLINK_DB` | `<repo>/smart_links.db` | Absolute or relative path to the SQLite database file. |
| `TRUST_PROXY_HEADERS` | `0` | Trust `X-Forwarded-For` and `X-Real-IP`. Enable only behind a trusted reverse proxy. |
| `PROXY_HOP_COUNT` | `1` | Number of trusted proxy hops when proxy header trust is enabled. Values below `1` are treated as `1`. |

### Email variables

| Variable | Default | Description |
|---|---|---|
| `EMAIL_USER` | unset | SMTP login and sender address. |
| `EMAIL_PASS` | unset | SMTP password or app password. |
| `SMTP_HOST` | `smtp.gmail.com` | SMTP server hostname. |
| `SMTP_PORT` | `587` | SMTP server port. |
| `SMTP_TIMEOUT` | `10` | SMTP socket timeout in seconds. |

If `EMAIL_USER` or `EMAIL_PASS` is unset, email delivery runs in mock mode:
the app returns success without sending a message.

### Geolocation and cache variables

| Variable | Default | Description |
|---|---|---|
| `IP2LOCATION_API_KEY` | Built-in fallback key | Optional IP2Location API key. Set your own key for a real deployment. |
| `GEO_CACHE_MAX_KEYS` | `2048` | Maximum entries in the geolocation cache. |
| `GEO_CACHE_TTL_SECONDS` | `3600` | Geolocation cache lifetime in seconds. |
| `ISP_CACHE_MAX_KEYS` | `2048` | Maximum entries in the ISP cache. |
| `ISP_CACHE_TTL_SECONDS` | `3600` | ISP cache lifetime in seconds. |
| `PUBLIC_IP_CACHE_TTL_SECONDS` | `300` | Public-IP cache lifetime in seconds. |

### Rate-limit variables

| Variable | Default | Description |
|---|---|---|
| `AUTH_RATE_LIMIT_ENABLED` | `1` | Set to `0` to disable auth and contact rate limits. |
| `AUTH_RATE_LIMIT_BYPASS` | `0` | Set to `1` to bypass auth and contact rate limits. |
| `AUTH_RATE_LIMIT_MAX_KEYS` | `10000` | Maximum in-memory sliding-window buckets per worker process. |
| `DDOS_REQUEST_CACHE_MAX_KEYS` | `10000` | Maximum entries in the DDoS request cache. |

Each auth action can override its request limit and time window:

```dotenv
AUTH_LIMIT_<ACTION>_MAX=5
AUTH_LIMIT_<ACTION>_WINDOW=300
```

Replace `<ACTION>` with `LOGIN`, `ADMIN_LOGIN`, `SIGNUP`,
`FORGOT_PASSWORD`, `RESET_PASSWORD`, `CONTACT`, or `LINK_PASSWORD`.
The defaults are `5` requests per `60` seconds for `LOGIN`, and `5` requests
per `300` seconds for every other action.

Rate-limit counters for auth and DDoS protection use a shared store selected
by `RATE_LIMIT_BACKEND` (see below), so they are shared across workers with
the `sqlite` or `redis` backend. API-key rate-limit counters remain per-process
in memory.

### Shared rate-limit storage variables

`AuthRateLimiter` and `DDoSProtection` share one backend so multiple workers
enforce the same limits:

| Variable | Default | Description |
|---|---|---|
| `RATE_LIMIT_BACKEND` | `sqlite` | Shared store for auth/DDoS limits: `sqlite` (WAL table in `SMARTLINK_DB`, shared across workers), `redis` (atomic Lua-backed sorted sets; needs `pip install redis`), or `memory` (bounded per-process LRU cache, for isolated tests). |
| `RATE_LIMIT_STORAGE_URL` | unset | Redis URL used when `RATE_LIMIT_BACKEND=redis`. Takes precedence over `REDIS_URL`. |
| `REDIS_URL` | unset | Fallback Redis URL when `RATE_LIMIT_STORAGE_URL` is unset. |

With `RATE_LIMIT_BACKEND=redis`, either `RATE_LIMIT_STORAGE_URL` or `REDIS_URL`
must be set, for example `redis://localhost:6379/0`.

### API key rate-limit variables

Authenticated API requests are limited per API key with an in-memory sliding
window (default `60` requests per `60` seconds). These counters are per
worker process:

| Variable | Default | Description |
|---|---|---|
| `API_RATE_LIMIT_ENABLED` | `1` | Set to `0` to disable API-key rate limiting. |
| `API_RATE_LIMIT_BYPASS` | `0` | Set to `1` to bypass API-key rate limiting. |
| `API_RATE_LIMIT_MAX` | `60` | Maximum requests allowed per API key in the window. |
| `API_RATE_LIMIT_WINDOW` | `60` | Window length in seconds. |
| `API_RATE_LIMIT_MAX_KEYS` | `10000` | Maximum in-memory sliding-window buckets per worker process (minimum `10`). |

### Destination URL safety (SSRF) variables

| Variable | Default | Description |
|---|---|---|
| `ALLOW_PRIVATE_LINK_TARGETS` | `0` | Set to `1` only in local development/testing to permit loopback/private destination URLs. |
| `BLOCKED_DESTINATION_DOMAINS` | unset | Comma-separated domains blocked as link destinations (matches exact domain and subdomains). |

### Names that are not environment variables in this app

The following names may appear in other Flask examples, but this repository
does not read them:

| Name | Actual behavior |
|---|---|
| `SECRET_KEY` | Not read. Use `FLASK_SECRET`; the fallback is `dev-secret-change-me`. |
| `DATABASE_URL` | Not read. Use `SMARTLINK_DB`; the default is `<repo>/smart_links.db`. |
| `MAX_CLICKS` | Not read. A link's click cap is stored in the `links.max_clicks` database column and configured per link. |

### Flask CLI maintenance commands

Run these from the repository root with the virtual environment active, using
`FLASK_APP=app` (or `python -m flask` / `py -m flask`):

```bash
# Delete visits older than each owner's retention preference
python -m flask prune-visits
python -m flask prune-visits --user-id 12

# Probe destination URLs with SSRF safeguards and update link health status
python -m flask check-links
python -m flask check-links --user-id 12 --link-id 34 --timeout 5.0
```

`--user-id` and `--link-id` accept positive integers and fail with an error if
the user or link does not exist. `--timeout` accepts values from `0.5` to
`30.0` seconds and defaults to `5.0`. On Windows, use `py -m flask` instead of
`python -m flask`.

## Troubleshooting

### `python` or `py` is not found

- Linux/macOS: install Python 3.9+ and use `python3`.
- Windows: install Python from python.org and enable the Python launcher,
  then use `py`.

### The virtual environment is not active

Run the activation command from the platform-specific section above. The
activation command must be run in the repository directory.

### `ModuleNotFoundError`

Confirm `(.venv)` is visible, then reinstall dependencies:

```bash
python -m pip install -r requirements.txt
```

On Windows, use `py -m pip`.

### Database errors

Confirm `SMARTLINK_DB` points to a writable file. If you intentionally want a
fresh database, set `SMARTLINK_DB` to a new absolute path and restart the app.
Do not delete `smart_links.db` unless you have backed up any local data.

### Admin login fails

Set `ADMIN_PASSWORD` or `ADMIN_PASSWORD_HASH` in `.env` and restart the app.
Startup seeds an `admin` user only when `admin_users` is empty and one of
those variables is configured; if the database already contains an admin row,
its password is not replaced. Check that the password you enter matches the
configured value, and point `SMARTLINK_DB` at a new database file if you need
to reseed the admin account from scratch.
