# Local Setup

This guide takes a fresh clone from zero to a running local app on Linux,
macOS, or Windows. It also explains database initialization and the default
admin account.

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
missing tables and columns and inserts the default admin account when
`admin_users` is empty.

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

## 7. Initialize or log in to the admin account

On a fresh database, startup creates an admin account with:

- Username: `admin`
- Password: `admin123`

Open <http://localhost:5000/admin/login>, enter `admin123`, and sign in.

The password is a development fallback hardcoded in `admin_panel.py`. It is
not read from `ADMIN_PASSWORD`, and the app does not currently provide a
command to change it. Use this account only for local development.

If `admin_users` already contains a row, startup does not replace it. A
bundled or existing `smart_links.db` may already have an admin row. To start
from a clean admin account, point `SMARTLINK_DB` at a new database file as
described above and restart the app.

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

Rate-limit counters are stored in each worker process. With multiple workers,
each process has its own counters.

### Names that are not environment variables in this app

The following names may appear in other Flask examples, but this repository
does not read them:

| Name | Actual behavior |
|---|---|
| `SECRET_KEY` | Not read. Use `FLASK_SECRET`; the fallback is `dev-secret-change-me`. |
| `DATABASE_URL` | Not read. Use `SMARTLINK_DB`; the default is `<repo>/smart_links.db`. |
| `ADMIN_PASSWORD` | Not read. The local development admin password is hardcoded as `admin123`. |
| `MAX_CLICKS` | Not read. A link's click cap is stored in the `links.max_clicks` database column and configured per link. |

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

For a fresh database, use username `admin` and password `admin123`. If the
database already contains an admin row, the startup initializer does not
replace its password. Point `SMARTLINK_DB` at a new database file to create a
fresh local admin account.
