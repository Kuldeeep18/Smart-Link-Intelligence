---
title: Harden session security by rejecting the default FLASK_SECRET, setting cookie flags, and making debug mode opt-in
labels: [wocs, level 2, security]
---
### Description
Login state lives entirely in Flask's signed session cookie. A regular login stores `session["uid"] = <user id>` (`routes/auth.py` line `221`), and an admin login stores just a flag, `session["admin_uid"] = True` (`admin_panel.py` line `245`). That signature is the only thing protecting it, and the signing key has a public default:

- `config.py` line `62`: `"SECRET_KEY": os.environ.get("FLASK_SECRET", "dev-secret-change-me")`
- `.env.example` line `2` uses the **same** value, and `README.md` (step 4, line `82`) tells people to `cp .env.example .env`.

Anyone who follows the setup steps and deploys therefore signs sessions with a key that is printed in this repo. With that key, an attacker can forge a cookie such as `{"admin_uid": true}` for full admin access, or `{"uid": 1}` to log in as any user, using standard Flask session tools and no password. `README.md` line `97` and `CONTRIBUTING.md` line `67` describe the fallback as safe.

Related configuration problems:
- `app.py` line `118`: `appl.run(debug=True, port=5000, host="0.0.0.0")` always runs the Werkzeug debugger and reloader, listening on every network interface.
- `config.py` lines `61-66` set no `SESSION_COOKIE_SAMESITE` or `SESSION_COOKIE_SECURE`.
- `routes/auth.py` lines `228-232` change `current_app.permanent_session_lifetime` *during a request* when "Remember me" is ticked. That changes global app state for every user. The lifetime belongs in config (`config.py` line `8` already imports `timedelta` but never uses it).

The hardcoded admin password and API key fallback are handled separately in #19.

### Relevant Files
- `config.py` (lines `8`, `61-66`)
- `app.py` (lines `114-118`)
- `routes/auth.py` (lines `220-235`)
- `admin_panel.py` (lines `243-246`)
- `.env.example` (lines `1-2`)
- `README.md` (lines `81-100`), `CONTRIBUTING.md` (lines `63-67`)

### Task
1. Read a debug flag from the environment (for example `FLASK_DEBUG=1`) and a host (default `127.0.0.1`), and use them in `app.py` instead of the hardcoded `debug=True, host="0.0.0.0"`.
2. If `FLASK_SECRET` is missing or equals `dev-secret-change-me`:
   - outside debug mode, fail at startup (raise `RuntimeError`) with a message explaining how to generate a key: `python -c "import secrets; print(secrets.token_hex(32))"`;
   - in debug mode, keep working but print a clear warning.
3. Add `SESSION_COOKIE_HTTPONLY=True`, `SESSION_COOKIE_SAMESITE="Lax"`, `SESSION_COOKIE_SECURE` (from an env var, default off for local HTTP) and `PERMANENT_SESSION_LIFETIME=timedelta(days=30)` to `FLASK_CONFIG`. Remove the runtime change in `routes/auth.py` lines `231-232`.
4. Leave `FLASK_SECRET` empty in `.env.example`, with a comment on how to generate one. Add `FLASK_DEBUG` there, and update the README and CONTRIBUTING environment-variable docs to match.

### Expected Outcome
- [ ] `python app.py` with no `FLASK_SECRET` and no `FLASK_DEBUG` exits with a clear error instead of starting with a known key.
- [ ] With `FLASK_DEBUG=1`, the app starts for local development and prints a warning about the default secret.
- [ ] The server binds to `127.0.0.1` by default. The debugger is only enabled when `FLASK_DEBUG=1`.
- [ ] The `Set-Cookie` header for `smartlink_session` includes `HttpOnly` and `SameSite=Lax`, and includes `Secure` when the env var is set.
- [ ] "Remember me" still keeps the user logged in for 30 days, and `current_app` isn't changed at request time.

### Difficulty
`level 2` (Moderate: security-sensitive configuration changes across config, startup and docs that have to keep local development easy)
