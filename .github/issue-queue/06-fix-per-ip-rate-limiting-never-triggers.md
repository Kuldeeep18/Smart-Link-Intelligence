---
title: Fix per-IP rate limiting that never triggers because DDoSProtection is re-created on every request
labels: [wocs, level 2, bug, security]
---
### Description
For Elite Pro links, `redirect_link()` is supposed to block a visitor who sends too many requests: more than `requests_per_ip_per_minute`, more than `requests_per_ip_per_hour`, or a burst above `burst_threshold`. **This check can never fire.**

`DDoSProtection.check_rate_limit()` counts requests in an in-memory dict, `self.request_cache` (`ddos_protection.py` lines `51`, `125-152`). That dict lives on the instance. But `routes/links.py` builds a **new** instance on every request (line `208`: `ddos_protection = DDoSProtection("smart_links.db")`). Each request therefore starts with an empty cache, finds 0 recent requests, adds itself, and is allowed. The "Rate Limited" and "Blocked" responses (`routes/links.py` lines `244-255`) and the `rate_limit` / `hourly_rate_limit` / `burst_attack` events in `ddos_events` are unreachable.

`app.py` (line `43`) creates a `DDoSProtection` instance in `create_app()` but never stores or uses it. `ddos_protection.py` (line `52`) defines `self.blocked_ips`, which is never used either.

The link-level checks (`detect_ddos_attack()` and `is_link_protected()`) query the database, so they still work. Only the per-IP limits are broken.

### Relevant Files
- `ddos_protection.py` (lines `36-154`, `277-286`)
- `routes/links.py` (lines `207-255`, `387-388`)
- `app.py` (line `43`)

### Task
1. Create **one** shared `DDoSProtection` instance per process. For example, store it in `app.extensions["ddos"]` inside `create_app()` (replacing the unused variable on `app.py` line `43`) and use it via `current_app.extensions["ddos"]` in `routes/links.py`. A module-level singleton is also fine.
2. Protect `request_cache` with a `threading.Lock`, because the Flask dev server handles requests in threads.
3. Take the database path from `config.DATABASE` instead of the relative `"smart_links.db"` string (this lines up with #15).
4. Remove the unused `blocked_ips` attribute.
5. Add a short docstring noting that in-memory counters are per process (each gunicorn worker counts separately). Alternatively, count recent requests per `ip_hash` from the database so the limit holds across workers.
6. Don't change the load-test bypass logic (lines `97-114`). Hardening that is covered by #24.

### Expected Outcome
- [ ] For a link owned by an Elite Pro user (upgrade via `/upgrade` → Elite Pro), once one IP has made more than 60 requests to `/r/<code>` within a minute, the next request shows the "Rate Limited" page. To test, send requests about 0.5 s apart, so they aren't flagged by the separate rapid-click/suspicious check, with a browser-like User-Agent such as `curl -A "Mozilla/5.0" ...`, because `curl/` is currently whitelisted.
- [ ] A `rate_limit` row appears in `ddos_events` for that link.
- [ ] Normal browsing of the same link (a few requests per minute) is still allowed.
- [ ] Links owned by Free and Elite users behave exactly as before.

### Difficulty
`level 2` (Moderate: you need to understand Flask's app context and object lifecycles, and verify the fix with a scripted request loop)
