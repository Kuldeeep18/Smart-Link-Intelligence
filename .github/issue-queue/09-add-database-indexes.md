---
title: Add SQLite indexes for the visit, link, activity and DDoS queries on the hot path
labels: [wocs, level 2, enhancement, good first issue]
---
### Description
Apart from automatic indexes for `PRIMARY KEY`/`UNIQUE` columns, the schema has **no indexes**. `ensure_db()` (`database.py` lines `59-228`) and `ensure_admin_tables()` (`admin_panel.py` lines `112-231`) never run `CREATE INDEX`. Every query that filters `visits` by `link_id` therefore scans the whole table, and `visits` gets a new row on every click.

A single redirect to `/r/<code>` already runs several of these scans:
- `routes/links.py` lines `376-384`: `SELECT ts, ip_hash FROM visits WHERE link_id = ? ORDER BY ts DESC LIMIT 20`
- `utils.py` lines `114-121`: `COUNT(*) FROM visits WHERE link_id = ? AND session_id = ?`
- `utils.py` lines `227-235`: the same "last N visits" query in `evaluate_state()`
- `ddos_protection.py` lines `184-198`: two more `visits` counts by `link_id` for Elite Pro links

Other frequent queries have the same problem: links by `user_id` on the dashboard (`routes/main.py` lines `50-59`) and settings page (`routes/user.py` line `25`), `user_activity` by `user_id` / `timestamp` in the admin panel (`admin_panel.py` lines `364-370`, `515-520`, `1074-1081`), `ad_impressions` by `user_id` / `timestamp` (lines `523-526`, `951-959`), and `ddos_events` by `link_id` (`ddos_protection.py` lines `338-344`, `441-448`).

I ran `EXPLAIN QUERY PLAN` on the redirect query against the current schema. It reports `SCAN visits; USE TEMP B-TREE FOR ORDER BY`. With an index on `visits(link_id, ts)` it becomes `SEARCH visits USING INDEX ... (link_id=?)`.

This issue only adds indexes. Restructuring the analytics queries themselves is covered by #23.

### Relevant Files
- `database.py` (lines `59-228`)
- `admin_panel.py` (lines `112-231`)
- Query locations listed above

### Task
1. At the end of `ensure_db()`, add `CREATE INDEX IF NOT EXISTS` statements, at least:
   - `visits(link_id, ts)`
   - `visits(link_id, session_id)`
   - `links(user_id, created_at)`
   - `ddos_events(link_id, detected_at)`
   - `notification_dismissals(user_id, notification_id)`
2. In `ensure_admin_tables()`, add `user_activity(user_id, timestamp)`, `user_activity(timestamp)`, `ad_impressions(user_id)` and `ad_impressions(timestamp)`.
3. Name indexes consistently (`idx_<table>_<columns>`), and make sure startup still works on both a fresh database and the existing one.
4. In the PR description, paste the `EXPLAIN QUERY PLAN` output for the redirect queries above, before and after the change.

### Expected Outcome
- [ ] `EXPLAIN QUERY PLAN` for the queries above shows `SEARCH ... USING INDEX` instead of `SCAN visits` / `SCAN links`.
- [ ] Restarting the app twice causes no errors (indexes are created idempotently).
- [ ] No behaviour change in the dashboard, analytics, admin or DDoS pages.

### Difficulty
`level 2` (Moderate: small code change, but you need to read the queries, pick the right composite indexes and check the query plans)
