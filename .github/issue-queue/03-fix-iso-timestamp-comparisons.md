---
title: Fix SQL time-window filters that compare ISO "T" timestamps with SQLite datetime() strings
labels: [wocs, level 1, bug, good first issue]
---
### Description
Visit timestamps are stored with Python's `isoformat()`, so they look like `2026-11-26T08:00:00.123456`, with a **`T`** between date and time (`routes/links.py` line `430`). SQLite's `datetime('now', ...)` returns `2026-11-26 12:00:00`, with a **space**. SQLite compares these columns as plain text. Because `'T'` sorts after `' '`, **any timestamp on the cutoff day counts as "after" the cutoff, whatever its time**.

**Analytics page: "Interested" visitors are over-counted.** The per-visitor breakdown on `/links/<code>` counts "recent" visits with:

```sql
SUM(CASE WHEN ts >= datetime('now', '-' || ? || ' hours') THEN 1 ELSE 0 END)
```

(`routes/links.py` line `985`). With the default 48-hour returning window, a visit from 60 hours ago still counts as recent, so in practice the window is anywhere from 48 to 72 hours. Visitors who should be "Curious" are shown as "Interested" (lines `997-1006`). I confirmed this in SQLite: `'2026-11-26T08:00:00.000000' >= '2026-11-26 12:00:00'` returns true, and `datetime('2026-11-26T08:00:00.000000') >= '2026-11-26 12:00:00'` returns false.

**Admin analytics: the opposite problem.** `/admin/analytics` passes `start_date.isoformat()` (with a `T`) as the lower bound (`admin_panel.py` lines `947-1001`). It compares that against columns filled by `DEFAULT (datetime('now'))` (with a space): `users.created_at` (`database.py` line `71`) and `ad_impressions.timestamp` (`admin_panel.py` line `141`). As a result, rows from the first day of the selected range are always left out.

The DDoS code already does this correctly by normalising with `datetime(ts)` (`ddos_protection.py` lines `189` and `197`).

### Relevant Files
- `routes/links.py` (lines `980-1006`)
- `admin_panel.py` (lines `947-1001`)
- `ddos_protection.py` (lines `184-198`): reference for the correct pattern
- `database.py` (line `71`) and `admin_panel.py` (line `141`): columns stored in space format

### Task
1. In `routes/links.py`, work out the cutoff in Python in the same format as stored visits, for example `(utcnow() - timedelta(hours=window)).isoformat()`, and compare `ts >= ?` against it. This keeps the comparison index-friendly. Wrapping both sides in `datetime()` also works.
2. In `admin_panel.py` `analytics()`, pass the lower bound in the columns' own format (`start_date.strftime("%Y-%m-%d %H:%M:%S")`) for `users` and `ad_impressions`. Keep the ISO format for `links.created_at`, which is stored with `isoformat()` (`routes/links.py` line `138`).
3. Search for other raw text comparisons between `ts` / `created_at` / `timestamp` and `datetime('now', ...)` and fix them the same way.

### Expected Outcome
- [ ] With a 48-hour window, a visitor whose only other visit was 60 hours ago counts as "Curious", not "Interested", on `/links/<code>`.
- [ ] `/admin/analytics?days=7` includes users and ad impressions from the first day of the range.
- [ ] No SQL in the codebase compares an ISO `T` timestamp column directly with `datetime('now', ...)`.

### Difficulty
`level 1` (Beginner-friendly: small, well-located SQL fixes that teach a common SQLite gotcha)
