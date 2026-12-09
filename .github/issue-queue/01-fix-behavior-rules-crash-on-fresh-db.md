---
title: Fix 500 error on the Behavior Rules page for new users on a fresh database
labels: [wocs, level 1, bug, good first issue]
---
### Description
The first time a user opens `/behavior-rules`, `behavior_rules()` in `routes/user.py` creates a "Default Rule" for them (lines `225-240`). That INSERT (lines `227-236`) writes to three columns: `rapid_click_limit`, `health_kill_switch` and `detection_window_minutes`.

Those columns aren't in the `behavior_rules` table that `ensure_db()` creates (`database.py` lines `132-150`), and no `ensure_column()` call adds them later (lines `191-197`). They're really **security profile** settings. `ddos_protection.py` reads them from `security_profiles` (lines `76-86`), and nothing reads them from `behavior_rules`.

So on a database built by `ensure_db()` (any fresh clone), the INSERT fails and the page returns a 500:

```
sqlite3.OperationalError: table behavior_rules has no column named rapid_click_limit
```

I checked this by running the same INSERT against the exact `CREATE TABLE behavior_rules` from `ensure_db()`. It only works today because the committed `smart_links.db` happens to have the extra columns. Because the default rule is never created, the user hits the same error on every visit.

**Steps to reproduce**
1. Temporarily move `smart_links.db` out of the project folder (or, once #15 lands, point `SMARTLINK_DB` at a new file) and run `python app.py`.
2. Sign up. You are logged in automatically.
3. Open `/behavior-rules`. You get a 500 Internal Server Error.

### Relevant Files
- `routes/user.py` (lines `211-245`)
- `database.py` (lines `132-150`, `191-197`)
- `utils.py` (lines `93-108`): `classify_behavior()` only reads `returning_window_hours`, `interested_threshold` and `engaged_threshold`
- `ddos_protection.py` (lines `64-86`): where the three settings are actually used, from `security_profiles`

### Task
1. In `routes/user.py`, remove `rapid_click_limit`, `health_kill_switch` and `detection_window_minutes` from the default-rule INSERT, and remove their values (`0.3, 5, 5`) from the parameter list. Make sure the number of `?` placeholders still matches the number of values.
2. Don't add these columns to `behavior_rules`. They belong to security profiles, and #11 adds the `security_profiles` table to `ensure_db()`.
3. Check that `create_behavior_rule()` (lines `270-277`) and `update_behavior_rule()` (lines `317-324`) only use columns that `ensure_db()` creates.

### Expected Outcome
- [ ] On a fresh database, a newly registered user can open `/behavior-rules` without errors and sees "Default Rule".
- [ ] Opening the page again doesn't create a second default rule.
- [ ] The page still works with the existing committed `smart_links.db`.

### Difficulty
`level 1` (Beginner-friendly: a small change to one SQL statement in one file, with clear steps to reproduce)
