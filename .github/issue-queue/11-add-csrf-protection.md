---
title: Add CSRF protection to all state-changing forms and AJAX endpoints
labels: [wocs, level 3, security]
---
### Description
No state-changing endpoint in the app checks a CSRF token. There's no Flask-WTF/`CSRFProtect` and no hand-rolled token anywhere in the code. On top of that, Flask doesn't set `SameSite` on the session cookie by default (`config.py` lines `61-66` don't configure it). Any website a logged-in user visits can submit forms to Smart Link Intelligence that run with the user's session. Some examples:

- `POST /settings/update` changes the account email **without asking for the current password** (`routes/user.py` lines `44-46`). Combined with a future password-reset flow, that's an account takeover.
- `POST /delete-link/<id>` (`routes/links.py` line `784`), `POST /update-link` (line `814`), `POST /upgrade/process` (`routes/user.py` line `182`), and the behaviour-rule and security-profile create/update/delete routes.
- All admin actions: `POST /admin/users/<id>/delete` (`admin_panel.py` line `536`), toggle premium (line `562`), ad create/toggle/delete (lines `650-806`), broadcast (line `871`), and maintenance mode (line `1284`).
- Logout is a plain `GET` link (`routes/auth.py` lines `240-245`, `admin_panel.py` lines `258-263`, `templates/base.html` line `131`, `templates/analytics.html` line `51`, `templates/admin/base.html` line `85`), so any `<img src="/logout">` logs the user out.

The protection has to cover two kinds of callers:
- **30 `method="POST"` forms in 19 templates**, for example `templates/settings.html`, `index.html`, `behavior_rules.html`, `security_profiles.html`, `create_ad.html`, `password_protected.html` and `admin/*.html`.
- **About 16 `fetch()` POST calls**: `static/js/analytics.js` (lines `31`, `213`), `static/js/chat.js` (lines `38`, `66`), `static/js/landing.js` (line `373`), `static/js/admin/admin_users.js` (lines `3`, `27`), `static/js/admin/admin_user_detail.js` (lines `14`, `58`, `80`, `101`), and inline scripts in `templates/admin/ads.html` (lines `194`, `215`) and `templates/admin/feedbacks.html` (lines `198`, `220`, `239`).

Several pages don't extend `base.html` and need their own token wiring: `landing.html`, `analytics.html`, `ads.html`, `admin/base.html` and `admin/login.html`.

### Relevant Files
- `app.py` (`create_app()`, lines `23-69`)
- `requirements.txt`
- `templates/base.html`, `templates/admin/base.html` and the standalone templates listed above
- All templates with POST forms (see `grep -rn 'method="POST"' templates`)
- `static/js/*.js`, `static/js/admin/*.js`
- `routes/auth.py` (lines `240-245`), `admin_panel.py` (lines `258-263`)

### Task
1. Add `Flask-WTF` to `requirements.txt` and call `CSRFProtect(app)` in `create_app()`. A small custom token implementation is fine too, if it's well tested.
2. Add `<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">` to every POST form.
3. Add `<meta name="csrf-token" content="{{ csrf_token() }}">` to `base.html`, `admin/base.html` and each standalone template. Add a tiny shared JS helper that sends the `X-CSRFToken` header on every `fetch` POST, and update all the calls listed above.
4. Turn user and admin logout into `POST` routes triggered by small forms or buttons. Update every logout link.
5. Register a handler for `CSRFError` that flashes "Your session expired, please try again" and redirects back, or returns JSON 400 for AJAX requests, instead of showing a bare 400 page.
6. Document in `CONTRIBUTING.md` that new forms and `fetch` POST calls must include the token.

### Expected Outcome
- [ ] A cross-site HTML form that POSTs to `/settings/update` or `/admin/users/<id>/delete` without a token is rejected, and nothing changes.
- [ ] Every existing form still works: signup, login, create link, settings, delete account, behaviour rules, security profiles, ads, notifications, link password, admin forms.
- [ ] Every AJAX action still works: delete/update link, chat, contact form, admin toggles and deletes, feedback actions.
- [ ] `GET /logout` and `GET /admin/logout` no longer log the user out. The navbar logout buttons do.
- [ ] Smoke tests (#16) are updated to send the token, or disable CSRF in the test config.

### Difficulty
`level 3` (Substantial: touches the app factory, about 20 templates and every AJAX caller in the frontend, and each flow needs regression testing)
