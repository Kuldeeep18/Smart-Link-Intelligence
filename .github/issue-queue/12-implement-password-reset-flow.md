---
title: Implement a "Forgot password" reset flow with signed, expiring email links
labels: [wocs, level 3, enhancement, security]
---
### Description
Users who forget their password are locked out for good. The login page links to "Forgot password?", but the link goes nowhere (`templates/login.html` line `57`: `<a href="#" ...>`). There's no reset route anywhere in `routes/`. Meanwhile the UI promises recovery: the signup email field says *"We'll use this for account recovery and notifications"* (`templates/signup.html` line `36`), and Settings says the email is *"Used for notifications and account recovery"* (`templates/settings.html` line `43`).

Everything needed is already in the project:
- `send_email()` in `utils.py` (lines `56-90`) sends HTML email over SMTP, or prints it to the console when `EMAIL_USER`/`EMAIL_PASS` aren't set.
- `itsdangerous` is already a dependency (`requirements.txt` line `2`). Its `URLSafeTimedSerializer` makes signed, expiring tokens without a new database table.
- `templates/emails/welcome.html` can serve as the layout for a reset email.
- Signup already defines the password rules (`routes/auth.py` lines `61-71`). #12 moves them into a reusable helper.

The console mock prints only the first 100 characters of the email (`utils.py` line `65`), so in local development the reset link would be cut off. That needs handling too.

### Relevant Files
- `routes/auth.py` (lines `168-245`)
- `templates/login.html` (line `57`)
- `utils.py` (lines `56-90`)
- `templates/emails/welcome.html`
- `config.py` (`SECRET_KEY`, lines `61-66`)
- `requirements.txt` (line `2`)

### Task
1. Add `GET/POST /forgot-password` to `routes/auth.py` and a `templates/forgot_password.html` page that extends `base.html`. On submit, look up the user by email and, if one exists, email a reset link. **Always** show the same message ("If an account exists for that email, we've sent a reset link") so the form can't be used to find out which emails are registered.
2. Generate the token with `URLSafeTimedSerializer(app.secret_key, salt="password-reset")`. Include the user id and a fragment of the current `password_hash`, so a token stops working once the password changes. Set it to expire after a short time (for example 1 hour) using `max_age`.
3. Add `GET/POST /reset-password/<token>` and `templates/reset_password.html`. Validate the token, apply the same password-strength rules as signup (reuse the helper from #12 if it has landed), save the new hash, flash a success message and redirect to login. Expired or invalid tokens should show a friendly error with a link to request a new one.
4. Add `templates/emails/password_reset.html`. In mock mode, print the full reset URL to the console so the flow can be tested locally.
5. Point the "Forgot password?" link on `login.html` to the new route. Log `password_reset_requested` / `password_reset_completed` with `track_user_activity()`.
6. Add tests (with #16's setup): request a reset, extract the token, reset the password, log in with the new password, and confirm that reusing the same token fails.

### Expected Outcome
- [ ] "Forgot password?" on `/login` opens a working form.
- [ ] Submitting a registered email sends (or, locally, prints) a link that lets the user set a new password. Submitting an unknown email shows the same message.
- [ ] A reset link stops working after it has been used once and after it expires.
- [ ] The new password must meet the signup strength rules, and the user can log in with it afterwards.
- [ ] No new database table is needed, and no secrets or tokens are written to logs outside development mock mode.

### Difficulty
`level 3` (Substantial: a complete, security-sensitive feature with new routes, templates, email, token handling and tests)
