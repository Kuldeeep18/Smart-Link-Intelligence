---
title: Connect the unused /check-availability endpoint to the signup form
labels: [wocs, level 1, enhancement, good first issue]
---
### Description
`routes/auth.py` already has an AJAX endpoint, `POST /check-availability` (lines `132-165`), that reports whether a username or email is already taken. **No frontend code calls it.** In `static/js/auth.js`, the signup page only checks the *format* of the username and email (lines `125-135`).

So users only find out a name is taken after they submit the whole form. The server then re-renders `signup.html` with every field empty (`routes/auth.py` lines `49-58` and `78-81`), and they have to type everything again. The public documentation already promises this feature: `templates/documentation.html` (line `110`) says *"Real-time availability checking ensures uniqueness"*.

The endpoint also crashes on unexpected input. `data = request.get_json()` (line `135`) followed by `data.get(...)` raises `AttributeError` (a 500 error) when the body is JSON `null` or a list. `.strip()` on line `137` fails the same way when `value` isn't a string.

### Relevant Files
- `routes/auth.py` (lines `132-165`)
- `static/js/auth.js` (lines `42-173`, the signup section)
- `templates/signup.html` (lines `15-44`)
- `templates/documentation.html` (line `110`)

### Task
1. In `auth.js`, once the username or email passes the existing format check, send `{"type": "username" | "email", "value": ...}` to `/check-availability` with `fetch`. Debounce the call (about 400 ms) so it doesn't run on every keystroke.
2. Show the returned `message` in the field's existing `.invalid-feedback` / `.valid-feedback` element, and toggle the `is-invalid` / `is-valid` classes.
3. In the submit handler (lines `138-171`), block submission while a field is known to be taken. If the availability request itself fails (network error or 5xx), **don't** block submission, because the server checks again on submit.
4. Harden the endpoint: use `request.get_json(silent=True) or {}`, make sure `type` and `value` are strings, and return a 400 JSON response for bad input instead of crashing.

### Expected Outcome
- [ ] Typing a username or email that already exists shows "Username already taken" or "Email already registered" under the field, before the form is submitted.
- [ ] An available name shows the green "valid" state. A badly formatted value shows the existing format message, and no request is sent.
- [ ] `curl -X POST -H "Content-Type: application/json" -d "null" http://localhost:5000/check-availability` returns a 4xx JSON response, not a 500.
- [ ] Signup still works if `/check-availability` is unreachable.

### Difficulty
`level 1` (Beginner-friendly: a small JavaScript change that uses an existing backend endpoint, plus a two-line hardening fix)
