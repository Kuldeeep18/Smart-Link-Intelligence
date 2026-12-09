---
title: Associate form labels with their inputs and add accessible names to icon-only buttons
labels: [wocs, level 1, enhancement, good first issue]
---
### Description
Several key forms and buttons can't be used with a screen reader. Clicking the visible label text also doesn't focus the field.

**Labels without `for`.** Most `<label class="form-label">` elements have no `for` attribute, so they aren't linked to their input, even when the input already has an `id`:
- `templates/login.html`: lines `16` and `31` (inputs `#username` line `19`, `#password` line `35`)
- `templates/signup.html`: lines `16`, `32`, `48` and `91`
- `templates/settings.html`: lines `34`, `40`, `54`, `61`, `90` and `99` (these inputs have no `id` yet)
- `templates/index.html`: lines `95`, `104`, `113`, `168`, `179`, `189`, `199`, `392`, `419`, `437` and `445`
- `templates/base.html`: line `179` (quick-create modal)

**Inputs labelled only by a placeholder.** These have no label at all: the link password field on `templates/password_protected.html` (lines `31-32`) and the chat input in `templates/partials/chat_widget.html` (line `72`).

**Icon-only buttons with no accessible name.** These have no text, `aria-label` or `title`, so screen readers announce just "button":
- Password visibility toggles: `templates/login.html` line `37`, `templates/signup.html` line `54`
- Navbar togglers: `templates/base.html` line `28`, `templates/landing.html` line `111`
- Chat send button: `templates/partials/chat_widget.html` line `73`
- Delete ad: `templates/create_ad.html` line `387`; admin ad toggle/delete: `templates/admin/user_detail.html` lines `192` and `195`
- Modal/alert close buttons (`btn-close`): `templates/base.html` line `174`, `templates/behavior_rules.html` lines `164` and `227`, `templates/security_profiles.html` lines `334` and `414`, `templates/settings.html` line `247`, `templates/admin/base.html` line `114`, `templates/admin/login.html` line `28`, `templates/landing.html` line `638`

`templates/analytics.html` (line `1187`) already does this right (`<button class="btn-close" ... aria-label="Close">`). Use it as the pattern.

### Relevant Files
- `templates/login.html` (lines `16-40`)
- `templates/signup.html` (lines `16-100`)
- `templates/settings.html` (lines `31-137`, `247`)
- `templates/index.html` (lines `95-200`, `392-450`)
- `templates/password_protected.html` (lines `29-37`)
- `templates/partials/chat_widget.html` (lines `70-76`)
- `templates/base.html` (lines `28`, `174-180`)
- Other files listed above

### Task
1. Add `for="<input id>"` to every label listed above. Where an input has no `id` (for example in `settings.html`), add a unique one.
2. Give the link-password input and the chat input a label. A visually hidden `<label class="visually-hidden">` (Bootstrap 5) or `aria-label` is fine.
3. Add a descriptive `aria-label` to every icon-only button (for example "Show password", "Toggle navigation", "Send message", "Delete ad", "Close"). For the password toggle, also update `aria-pressed` or the label text in `static/js/auth.js` when the state changes.
4. Make sure decorative icons inside buttons have `aria-hidden="true"`.

### Expected Outcome
- [ ] Clicking any label text listed above focuses its input.
- [ ] A browser accessibility check (Lighthouse or axe DevTools) on `/login`, `/signup`, `/settings`, `/dashboard` and `/p/<code>` reports no "form elements do not have associated labels" or "buttons do not have an accessible name" findings.
- [ ] No visual change to the pages.

### Difficulty
`level 1` (Beginner-friendly: HTML-only changes across templates, no backend knowledge needed)
