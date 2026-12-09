---
title: Allow only http/https destination URLs when creating or editing a link
labels: [wocs, level 2, security, bug]
---
### Description
When a link is created or edited, the destination URLs are saved exactly as typed:
- `create()` only checks that `primary_url` isn't empty (`routes/links.py` lines `69-72`). `returning_url` and `cta_url` aren't checked at all (lines `135-136`), and neither is `preview_image_url` (lines `118-119`).
- `update_link()` (the JSON endpoint behind the analytics page's edit modal, `static/js/analytics.js` lines `213-225`) does the same (`routes/links.py` lines `821-826`, `845-846`).
- The form's `type="url"` (`templates/index.html` line `98`) doesn't help: browsers accept `javascript:alert(1)` as a valid URL, and the JSON endpoint has no browser validation at all.

Unsafe schemes are later rendered somewhere a click or page load runs them:
- `templates/analytics.html` lines `408` and `522` render `href="{{ link.primary_url }}"` ("Visit Target URL"). Admins can open **any** link's analytics page (`routes/links.py` lines `883-884`), so a `javascript:` destination is a stored XSS against admins.
- `templates/og_preview.html` puts `target_url` into a meta refresh, `window.location.replace(...)` and an `<a href>` (lines `30`, `32` and `51`). This page is served to preview bots and to anyone who opens `/r/<code>?preview=1` (`routes/links.py` lines `469-511`).

Destinations without a scheme are broken too. `example.com/page` is passed to `redirect()` as a *relative* path, so visitors land on `/r/example.com/page` and get a 404.

This issue covers validating the *stored* destination. Open redirect and reflected XSS through the `/ads/<code>?target=` query parameter are tracked in #18.

### Relevant Files
- `routes/links.py` (lines `69-72`, `99-119`, `132-137`, `814-870`)
- `templates/analytics.html` (lines `408`, `522`)
- `templates/og_preview.html` (lines `28-34`, `51`)
- `templates/index.html` (lines `98`, `440`, `448`)
- `utils.py` (new helper)

### Task
1. Add a helper to `utils.py`, for example `normalize_destination_url(url) -> str | None`. It should strip whitespace, reject control characters, cap the length (for example 2048), require the scheme to be `http` or `https` with a non-empty host (`urllib.parse.urlparse`), and return `None` if the URL is invalid. Optionally, add `https://` to bare domains like `example.com`.
2. Use it in `create()` for `primary_url`, `returning_url`, `cta_url` and `preview_image_url`, and in `update_link()` for the three destination URLs. Return a clear flash message or JSON error (400) for invalid input.
3. Defence in depth: in `analytics.html`, only render the "Visit Target URL" `href` when the stored URL starts with `http://` or `https://`, so existing bad rows can't be clicked.
4. If tests exist (#16), add unit tests for the helper covering `javascript:`, `data:`, `JaVaScRiPt:`, leading whitespace, bare domains and valid URLs.

### Expected Outcome
- [ ] Creating a link with `javascript:alert(1)` (or `data:text/html,...`) as the primary, returning or CTA URL is rejected with a friendly error.
- [ ] `POST /update-link` with a `javascript:` URL returns 400 and doesn't change the link.
- [ ] A normal `https://` link still creates, redirects, and shows a working "Visit Target URL" item.
- [ ] Creating a link with `example.com` either redirects correctly (auto-prefixed) or is rejected, but never produces a broken relative redirect.

### Difficulty
`level 2` (Moderate: security-sensitive input validation across two routes and two templates, with edge cases to test)
