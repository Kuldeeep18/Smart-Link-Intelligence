---
title: Fix bot detection that drops in-app browser clicks and labels Android WebView traffic as WhatsApp
labels: [wocs, level 2, bug]
---
### Description
`redirect_link()` decides whether a visitor is a link-preview bot with a plain substring check (`routes/links.py` lines `403-410`):

```python
bot_keywords = ['whatsapp', 'telegram', 'facebook', 'twitter', 'linkedin',
                'discord', 'skype', 'slack', 'bot', 'crawl', 'spider', 'preview']
is_bot = any(keyword in ua_lower for keyword in bot_keywords)
```

When a visitor is classified as a bot, the visit is **not recorded** (line `418`), and they get the `og_preview.html` page, which bounces them to the destination with a meta refresh (lines `469-511`, `templates/og_preview.html` lines `28-34`). That path returns before the ad logic (lines `513-529`), so these visitors also skip the interstitial ads. The check is too broad, and it contradicts the referrer logic just above it:

1. **Real people in in-app browsers count as bots.** LinkedIn's in-app browser adds `[LinkedInApp]` to its User-Agent, and X/Twitter's iOS in-app browser adds `Twitter for iPhone`. Both contain a keyword, so real clicks from those apps never show up in analytics. A bare `'bot'` substring also matches unrelated text, such as device model names that contain "bot".
2. **UA-based referrer detection can't work for most apps.** Lines `292-324` carefully detect WhatsApp, Twitter, LinkedIn and Telegram from the User-Agent. Those same User-Agents are then dropped as bots, so those referrer values are never saved.
3. **All Android WebView traffic is attributed to WhatsApp.** The WhatsApp branch matches `'wv)'` (line `295`), which every Android WebView includes. It runs *before* the Instagram and Facebook checks (lines `300-312`). So Instagram and Facebook in-app browsers on Android (both WebViews) are recorded as `WhatsApp`.
4. **The logic is duplicated.** `/p/<code>` has its own, different copy of both the referrer and bot checks (lines `650-658` and `709-722`), so the two routes classify the same visitor differently.

### Relevant Files
- `routes/links.py` (lines `274-372`, `403-418`, `469-511`, `642-679`, `709-722`)
- `templates/og_preview.html` (lines `28-34`)
- `utils.py` (new helpers)

### Task
1. Add `is_preview_bot(user_agent) -> bool` to `utils.py`. It should match a curated list of known link-preview crawlers and search bots (for example `facebookexternalhit`, `facebot`, `twitterbot`, `linkedinbot`, `slackbot`, `telegrambot`, `discordbot`, `whatsapp/`, `skypeuripreview`, `googlebot`, `bingbot`) plus a stricter generic rule. Don't use a bare `'bot'` / app-name substring.
2. Add `detect_social_referrer(user_agent) -> str | None` to `utils.py`. Check the specific app markers (Instagram, `FBAN`/`FBAV`/`FB_IAB`, `LinkedInApp`, `Twitter for`) **before** any generic fallback, and don't treat `wv)` alone as WhatsApp.
3. Use both helpers in `redirect_link()` and `password_protected()`, and delete the duplicated inline lists. Keep the URL-parameter and `Referer` header logic as it is.
4. Add unit tests (once #16's pytest setup exists) with a table of real User-Agent strings: preview crawlers (should be bots) and in-app browsers or normal browsers (should not be bots, with the expected referrer).

### Expected Outcome
- [ ] A click whose User-Agent contains `[LinkedInApp]` or `Twitter for iPhone` is recorded in `visits`, with referrer `LinkedIn` / `Twitter`, and goes through the normal ad flow.
- [ ] Requests from `facebookexternalhit/1.1`, `WhatsApp/2.x`, `Twitterbot`, `Slackbot` and `TelegramBot` still get the Open Graph preview and aren't recorded.
- [ ] An Instagram Android in-app User-Agent (one containing `; wv)` and `Instagram`) is recorded as `Instagram`, not `WhatsApp`.
- [ ] `/r/<code>` and `/p/<code>` share the same detection code.

### Difficulty
`level 2` (Moderate: refactoring duplicated logic into tested helpers and getting User-Agent edge cases right)
