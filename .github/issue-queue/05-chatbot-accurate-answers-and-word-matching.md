---
title: Fix chatbot false matches and answers that contradict the real plans and features
labels: [wocs, level 1, bug, documentation, good first issue]
---
### Description
The support chatbot (`chatbot.py` + `intents.json`) has two problems that give users wrong answers.

**1. Substring matching causes false matches.** `get_response()` checks `pattern.lower() in message` (`chatbot.py` line `49`), so short patterns match *inside* other words. I ran these through the current matcher:

| Message | Matched intent | Why |
|---|---|---|
| "Which plan should I choose?" | `greeting` | "hi" inside "W**hi**ch" |
| "something unrelated xyz" | `greeting` | "hi" inside "somet**hi**ng" |
| "Is there a rapid click limit?" | `api` | "api" inside "r**api**d" |
| "My downloads are slow" | `monetization` | "ads" inside "downlo**ads**" |

Questions the bot should handle find nothing, for example "How do I delete my account?", "What happens when my link expires?", "How do I edit a link?" and "How do I generate a QR code?".

**2. Several answers contradict the code.**
- `faq_link_limits` (`intents.json` line `418`) says the free plan has *"Unlimited link creation"*. `config.py` (lines `33-58`) limits Free to **10 links that expire after 7 days**, Elite to **35**, and only Elite Pro is unlimited. `routes/links.py` (lines `61-67`) also blocks Free users from progression and password-protected links.
- `api` (line `207`) and `faq_integration_options` (line `463`) describe a REST API, webhooks and embeddable widgets. `custom_domains` (line `239`) and `elite_features` (line `268`) promise custom domains. `team_collaboration` (line `298`) describes team features. None of these exist in the codebase.
- `faq_data_retention` (line `433`) says retention is configurable in Settings and that IP addresses are hashed. The Preferences form is never saved (`routes/user.py` lines `63-75`), and raw IPs are stored (`routes/links.py` line `447`) and shown to link owners (lines `1209-1212`).
- `stats` (line `159`) and `uptime_reliability` (line `283`) claim "50,000+ users" and "10+ million links".
- Answers and the chat widget's FAQ button (`templates/partials/chat_widget.html` line `58`) use the plan name "LinkPro Elite", but the app calls the tiers "Elite User" and "Elite Pro User" (`config.py`).

`/chat` also crashes with a 500 if `message` isn't a string, for example `{"message": 123}`, because of `message.lower()` (`routes/main.py` lines `150-155`, `chatbot.py` line `40`).

### Relevant Files
- `chatbot.py` (lines `32-65`)
- `intents.json` (intents listed above)
- `config.py` (lines `33-58`)
- `routes/main.py` (lines `144-161`)
- `templates/partials/chat_widget.html` (lines `28-68`)

### Task
1. Match patterns on whole words, for example `re.search(r"\b" + re.escape(pattern) + r"\b", message)`. Ideally precompile the patterns in `load_intents()`.
2. Rewrite the inaccurate responses so they describe only what the app actually does, using the real tier names and limits from `config.py`. Remove claims about features that don't exist, or say clearly that they aren't available.
3. Add intents for deleting an account (Settings → Delete Account), link expiration, editing a link, QR codes (the "Show QR" button on the analytics page) and forgotten passwords (say it isn't available yet).
4. In `/chat`, use `request.get_json(silent=True) or {}`, reject non-string or empty messages with a 400, and cap the message length (for example 500 characters).

### Expected Outcome
- [ ] The four example messages in the table above no longer match `greeting`, `api` or `monetization`.
- [ ] Asking "how many links can I create on the free plan" returns an answer that matches `config.py`.
- [ ] No response mentions an API, webhooks, custom domains, team features, configurable data retention or made-up usage statistics.
- [ ] `POST /chat` with `{"message": 123}` returns 400 instead of 500.

### Difficulty
`level 1` (Beginner-friendly: mostly editing JSON content plus a one-line regex change in one function)
