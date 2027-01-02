"""
Smart Link Intelligence - Link Management Routes
Link creation, redirection, password protection, and deletion
"""

import os
import re
import sqlite3
import csv
import hashlib
import html
import hmac
import io
import secrets
import time
import unicodedata
from urllib.parse import urlparse
from datetime import date, datetime, timedelta, timezone
from collections import Counter
from flask import Blueprint, current_app, render_template, request, redirect, url_for, flash, session, abort, g, Response, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.exceptions import BadRequest, HTTPException
from werkzeug.utils import secure_filename
from decorators import login_required, login_or_admin_required
from database import get_db, query_db, execute_db, get_user_preferences, visit_retention_clause
from config import ADMIN_SESSION_KEY, DATABASE, MEMBERSHIP_TIERS, RETURNING_WINDOW_HOURS, MULTI_CLICK_THRESHOLD, UPLOAD_FOLDER, ALLOWED_EXTENSIONS
ALLOWED_BEHAVIOR_RULES = frozenset({"standard", "progression", "password_protected"})
from utils import (
    generate_code, utcnow, parse_visit_timestamp, get_link_password_hash, ensure_session,
    get_client_ip, hash_value, detect_region, detect_device,
    get_detailed_location, parse_browser, parse_os, get_isp_info,
    classify_behavior, detect_suspicious, decide_target, evaluate_state,
    evaluate_state_with_reason,
    trust_score, attention_decay, country_to_continent, normalize_isp,
    sanitize_csv_cell, escape_like_pattern, get_effective_tier,
    is_valid_http_url as _is_valid_http_url,
    normalize_destination_url, validate_destination_url, get_request_app_hosts, check_link_health_by_id,
)

links_bp = Blueprint('links', __name__)

PREVIEW_TITLE_MAX_LENGTH = 200
PREVIEW_DESCRIPTION_MAX_LENGTH = 1000

CAPTCHA_TTL_SECONDS = 300          # 5 minutes
CAPTCHA_VERIFIED_TTL_SECONDS = 600 # 10 minutes
CAPTCHA_MAX_ATTEMPTS = 5
CAPTCHA_COOLDOWN_SECONDS = 300     # 5 minutes


def _get_captcha_store(key):
    store = session.get(key)
    if not isinstance(store, dict):
        store = {}
    return store


def _get_captcha_cooldown_remaining(link_id, now=None):
    now = now if now is not None else time.time()
    store = _get_captcha_store("ddos_captcha")
    entry = store.get(str(link_id))
    if not isinstance(entry, dict):
        return 0
    cooldown_until = entry.get("cooldown_until", 0)
    if cooldown_until and cooldown_until > now:
        return int(cooldown_until - now) + 1
    return 0


def _generate_captcha_challenge(link_id, force_refresh=False):
    """Create or reuse a server-side math CAPTCHA bound to link_id."""
    now = time.time()
    store = _get_captcha_store("ddos_captcha")
    key = str(link_id)
    existing = store.get(key)

    if isinstance(existing, dict):
        cooldown_until = existing.get("cooldown_until", 0)
        if cooldown_until and cooldown_until > now:
            return None, int(cooldown_until - now) + 1

        if (
            not force_refresh
            and existing.get("question")
            and existing.get("answer") is not None
            and existing.get("expires_at", 0) > now
        ):
            return existing["question"], 0

    # Generate arithmetic operands with Python's secrets module
    left = secrets.randbelow(12) + 1
    right = secrets.randbelow(12) + 1
    op = secrets.choice(["+", "-"])
    if op == "-" and right > left:
        left, right = right, left
    answer = str(left + right if op == "+" else left - right)
    question = f"What is {left} {op} {right}?"

    # Preserve attempt count across refreshes so users cannot reset attempts infinitely
    attempts = existing.get("attempts", 0) if isinstance(existing, dict) and existing.get("expires_at", 0) > now else 0

    store[key] = {
        "link_id": int(link_id),
        "question": question,
        "answer": answer,
        "expires_at": now + CAPTCHA_TTL_SECONDS,
        "attempts": attempts,
        "cooldown_until": 0,
    }
    session["ddos_captcha"] = store
    session.modified = True
    return question, 0


def _is_captcha_verified(link_id):
    now = time.time()
    verified_store = _get_captcha_store("ddos_captcha_verified")
    entry = verified_store.get(str(link_id))
    if not isinstance(entry, dict):
        return False
    if entry.get("link_id") != int(link_id):
        return False
    expires_at = entry.get("expires_at", 0)
    if expires_at > now:
        return True
    verified_store.pop(str(link_id), None)
    session["ddos_captcha_verified"] = verified_store
    session.modified = True
    return False


def _set_captcha_verified(link_id):
    now = time.time()
    verified_store = _get_captcha_store("ddos_captcha_verified")
    verified_store[str(link_id)] = {
        "link_id": int(link_id),
        "expires_at": now + CAPTCHA_VERIFIED_TTL_SECONDS,
    }
    session["ddos_captcha_verified"] = verified_store
    session.modified = True


def _clear_captcha_challenge(link_id):
    store = _get_captcha_store("ddos_captcha")
    if str(link_id) in store:
        store.pop(str(link_id), None)
        session["ddos_captcha"] = store
        session.modified = True

_PREVIEW_BOT_RE = re.compile(
    r"(?:"
    r"facebookexternalhit|facebot|twitterbot|linkedinbot|telegrambot|"
    r"discordbot|slackbot|skypeuripreview|whatsapp/\d|pinterestbot|redditbot|"
    r"applebot|googlebot|bingbot|yandexbot|duckduckbot|baiduspider|"
    r"embedly|vkshare|w3c_validator|link\s*preview|"
    r"\b(?:bot|crawler|spider|slurp)\b"
    r")",
    re.IGNORECASE,
)


def is_preview_bot(user_agent: str) -> bool:
    """Return True for link-preview/crawler bots, without catching in-app browsers."""
    if not user_agent:
        return False
    return bool(_PREVIEW_BOT_RE.search(user_agent))


def detect_ua_referrer(user_agent: str) -> str:
    """Detect social app referrer from User-Agent without misclassifying Android WebView."""
    ua_lower = (user_agent or "").lower()
    if "instagram" in ua_lower:
        return "Instagram"
    if any(
        x in ua_lower
        for x in ("fban", "fbav", "fb_iab", "fbios", "messenger", "fb4a")
    ):
        return "Facebook"
    if any(x in ua_lower for x in ("whatsapp", "wa/")):
        return "WhatsApp"
    if any(x in ua_lower for x in ("twitter", "twitterbot")):
        return "Twitter"
    if "linkedin" in ua_lower:
        return "LinkedIn"
    if "telegram" in ua_lower:
        return "Telegram"
    return ""


def _resolve_referrer(user_agent: str) -> str:
    """Resolve visit referrer from URL params, social app User-Agent, or HTTP Referer."""
    # 1. Check URL parameters first (robust for mobile apps/PDFs)
    referrer = (
        request.args.get("ref")
        or request.args.get("source")
        or request.args.get("utm_source")
    )

    # 2. Check User-Agent for social media apps (they often strip HTTP Referer)
    if not referrer:
        referrer = detect_ua_referrer(user_agent)

    # 3. Fallback to HTTP Referer header (normalize external domains, filter internal)
    if not referrer:
        http_referrer = request.headers.get("Referer", "")
        if http_referrer:
            try:
                ref_domain = urlparse(http_referrer).netloc.lower()
                current_domain = urlparse(request.host_url).netloc.lower()
                if ref_domain and ref_domain != current_domain:
                    if any(x in ref_domain for x in ("whatsapp.com", "wa.me", "chat.whatsapp.com")):
                        referrer = "WhatsApp"
                    elif any(x in ref_domain for x in ("facebook.com", "fb.com", "messenger.com", "fb.me", "m.facebook.com", "l.facebook.com", "lm.facebook.com")):
                        referrer = "Facebook"
                    elif any(x in ref_domain for x in ("instagram.com", "l.instagram.com")):
                        referrer = "Instagram"
                    elif any(x in ref_domain for x in ("t.co", "twitter.com", "x.com", "mobile.twitter.com")):
                        referrer = "Twitter"
                    elif any(x in ref_domain for x in ("linkedin.com", "lnkd.in")):
                        referrer = "LinkedIn"
                    elif any(x in ref_domain for x in ("youtube.com", "youtu.be", "m.youtube.com")):
                        referrer = "YouTube"
                    elif any(x in ref_domain for x in ("t.me", "telegram.me", "telegram.org")):
                        referrer = "Telegram"
                    elif any(x in ref_domain for x in ("google.com", "google.", "www.google.")):
                        referrer = "Google"
                    elif "mail.google.com" in ref_domain:
                        referrer = "Gmail"
                    else:
                        referrer = http_referrer
                else:
                    referrer = "no referrer"
            except (ValueError, AttributeError):
                if http_referrer.startswith(("http://", "https://")):
                    referrer = http_referrer
                else:
                    referrer = "no referrer"
        else:
            referrer = "no referrer"

    return referrer[:500]  # Truncate for DB safety


def _evaluate_and_persist_state(link, now, ddos_rules) -> str:
    """Evaluate link state after a non-bot visit and persist transitions."""
    if _link_is_paused(link):
        return link["state"]

    new_state, reason = evaluate_state_with_reason(link["id"], now, ddos_rules)
    if new_state != link["state"]:
        if new_state == "Inactive" and reason == "kill_switch":
            # Only security kill-switch triggers auto-disable and DDoS protection level 5
            execute_db(
                "UPDATE links SET state = ?, auto_disabled = 1, protection_level = 5, ddos_detected_at = ? WHERE id = ?",
                [new_state, now.isoformat(), link["id"]],
            )
        else:
            execute_db("UPDATE links SET state = ? WHERE id = ?", [new_state, link["id"]])
    return new_state


def parse_max_clicks(raw):
    """Return (value, error). Empty means no cap."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None, None
    if isinstance(raw, bool):
        return None, "Max clicks must be at least 1"
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return None, "Max clicks must be at least 1"
    if isinstance(raw, float) and not raw.is_integer():
        return None, "Max clicks must be at least 1"
    if value < 1:
        return None, "Max clicks must be at least 1"
    return value, None


@links_bp.route("/create", methods=["POST"])
@login_required
def create():
    """Create a new link"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    print("Create route called")  # Debug
    data = {k: (request.form.get(k) or "").strip() for k in request.form.keys()}
    print(f"Form data: {data}")  # Debug

    # Validate the original values before stripping whitespace or applying tier restrictions.
    for field, label in (
        ("primary_url", "Primary URL"),
        ("returning_url", "Returning URL"),
        ("cta_url", "CTA URL"),
        ("preview_image_url", "Preview image URL"),
    ):
        raw = request.form.get(field, "")
        if not raw.strip(" "):
            continue
        normalized = normalize_destination_url(raw)
        if normalized is None:
            flash(f"{label} must be a valid http:// or https:// URL", "danger")
            return redirect(url_for("main.index"))
        data[field] = normalized

    preview_title, error = _clean_preview_text(
        data.get("preview_title"), PREVIEW_TITLE_MAX_LENGTH, "Preview title"
    )
    if error:
        return error, 400
    preview_description, error = _clean_preview_text(
        data.get("preview_description"),
        PREVIEW_DESCRIPTION_MAX_LENGTH,
        "Preview description",
    )
    if error:
        return error, 400
    data["preview_title"] = preview_title or ""
    data["preview_description"] = preview_description or ""
    
    user_dict = dict(g.user) if g.user else {}
    user_tier = get_effective_tier(user_dict)
        
    tier_rules = MEMBERSHIP_TIERS.get(user_tier, MEMBERSHIP_TIERS["free"])
    
    # Check link count
    current_links_count = query_db("SELECT COUNT(*) as count FROM links WHERE user_id = ?", [g.user["id"]], one=True)["count"]
    if current_links_count >= tier_rules["max_links"]:
        flash(f"Limit Reached: Your {tier_rules['name']} plan allows a maximum of {tier_rules['max_links']} links. Please upgrade to create more.", "warning")
        return redirect(url_for("main.index"))
    
    # Calculate expiration
    if tier_rules["validity_days"]:
        expires_at = (utcnow() + timedelta(days=tier_rules["validity_days"])).isoformat()
    else:
        expires_at = None

    preferences = get_user_preferences(g.user["id"])

    # Enforce Feature Restrictions for Free Users
    requested_rule = data.get("behavior_rule") or preferences["default_behavior"]
    if requested_rule not in ALLOWED_BEHAVIOR_RULES:
        flash("Invalid behavior rule", "danger")
        return redirect(url_for("main.index"))

    data["behavior_rule"] = requested_rule
    if user_tier == "free" and requested_rule in ["progression", "password_protected"]:
        data["behavior_rule"] = "standard"
        data["returning_url"] = ""
        data["cta_url"] = ""
        data["password"] = ""
        
    primary_url = data.get("primary_url")
    if not primary_url:
        flash("Primary URL is required", "danger")
        return redirect(url_for("main.index"))

    max_clicks, max_clicks_error = parse_max_clicks(data.get("max_clicks"))
    if max_clicks_error:
        flash(max_clicks_error, "danger")
        return redirect(url_for("main.index"))

    if not preferences["auto_generate_codes"] and not data.get("code"):
        flash("Custom alias is required because auto-generate link codes "
              "is turned off in your preferences", "danger")
        return redirect(url_for("main.index"))

    code = data.get("code") or generate_code()
    if data.get("code") and not re.match(r"^[A-Za-z0-9_-]{3,32}$", code):
        flash("Invalid code format. Use 3-32 alphanumeric characters, underscores, or hyphens.", "danger")
        return redirect(url_for("main.index"))
    if query_db("SELECT id FROM links WHERE code = ?", [code], one=True):
        flash("Code already exists, please choose another", "danger")
        return redirect(url_for("main.index"))

    app_hosts = get_request_app_hosts()
    for field_label, candidate_url in (
        ("Primary URL", primary_url),
        ("Returning URL", data.get("returning_url")),
        ("CTA URL", data.get("cta_url")),
    ):
        if candidate_url:
            is_safe, safety_error = validate_destination_url(
                candidate_url,
                link_code=code,
                app_hosts=app_hosts,
            )
            if not is_safe:
                flash(f"{field_label}: {safety_error}", "danger")
                return redirect(url_for("main.index"))

    # Get behavior rule ID (optional)
    behavior_rule_id = data.get("behavior_rule_id")
    if behavior_rule_id:
        behavior_rule_id, error = _parse_optional_id(behavior_rule_id, "behavior rule")
        if error:
            flash(error, "danger")
            return redirect(url_for("main.index"))
        owned = query_db(
            "SELECT id FROM behavior_rules WHERE id = ? AND user_id = ?",
            [behavior_rule_id, g.user["id"]], one=True,
        )
        if not owned:
            flash("Behavior rule not found", "danger")
            return redirect(url_for("main.index"))
    else:
        behavior_rule_id = None

    # Get security profile ID (Elite Pro only)
    security_profile_id = None
    if user_tier=="elite_pro":
        security_profile_id = data.get("security_profile_id")
        if security_profile_id:
            security_profile_id, error = _parse_optional_id(security_profile_id, "security profile")
            if error:
                flash(error, "danger")
                return redirect(url_for("main.index"))
            owned = query_db(
                "SELECT id FROM security_profiles WHERE id = ? AND user_id = ?",
                [security_profile_id, g.user["id"]], one=True,
            )
            if not owned:
                flash("Security profile not found", "danger")
                return redirect(url_for("main.index"))

    # Handle password protection
    password = data.get("password") or ""
    if not isinstance(password, str):
        flash("Password must be text", "danger")
        return redirect(url_for("main.index"))
    password = password.strip()
    if data["behavior_rule"] == "password_protected" and not password:
        flash("A password is required for password-protected links", "danger")
        return redirect(url_for("main.index"))
    password_hash = generate_password_hash(password) if password else None

    # Handle social share preview image / logo upload
    preview_image = None
    preview_title = preview_title or None
    preview_description = preview_description or None
    
    uploaded_preview_path = None
    if "preview_image" in request.files:
        file = request.files["preview_image"]
        if file and file.filename:
            filename = file.filename
            if '.' not in filename or filename.rsplit('.', 1)[1].lower() not in ALLOWED_EXTENSIONS:
                allowed = ", ".join(sorted(ALLOWED_EXTENSIONS))
                flash(f"Invalid preview image type. Allowed types: {allowed}", "danger")
                return redirect(url_for("main.index"))
            ext = filename.rsplit('.', 1)[1].lower()
            clean_code = secure_filename(code) if code else "preview"
            unique_filename = f"preview_{clean_code}_{int(datetime.now().timestamp())}.{ext}"
            upload_folder = current_app.config.get("UPLOAD_FOLDER") or UPLOAD_FOLDER
            os.makedirs(upload_folder, exist_ok=True)
            uploaded_preview_path = os.path.join(upload_folder, unique_filename)
            file.save(uploaded_preview_path)
            preview_image = unique_filename

    # Fallback to preview_image_url if no file was uploaded
    if not preview_image and data.get("preview_image_url"):
        preview_image = data["preview_image_url"]

    now = utcnow()
    try:
        execute_db(
            """
            INSERT INTO links
                (code, primary_url, returning_url, cta_url,
                 behavior_rule, created_at, state, user_id, 
                 behavior_rule_id, security_profile_id, password_hash, expires_at,
                 preview_image, preview_title, preview_description, max_clicks)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                code,
                primary_url,
                data.get("returning_url") or primary_url,
                data.get("cta_url") or primary_url,
                data.get("behavior_rule") or "standard",
                now.isoformat(),
                "Active",
                g.user["id"],
                behavior_rule_id,
                security_profile_id,
                password_hash,
                expires_at,
                preview_image,
                preview_title,
                preview_description,
                max_clicks,
            ],
        )
    except sqlite3.IntegrityError as e:
        if uploaded_preview_path and os.path.isfile(uploaded_preview_path):
            os.remove(uploaded_preview_path)
        flash(f"Database Integrity Error: {str(e)}", "danger")
        return redirect(url_for("main.index"))
    except Exception as e:
        if uploaded_preview_path and os.path.isfile(uploaded_preview_path):
            os.remove(uploaded_preview_path)
        import traceback
        traceback.print_exc()
        flash(f"An unexpected error occurred: {str(e)}", "danger")
        return redirect(url_for("main.index"))
    
    flash(f"Link created with code {code}", "success")
    
    # Track user activity
    track_user_activity(g.user["id"], "create_link", f"Created link: {code} -> {primary_url}")
    
    # Store full link for the success box on dashboard
    base_url = request.host_url.rstrip('/')
    session['new_link'] = f"{base_url}/r/{code}"
    return redirect(url_for("main.index"))


@links_bp.route("/r/<code>/verify-captcha", methods=["POST"])
def verify_captcha(code):
    """Verify server-side math CAPTCHA for Level 3 DDoS-protected links."""
    from ddos_protection import DDoSProtection

    link = query_db("SELECT * FROM links WHERE code = ?", [code], one=True)
    if not link:
        abort(404)

    paused_response = _link_paused_response(link)
    if paused_response is not None:
        return paused_response

    expiry_response = _link_expiry_response(link)
    if expiry_response is not None:
        return expiry_response

    if link["state"] == "Inactive":
        return _link_unavailable_response("This link is no longer active.")

    ddos_protection = current_app.extensions.setdefault("ddos", DDoSProtection(DATABASE))
    is_protected, protection_status = ddos_protection.is_link_protected(link["id"])

    # Never bypass Level 4 or Level 5 protection
    if is_protected and protection_status == "disabled":
        flash("This link has been temporarily disabled due to suspicious activity.", "warning")
        return render_template(
            "ddos_blocked.html",
            message="Link Disabled",
            description="This link has been automatically disabled due to detected DDoS attacks.",
        ), 403
    if is_protected and protection_status == "temporary_disabled":
        flash("This link is temporarily unavailable due to high traffic.", "warning")
        return render_template(
            "ddos_blocked.html",
            message="Temporarily Unavailable",
            description="This link is temporarily disabled due to unusual traffic patterns. Please try again later.",
        ), 403
    if not is_protected or protection_status != "captcha_required":
        return redirect(url_for("links.redirect_link", code=code))

    now = time.time()
    store = _get_captcha_store("ddos_captcha")
    key = str(link["id"])
    entry = store.get(key)

    # Check active cooldown
    if isinstance(entry, dict):
        cooldown_until = entry.get("cooldown_until", 0)
        if cooldown_until and cooldown_until > now:
            remaining = int(cooldown_until - now) + 1
            return render_template(
                "ddos_blocked.html",
                message="Verification Required",
                description="Too many failed verification attempts. Please wait before trying again.",
                captcha_required=True,
                captcha_question=None,
                captcha_cooldown=remaining,
                captcha_error="Verification temporarily locked due to repeated failed attempts.",
                link_code=code,
            ), 429

    # Missing, mismatched, or expired challenge
    if (
        not isinstance(entry, dict)
        or entry.get("link_id") != int(link["id"])
        or entry.get("answer") is None
        or entry.get("expires_at", 0) <= now
    ):
        question, cooldown_remaining = _generate_captcha_challenge(link["id"], force_refresh=True)
        return render_template(
            "ddos_blocked.html",
            message="Verification Required",
            description="Please solve the security check below to access this link.",
            captcha_required=True,
            captcha_question=question,
            captcha_cooldown=cooldown_remaining,
            captcha_error="Your verification challenge has expired. Please solve the new question.",
            link_code=code,
        ), 400

    submitted = (request.form.get("captcha_answer") or "").strip()
    expected = str(entry.get("answer", "")).strip()

    if submitted and hmac.compare_digest(submitted, expected):
        # Consume the challenge and grant short-lived per-link session verification
        _clear_captcha_challenge(link["id"])
        _set_captcha_verified(link["id"])
        return redirect(url_for("links.redirect_link", code=code))

    # Failed attempt: increment and apply cooldown after CAPTCHA_MAX_ATTEMPTS
    attempts = int(entry.get("attempts", 0)) + 1
    entry["attempts"] = attempts
    if attempts >= CAPTCHA_MAX_ATTEMPTS:
        entry["cooldown_until"] = now + CAPTCHA_COOLDOWN_SECONDS
        entry["answer"] = None
        entry["question"] = None
        store[key] = entry
        session["ddos_captcha"] = store
        session.modified = True
        return render_template(
            "ddos_blocked.html",
            message="Verification Required",
            description="Too many failed verification attempts. Please wait before trying again.",
            captcha_required=True,
            captcha_question=None,
            captcha_cooldown=CAPTCHA_COOLDOWN_SECONDS,
            captcha_error="Maximum attempts exceeded. Please wait before trying again.",
            link_code=code,
        ), 429

    store[key] = entry
    session["ddos_captcha"] = store
    session.modified = True
    remaining_attempts = CAPTCHA_MAX_ATTEMPTS - attempts
    return render_template(
        "ddos_blocked.html",
        message="Verification Required",
        description="Please solve the security check below to access this link.",
        captcha_required=True,
        captcha_question=entry.get("question"),
        captcha_cooldown=0,
        captcha_error=f"Incorrect answer. Please try again ({remaining_attempts} attempt(s) remaining).",
        link_code=code,
    ), 400


def _link_owner(link):
    """Return the owner row with membership expiry information."""
    return query_db(
        """
        SELECT membership_tier, premium_expires_at
        FROM users
        WHERE id = ?
        """,
        [link["user_id"]], one=True,
    )


PAUSED_STATE = "Paused"


def _link_is_paused(link):
    """Return True when the owner has manually paused the link (#61)."""
    keys = link.keys()
    if "manually_paused" in keys and link["manually_paused"]:
        return True
    return link["state"] == PAUSED_STATE


def _link_paused_response(link):
    """Return the paused notice for a manually paused link, else None.

    Shared by every public entry point (/r, /p, /ads, captcha verification) so a
    paused link never redirects, shows ads, or logs a visit.
    """
    if _link_is_paused(link):
        return render_template("link_paused.html"), 403
    return None


def _parse_utc_naive(value):
    """Parse an ISO timestamp into naive UTC. Accepts Z and numeric offsets."""
    if not value:
        return None
    return parse_visit_timestamp(str(value).strip())


def _link_unavailable_response(reason):
    """Show a public 410 page instead of sending anonymous visitors to login."""
    return render_template("link_expired.html", reason=reason), 410


CLICK_LIMIT_MESSAGE = "This link has reached its click limit and has expired."

INSERT_VISIT_SQL = """
    INSERT INTO visits
        (link_id, session_id, ip_hash, user_agent, ts, behavior, is_suspicious, target_url, region, device, country, city, latitude, longitude, timezone, browser, os, isp, hostname, org, referrer, ip_address)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def _insert_visit_within_cap(link, values):
    """Record a visit, unless the link's max_clicks cap is already reached.

    BEGIN IMMEDIATE takes SQLite's write lock before counting, so concurrent
    requests cannot both see a free slot. Other writers wait up to
    busy_timeout. Returns False, writing nothing, when the cap is reached (#268).
    """
    if link["max_clicks"] is None:
        execute_db(INSERT_VISIT_SQL, values)
        return True

    db = get_db()
    db.execute("BEGIN IMMEDIATE")
    try:
        click_count = db.execute(
            "SELECT COUNT(*) FROM visits WHERE link_id = ?", [link["id"]]
        ).fetchone()[0]
        if click_count >= link["max_clicks"]:
            db.rollback()
            return False
        db.execute(INSERT_VISIT_SQL, values)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return True


def _link_expiry_response(link):
    """Return a 410 response if the link has expired or hit its click cap, else None.

    Shared by redirect_link() and password_protected() so password-protected links
    expire exactly like regular links.
    """
    # Check Expiration
    if link["expires_at"]:
        try:
            expires_at = _parse_utc_naive(link["expires_at"])
            if expires_at is not None and utcnow() > expires_at:
                return _link_unavailable_response("This link has expired.")
        except ValueError:
            pass  # Invalid date format, ignore

    # Check click cap: reached cap is treated as expired
    max_clicks = link["max_clicks"] if "max_clicks" in link.keys() else None
    if max_clicks is not None:
        click_count = query_db(
            "SELECT COUNT(*) as count FROM visits WHERE link_id = ?",
            [link["id"]], one=True,
        )["count"]
        if click_count >= max_clicks:
            return _link_unavailable_response(CLICK_LIMIT_MESSAGE)

    return None


def _ddos_protection_response(link, code, link_owner):
    """Run the owner's DDoS detection, protection status and per-IP rate limit checks.

    Returns a blocked/CAPTCHA response when the visitor must not proceed, else None.
    Shared by redirect_link() and password_protected() so password-protected links
    cannot bypass DDoS protection or rate limiting.
    """
    from ddos_protection import DDoSProtection

    tier_name = get_effective_tier(link_owner)
    tier_config = MEMBERSHIP_TIERS.get(tier_name, MEMBERSHIP_TIERS["free"])
    if not tier_config["ddos_protection"]:
        return None

    ip_address = get_client_ip()
    ddos_protection = current_app.extensions.setdefault("ddos", DDoSProtection(DATABASE))

    # DDoS Detection - Run this BEFORE blocking to allow escalation to Level 5
    is_ddos, ddos_reason, new_protection_level = ddos_protection.detect_ddos_attack(link["id"])
    if is_ddos:
        current_level = link['protection_level']
        # Only apply if new level is higher than current
        if new_protection_level > current_level:
            protection_action = ddos_protection.apply_protection(link["id"], new_protection_level)

            if protection_action in ['link_disabled', 'temporary_disabled']:
                flash("This link has been automatically protected due to suspicious activity.", "warning")
                return render_template("ddos_blocked.html",
                                    message="Link Protected",
                                    description="This link has been automatically protected due to detected attacks."), 403

    # Check if link is under protection
    is_protected, protection_status = ddos_protection.is_link_protected(link["id"])
    if is_protected:
        if protection_status == 'disabled':
            flash("This link has been temporarily disabled due to suspicious activity.", "warning")
            return render_template("ddos_blocked.html",
                                message="Link Disabled",
                                description="This link has been automatically disabled due to detected DDoS attacks."), 403
        elif protection_status == 'temporary_disabled':
            flash("This link is temporarily unavailable due to high traffic.", "warning")
            return render_template("ddos_blocked.html",
                                message="Temporarily Unavailable",
                                description="This link is temporarily disabled due to unusual traffic patterns. Please try again later."), 403
        elif protection_status == 'captcha_required':
            if not _is_captcha_verified(link["id"]):
                force_refresh = request.args.get("refresh_captcha") == "1"
                question, cooldown_remaining = _generate_captcha_challenge(
                    link["id"], force_refresh=force_refresh
                )
                return render_template(
                    "ddos_blocked.html",
                    message="Verification Required",
                    description="Please solve the security check below to access this link.",
                    captcha_required=True,
                    captcha_question=question,
                    captcha_cooldown=cooldown_remaining,
                    captcha_error=None,
                    link_code=code,
                )

    # Rate limiting check (Runs if link is not globally blocked)
    rate_allowed, rate_status = ddos_protection.check_rate_limit(ip_address, link["id"])
    if not rate_allowed:
        if rate_status == 'rate_limited':
            flash("Too many requests. Please slow down.", "warning")
            return render_template("ddos_blocked.html",
                                message="Rate Limited",
                                description="You're making requests too quickly. Please wait a moment and try again."), 429
        elif rate_status == 'burst_attack':
            flash("Suspicious activity detected.", "danger")
            return render_template("ddos_blocked.html",
                                message="Blocked",
                                description="Suspicious activity detected from your connection."), 403

    return None


def _get_link_behavior_rule(link):
    """Return the link's own behavior rule, falling back to the owner's default rule."""
    behavior_rule = None
    if link["behavior_rule_id"]:
        behavior_rule = query_db("SELECT * FROM behavior_rules WHERE id = ?", [link["behavior_rule_id"]], one=True)

    if not behavior_rule:
        # Fallback to user's default behavioral rule
        behavior_rule = query_db("SELECT * FROM behavior_rules WHERE user_id = ? AND is_default = 1", [link["user_id"]], one=True)

    return behavior_rule


def _hard_disabled_preview_response(link, link_owner):
    """Return a blocked/unavailable response for hard-disabled links on preview requests.

    Avoids mutating rate-limit buckets, escalating protection levels, or running
    external I/O on ?preview=1 and crawler requests (#267).
    """
    tier_name = get_effective_tier(link_owner)
    tier_config = MEMBERSHIP_TIERS.get(tier_name, MEMBERSHIP_TIERS["free"])
    if tier_config["ddos_protection"]:
        if link["auto_disabled"]:
            return render_template(
                "ddos_blocked.html",
                message="Link Disabled",
                description="This link has been automatically disabled due to detected DDoS attacks.",
            ), 403
        if (link["protection_level"] or 0) >= 4:
            still_disabled = True
            detected_at = link["ddos_detected_at"]
            if detected_at:
                try:
                    if utcnow() - parse_visit_timestamp(detected_at) > timedelta(hours=1):
                        still_disabled = False
                except (TypeError, ValueError):
                    pass
            if still_disabled:
                return render_template(
                    "ddos_blocked.html",
                    message="Temporarily Unavailable",
                    description="This link is temporarily disabled due to unusual traffic patterns. Please try again later.",
                ), 403

    if link["state"] == "Inactive" and link["auto_disabled"]:
        return _link_unavailable_response("This link is no longer active.")
    return None


def _render_og_preview(link, target_url):
    """Render the Open Graph preview page for crawlers and explicit ?preview=1 mode."""
    preview_img = link["preview_image"] if "preview_image" in link.keys() else None
    if preview_img:
        if _is_valid_http_url(preview_img):
            og_image = preview_img
        else:
            og_image = url_for("ads.uploaded_file", filename=preview_img, _external=True)
    else:
        # Fallback to destination domain favicon
        try:
            domain = urlparse(target_url).netloc
        except Exception:
            domain = "example.com"
        og_image = f"https://www.google.com/s2/favicons?domain={domain}&sz=128"

    try:
        parsed_netloc = urlparse(target_url).netloc or "Destination Link"
    except Exception:
        parsed_netloc = "Destination Link"

    link_title = (link["preview_title"] if "preview_title" in link.keys() and link["preview_title"] else None) or parsed_netloc
    link_desc = (link["preview_description"] if "preview_description" in link.keys() and link["preview_description"] else None) or f"Open {parsed_netloc} via Smart Link Intelligence"

    # Determine image MIME type
    og_image_type = "image/png"
    if og_image.lower().endswith((".jpg", ".jpeg")):
        og_image_type = "image/jpeg"
    elif og_image.lower().endswith(".webp"):
        og_image_type = "image/webp"
    elif og_image.lower().endswith(".gif"):
        og_image_type = "image/gif"

    return render_template(
        "og_preview.html",
        og_title=link_title,
        og_description=link_desc,
        og_image=og_image,
        og_image_type=og_image_type,
        share_url=request.base_url,
        target_url=target_url,
        is_preview_mode=(request.args.get('preview') == '1'),
    )


@links_bp.route("/r/<code>")
def redirect_link(code):
    """Redirect to target URL based on link behavior"""
    # Import here to avoid circular imports
    from admin_panel import track_ad_impression
    from ddos_protection import DDoSProtection
    
    link = query_db("SELECT * FROM links WHERE code = ?", [code], one=True)
    if not link:
        abort(404)

    # Manually paused links show a notice instead of redirecting (#61)
    paused_response = _link_paused_response(link)
    if paused_response is not None:
        return paused_response

    # Check Expiration / click cap (applies to password-protected links too)
    expiry_response = _link_expiry_response(link)
    if expiry_response is not None:
        return expiry_response

    link_owner = _link_owner(link)

    # Check if link is password protected - ALWAYS require password.
    # The DDoS / rate-limit checks run on the password page itself
    # (password_protected), so each visit is counted exactly once.
    password_hash = get_link_password_hash(link)
    if password_hash:
        return redirect(url_for("links.password_protected", code=code))

    # Bot Detection - Filter out preview bots and explicit ?preview=1 mode
    # before DDoS rate-limit charges, GeoIP/rDNS/ISP lookups, and visit queries (#267).
    user_agent = request.headers.get("User-Agent", "unknown")[:255]
    is_bot = is_preview_bot(user_agent)
    is_preview = is_bot or request.args.get('preview') == '1'
    if is_preview:
        hard_disabled_response = _hard_disabled_preview_response(link, link_owner)
        if hard_disabled_response is not None:
            return hard_disabled_response
        return _render_og_preview(link, link["primary_url"])

    # DDoS Protection Check
    ip_address = get_client_ip()
    ip_hash = hash_value(ip_address)

    ddos_response = _ddos_protection_response(link, code, link_owner)
    if ddos_response is not None:
        return ddos_response

    if link["state"] == "Inactive" and link["auto_disabled"]:
        return _link_unavailable_response("This link is no longer active.")

    sess_id = ensure_session()
    
    # Detect region and device
    region = detect_region(ip_address)
    device = detect_device(user_agent)
    
    # Get detailed location information
    location_info = get_detailed_location(ip_address)
    
    # Parse browser and OS from user agent
    browser = parse_browser(user_agent)
    os_name = parse_os(user_agent)
    
    # Get ISP info
    isp_info = get_isp_info(ip_address)
    
    referrer = _resolve_referrer(user_agent)
    
    now = utcnow()

    visits = query_db(
        """
        SELECT ts, ip_hash FROM visits
        WHERE link_id = ?
        ORDER BY ts DESC
        LIMIT 20
        """,
        [link["id"]],
    )
    
    # DDoS Protection & Behavioral Rules
    ddos_protection = current_app.extensions.setdefault("ddos", DDoSProtection(DATABASE))
    ddos_rules = ddos_protection.get_link_rules(link["id"])
    
    # Get behavior rule settings (separate from security profile)
    behavior_rule = _get_link_behavior_rule(link)
    behavior_rule_dict = dict(behavior_rule) if behavior_rule else None
    visitor_visit_limit = max(int((behavior_rule_dict or {}).get("interested_threshold") or 2), 20)
    visitor_visits = query_db(
        """
        SELECT ts, session_id FROM visits
        WHERE link_id = ? AND session_id = ?
        ORDER BY ts DESC
        LIMIT ?
        """,
        [link["id"], sess_id, visitor_visit_limit],
    )

    behavior, per_session_count = classify_behavior(
        link["id"],
        sess_id,
        visitor_visits,
        now,
        behavior_rule_dict,
        include_current=True,
    )
    suspicious = detect_suspicious(visits, now, ip_hash, ddos_rules)
    target_url = decide_target(link, behavior, per_session_count)
    if not _is_valid_http_url(target_url):
        return _link_unavailable_response("This link has an invalid destination URL.")

    # DEBUG: Print to console to verify (will show in server logs)
    print(f"DEBUG: Real User? UA='{user_agent}' -> LOGGING visit.")

    if _link_is_paused(link):
        # Defensive: a paused link is blocked before this point, but never let
        # state evaluation rewrite a manual pause.
        new_state = link["state"]
    else:
        inserted = _insert_visit_within_cap(link, [
            link["id"],
            sess_id,
            ip_hash,
            user_agent,
            now.isoformat(),
            behavior,
            1 if suspicious else 0,
            target_url,
            region,
            device,
            location_info['country'],
            location_info['city'],
            location_info['latitude'],
            location_info['longitude'],
            location_info['timezone'],
            browser,
            os_name,
            isp_info['isp'],
            isp_info['hostname'],
            isp_info['org'],
            referrer,
            ip_address,
        ])
        if not inserted:
            return _link_unavailable_response(CLICK_LIMIT_MESSAGE)

        new_state = _evaluate_and_persist_state(link, now, ddos_rules)

    if new_state == "Inactive":
        return _link_unavailable_response("This link is no longer active.")

    # Check the link owner's effective membership tier.
    effective_tier = get_effective_tier(link_owner)

    tier_config = MEMBERSHIP_TIERS.get(
        effective_tier,
        MEMBERSHIP_TIERS["free"]
    )

    if tier_config["ad_free"]:
        return redirect(target_url)

    # Free and Elite users must see advertisements.
    return redirect(url_for("links.show_ads", code=code, target=target_url))


def _get_allowed_link_targets(link) -> set:
    """Return valid http(s) destination URLs configured on a link."""
    allowed = set()
    link_keys = link.keys() if hasattr(link, "keys") else ()
    for field in ("primary_url", "returning_url", "cta_url"):
        if field in link_keys:
            value = link[field]
            if _is_valid_http_url(value):
                allowed.add(value)
    return allowed


@links_bp.route("/ads/<code>")
def show_ads(code):
    """Show ads page before redirecting to target"""
    # Import here to avoid circular imports
    from admin_panel import track_ad_impression
    
    target_url = request.args.get('target')
    if not target_url:
        return _link_unavailable_response("This link is unavailable.")
    
    link = query_db("SELECT * FROM links WHERE code = ?", [code], one=True)
    if not link:
        abort(404)

    # A paused link must not continue through the ads interstitial (#61)
    paused_response = _link_paused_response(link)
    if paused_response is not None:
        return paused_response

    # Check expiration and maximum click limit
    expiry_response = _link_expiry_response(link)
    if expiry_response is not None:
        return expiry_response

    # Get link owner and membership information
    link_owner = _link_owner(link)

    # Prevent open redirects and reflected XSS by allowing only this link's
    # configured http(s) destinations (#18).
    if not _is_valid_http_url(target_url) or target_url not in _get_allowed_link_targets(link):
        return _link_unavailable_response("This link is unavailable.")

    # Apply DDoS protection and rate limiting
    ddos_response = _ddos_protection_response(link, code, link_owner)
    if ddos_response is not None:
        return ddos_response

    # Check the owner's effective membership tier
    effective_tier = get_effective_tier(link_owner)
    tier_config = MEMBERSHIP_TIERS.get(effective_tier, MEMBERSHIP_TIERS["free"])

    # Ad-free members bypass advertisements
    if tier_config["ad_free"]:
        return redirect(target_url)

    # Get active ads
    ads_data = query_db(
        """
        SELECT DISTINCT pa.*, COALESCE(u.username, 'System') as username 
        FROM personalized_ads pa 
        LEFT JOIN users u ON pa.user_id = u.id 
        WHERE pa.is_active = 1 
        AND (
            -- Case 1: Ad is owned by user AND has no specific targeting assignments
            (pa.user_id = ? AND NOT EXISTS (SELECT 1 FROM ad_display_assignments WHERE ad_id = pa.id))
            -- Case 2: Ad is specifically assigned to this user
            OR pa.id IN (SELECT ad_id FROM ad_display_assignments WHERE target_user_id = ?)
            -- Case 3: Global Ads (owned by no one/admin)
            OR (pa.user_id IS NULL AND NOT EXISTS (SELECT 1 FROM ad_display_assignments WHERE ad_id = pa.id))
        )
        ORDER BY RANDOM()
        """,
        [link["user_id"], link["user_id"]]
    )
    
    # Organize ads with randomized selection
    ads_by_position = {1: None, 2: None, 3: None}
    
    # Separate ads by type
    large_ads = [ad for ad in ads_data if ad["grid_position"] == 1]
    small_ads = [ad for ad in ads_data if ad["grid_position"] in [2, 3]]
    
    import random
    
    # Select one Large ad for Position 1
    if large_ads:
        selected_large = random.choice(large_ads)
        ads_by_position[1] = selected_large
        # Track impression
        try:
            track_ad_impression(link["id"], link["user_id"], "large", 1, get_client_ip(), selected_large['id'])
        except Exception as e:
            print(f"Error tracking large ad impression: {e}")
            
    # Select two unique Small ads for Position 2 and 3
    if small_ads:
        selected_small = random.sample(small_ads, min(2, len(small_ads)))
        
        # Assign to positions
        for i, ad in enumerate(selected_small):
            pos = i + 2  # 2 or 3
            ads_by_position[pos] = ad
            # Track impression
            try:
                track_ad_impression(link["id"], link["user_id"], "small", pos, get_client_ip(), ad['id'])
            except Exception as e:
                print(f"Error tracking small ad impression: {e}")
    
    # Count how many ads we have
    active_ads_count = sum(1 for ad in ads_by_position.values() if ad is not None)
        
    return render_template("ads.html", 
                         original_url=target_url, 
                         link=link, 
                         ads_by_position=ads_by_position,
                         active_ads_count=active_ads_count)


@links_bp.route("/p/<code>", methods=["GET", "POST"])
def password_protected(code):
    """Handle password-protected links"""
    try:
        link = query_db("SELECT * FROM links WHERE code = ?", [code], one=True)
        if not link:
            abort(404)
        
        # If link is not password protected, redirect to normal flow
        password_hash = get_link_password_hash(link)
        if not password_hash:
            return redirect(url_for("links.redirect_link", code=code))

        # Manually paused links show a notice instead of the password form (#61)
        paused_response = _link_paused_response(link)
        if paused_response is not None:
            return paused_response

        # Enforce expiration / click cap before showing the password form or
        # accepting a password (password-protected links must expire too).
        expiry_response = _link_expiry_response(link)
        if expiry_response is not None:
            return expiry_response

        # Enforce the same DDoS protection and rate limits as regular links.
        ddos_response = _ddos_protection_response(link, code, _link_owner(link))
        if ddos_response is not None:
            return ddos_response

        if link["state"] == "Inactive" and link["auto_disabled"]:
            return _link_unavailable_response("This link is no longer active.")

        if request.method == "POST":
            from rate_limiter import (
                clear_auth_account,
                enforce_auth_rate_limit,
                record_auth_failure,
            )

            limited = enforce_auth_rate_limit(
                "link_password",
                identifier=code,
                template="password_protected.html",
                template_context={"link": link, "code": code},
                record_account=False,
            )
            if limited is not None:
                return limited

            password = request.form.get("password", "").strip()
            
            if password and password_hash and check_password_hash(password_hash, password):
                clear_auth_account("link_password", code)
                # Get the target URL based on behavior rules
                sess_id = ensure_session()
                user_agent = request.headers.get("User-Agent", "unknown")[:255]
                ip_address = get_client_ip()
                region = detect_region(ip_address)
                device = detect_device(user_agent)
                location_info = get_detailed_location(ip_address)
                browser = parse_browser(user_agent)
                os_name = parse_os(user_agent)
                isp_info = get_isp_info(ip_address)

                referrer = _resolve_referrer(user_agent)
                now = utcnow()
                ip_hash = hash_value(ip_address)
                
                # Get visits for behavior classification
                visits = query_db(
                    """
                    SELECT ts, ip_hash FROM visits
                    WHERE link_id = ?
                    ORDER BY ts DESC
                    LIMIT 20
                    """,
                    [link["id"]],
                )
                
                # Get behavior rule settings: the link's own rule, else the owner's default
                behavior_rule = _get_link_behavior_rule(link)
                behavior_rule_dict = dict(behavior_rule) if behavior_rule else None
                visitor_visit_limit = max(int((behavior_rule_dict or {}).get("interested_threshold") or 2), 20)
                visitor_visits = query_db(
                    """
                    SELECT ts, session_id FROM visits
                    WHERE link_id = ? AND session_id = ?
                    ORDER BY ts DESC
                    LIMIT ?
                    """,
                    [link["id"], sess_id, visitor_visit_limit],
                )

                from ddos_protection import DDoSProtection
                ddos_protection = current_app.extensions.setdefault("ddos", DDoSProtection(DATABASE))
                ddos_rules = ddos_protection.get_link_rules(link["id"])

                behavior, per_session_count = classify_behavior(
                    link["id"],
                    sess_id,
                    visitor_visits,
                    now,
                    behavior_rule_dict,
                    include_current=True,
                )
                suspicious = detect_suspicious(visits, now, ip_hash, ddos_rules)
                target_url = decide_target(link, behavior, per_session_count)
                if not _is_valid_http_url(target_url):
                    return _link_unavailable_response("This link has an invalid destination URL.")
                

                
                # Bot Detection
                is_bot = is_preview_bot(user_agent)

                if is_bot:
                    print(f"DEBUG: Bot detected (Password)! UA='{user_agent}' -> IGNORING visit.")
                else:
                    print(f"DEBUG: Real User (Password)? UA='{user_agent}' -> LOGGING visit.")

                if not is_bot and _link_is_paused(link):
                    # Defensive: paused links are blocked earlier, never overwrite manual pause.
                    new_state = link["state"]
                elif not is_bot:
                    # Log the visit
                    inserted = _insert_visit_within_cap(link, [
                        link["id"],
                        sess_id,
                        ip_hash,
                        user_agent,
                        now.isoformat(),
                        behavior,
                        1 if suspicious else 0,
                        target_url,
                        region,
                        device,
                        location_info['country'],
                        location_info['city'],
                        location_info['latitude'],
                        location_info['longitude'],
                        location_info['timezone'],
                        browser,
                        os_name,
                        isp_info['isp'],
                        isp_info['hostname'],
                        isp_info['org'],
                        referrer,
                        ip_address,
                    ])
                    if not inserted:
                        return _link_unavailable_response(CLICK_LIMIT_MESSAGE)
                    new_state = _evaluate_and_persist_state(link, now, ddos_rules)
                else:
                    new_state = link["state"]

                if new_state == "Inactive":
                    return _link_unavailable_response("This link is no longer active.")

                flash("Password verified successfully!", "success")
                
                # Check the link owner's effective membership tier.
                link_owner = query_db(
                    """
                    SELECT membership_tier, premium_expires_at
                    FROM users
                    WHERE id = ?
                    """,
                    [link["user_id"]],
                    one=True
                )

                effective_tier = get_effective_tier(link_owner)

                tier_config = MEMBERSHIP_TIERS.get(
                    effective_tier,
                    MEMBERSHIP_TIERS["free"]
                )

                if tier_config["ad_free"]:
                    return redirect(target_url)

                return redirect(
                    url_for("links.show_ads", code=code, target=target_url)
                )
            else:
                record_auth_failure("link_password", code)
                flash("Incorrect password. Please try again.", "danger")
        
        return render_template("password_protected.html", link=link, code=code)
        
    except HTTPException:
        raise
    except Exception as e:
        print(f"Error in password_protected route: {e}")
        flash("An error occurred. Please try again.", "danger")
        return redirect(url_for("main.landing"))

def _parse_link_id_list(raw_ids):
    """Validate and deduplicate a non-empty list of positive link IDs."""
    if not isinstance(raw_ids, list) or not raw_ids:
        return None, "link_ids must be a non-empty list of integers"
    seen = set()
    parsed_ids = []
    max_int64 = (1 << 63) - 1
    for raw_id in raw_ids:
        if isinstance(raw_id, bool):
            return None, "Invalid link ID in link_ids"
        if isinstance(raw_id, int):
            link_id = raw_id
        elif isinstance(raw_id, str):
            stripped = raw_id.strip()
            if not stripped or not (stripped.isascii() and stripped.isdigit()):
                return None, "Invalid link ID in link_ids"
            link_id = int(stripped)
        else:
            return None, "Invalid link ID in link_ids"
        if link_id < 1 or link_id > max_int64:
            return None, "Invalid link ID in link_ids"
        if link_id not in seen:
            seen.add(link_id)
            parsed_ids.append(link_id)
    return parsed_ids, None


def _fetch_owned_links(link_ids, user_id, columns="id, code, state, auto_disabled, COALESCE(manually_paused, 0) AS manually_paused"):
    """Fetch only the links from ``link_ids`` that belong to ``user_id``."""
    if not link_ids:
        return []
    placeholders = ", ".join("?" for _ in link_ids)
    return query_db(
        f"SELECT {columns} FROM links WHERE user_id = ? AND id IN ({placeholders})",
        [user_id] + list(link_ids),
    )


@links_bp.route("/links/bulk-status", methods=["POST"])
@login_required
def bulk_status_links():
    """Bulk pause or resume links owned by the authenticated user."""
    from admin_panel import track_user_activity
    from database import get_db

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

    action = (data.get("action") or "").strip().lower()
    if action not in ("pause", "resume"):
        return jsonify({"success": False, "message": "Action must be 'pause' or 'resume'"}), 400

    raw_ids = data.get("link_ids") if "link_ids" in data else data.get("ids")
    link_ids, error = _parse_link_id_list(raw_ids)
    if error:
        return jsonify({"success": False, "message": error}), 400

    owned_links = _fetch_owned_links(link_ids, g.user["id"])
    if not owned_links:
        return jsonify({
            "success": False,
            "message": "No matching links found",
            "updated_count": 0,
            "updated_ids": [],
        }), 404

    owned_ids_set = {row["id"] for row in owned_links}
    skipped_ids = [lid for lid in link_ids if lid not in owned_ids_set]
    skipped_auto_disabled_ids = []
    updated_ids = []
    now = utcnow()
    db = get_db()

    try:
        for row in owned_links:
            lid = row["id"]
            if action == "pause":
                new_state = PAUSED_STATE if not row["auto_disabled"] else row["state"]
                db.execute(
                    "UPDATE links SET manually_paused = 1, state = ? WHERE id = ? AND user_id = ?",
                    [new_state, lid, g.user["id"]],
                )
                updated_ids.append(lid)
            else:
                if row["auto_disabled"]:
                    skipped_auto_disabled_ids.append(lid)
                    continue
                restored = evaluate_state(lid, now)
                db.execute(
                    "UPDATE links SET manually_paused = 0, state = ? WHERE id = ? AND user_id = ?",
                    [restored, lid, g.user["id"]],
                )
                updated_ids.append(lid)
        db.commit()
    except Exception:
        db.rollback()
        return jsonify({"success": False, "message": "Failed to update selected links"}), 500

    if action == "resume" and not updated_ids and skipped_auto_disabled_ids:
        return jsonify({
            "success": False,
            "message": "Selected links were auto-disabled by DDoS protection and must be recovered from the DDoS dashboard.",
            "updated_count": 0,
            "updated_ids": [],
            "skipped_auto_disabled_ids": skipped_auto_disabled_ids,
        }), 409

    verb = "paused" if action == "pause" else "resumed"
    track_user_activity(
        g.user["id"],
        "bulk_status_links",
        f"Bulk {verb} {len(updated_ids)} link(s)",
    )
    return jsonify({
        "success": True,
        "action": action,
        "updated_count": len(updated_ids),
        "updated_ids": updated_ids,
        "skipped_ids": skipped_ids,
        "skipped_auto_disabled_ids": skipped_auto_disabled_ids,
        "message": f"{len(updated_ids)} link(s) {verb} successfully",
    })


@links_bp.route("/links/bulk-delete", methods=["POST"])
@login_required
def bulk_delete_links():
    """Bulk delete links owned by the authenticated user with cascade cleanup."""
    from admin_panel import track_user_activity
    from database import get_db

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

    raw_ids = data.get("link_ids") if "link_ids" in data else data.get("ids")
    link_ids, error = _parse_link_id_list(raw_ids)
    if error:
        return jsonify({"success": False, "message": error}), 400

    owned_links = _fetch_owned_links(
        link_ids, g.user["id"], columns="id, code, preview_image"
    )
    if not owned_links:
        return jsonify({
            "success": False,
            "message": "No matching links found",
            "deleted_count": 0,
            "deleted_ids": [],
        }), 404

    owned_ids = [row["id"] for row in owned_links]
    owned_ids_set = set(owned_ids)
    skipped_ids = [lid for lid in link_ids if lid not in owned_ids_set]
    placeholders = ", ".join("?" for _ in owned_ids)
    db = get_db()

    try:
        db.execute(f"DELETE FROM visits WHERE link_id IN ({placeholders})", owned_ids)
        db.execute(f"DELETE FROM ddos_events WHERE link_id IN ({placeholders})", owned_ids)
        db.execute(f"DELETE FROM ad_impressions WHERE link_id IN ({placeholders})", owned_ids)
        db.execute(
            f"DELETE FROM links WHERE user_id = ? AND id IN ({placeholders})",
            [g.user["id"]] + owned_ids,
        )
        db.commit()
    except Exception:
        db.rollback()
        return jsonify({"success": False, "message": "Failed to delete selected links"}), 500

    for preview_image in {row["preview_image"] for row in owned_links}:
        _cleanup_unused_preview_image(preview_image)

    track_user_activity(
        g.user["id"],
        "bulk_delete_links",
        f"Bulk deleted {len(owned_ids)} link(s)",
    )
    return jsonify({
        "success": True,
        "deleted_count": len(owned_ids),
        "deleted_ids": owned_ids,
        "skipped_ids": skipped_ids,
        "message": f"{len(owned_ids)} link(s) deleted successfully",
    })


@links_bp.route("/links/export-csv")
@login_required
def export_links_csv():
    """Export links owned by the authenticated user as CSV with formula neutralization."""
    from admin_panel import track_user_activity

    user_id = g.user["id"]
    raw_ids = []
    if "ids" in request.args:
        ids_param = request.args.get("ids", "")
        raw_ids = [part.strip() for part in ids_param.split(",") if part.strip()]
        if not raw_ids:
            return jsonify({"success": False, "message": "ids must contain at least one integer"}), 400
    elif "link_ids" in request.args:
        raw_ids = [part.strip() for part in request.args.getlist("link_ids") if part.strip()]
        if not raw_ids:
            return jsonify({"success": False, "message": "link_ids must contain at least one integer"}), 400

    selected_ids = None
    if raw_ids:
        selected_ids, error = _parse_link_id_list(raw_ids)
        if error:
            return jsonify({"success": False, "message": error}), 400

    if selected_ids is not None:
        placeholders = ", ".join("?" for _ in selected_ids)
        links = query_db(
            f"""SELECT id, code, primary_url, returning_url, cta_url,
                       behavior_rule, state, created_at,
                       COALESCE(manually_paused, 0) AS manually_paused
                FROM links
                WHERE user_id = ? AND id IN ({placeholders})
                ORDER BY created_at DESC, id DESC""",
            [user_id] + selected_ids,
        )
    else:
        links = query_db(
            """SELECT id, code, primary_url, returning_url, cta_url,
                      behavior_rule, state, created_at,
                      COALESCE(manually_paused, 0) AS manually_paused
               FROM links
               WHERE user_id = ?
               ORDER BY created_at DESC, id DESC""",
            [user_id],
        )

    clicks_by_link = {row["id"]: 0 for row in links}
    if links:
        exported_ids = list(clicks_by_link)
        placeholders = ", ".join("?" for _ in exported_ids)
        retention_clause, retention_params = visit_retention_clause(user_id)
        counts = query_db(
            f"SELECT link_id, COUNT(*) AS clicks FROM visits "
            f"WHERE link_id IN ({placeholders}){retention_clause} "
            "GROUP BY link_id",
            exported_ids + retention_params,
        )
        for row in counts:
            clicks_by_link[row["link_id"]] = row["clicks"]

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Code",
        "Primary URL",
        "Returning URL",
        "CTA URL",
        "Rule",
        "State",
        "Clicks",
        "Created At",
    ])
    for row in links:
        display_state = PAUSED_STATE if row["manually_paused"] else row["state"]
        writer.writerow([
            sanitize_csv_cell(row["code"] or ""),
            sanitize_csv_cell(row["primary_url"] or ""),
            sanitize_csv_cell(row["returning_url"] or ""),
            sanitize_csv_cell(row["cta_url"] or ""),
            sanitize_csv_cell(row["behavior_rule"] or ""),
            sanitize_csv_cell(display_state or ""),
            clicks_by_link.get(row["id"], 0),
            sanitize_csv_cell(row["created_at"] or ""),
        ])

    track_user_activity(
        user_id,
        "export_links_csv",
        f"Exported {len(links)} link(s) to CSV",
    )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-disposition": "attachment; filename=smart_links_export.csv"},
    )


@links_bp.route("/delete-link/<int:link_id>", methods=["POST"])
@login_required
def delete_link(link_id):
    """Delete a link"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Check if link belongs to current user
    link = query_db(
        "SELECT * FROM links WHERE id = ? AND user_id = ?",
        [link_id, g.user["id"]], one=True
    )
    
    if not link:
        return jsonify({"success": False, "message": "Link not found"}), 404
    
    try:
        # Delete visits first (foreign key constraint)
        execute_db("DELETE FROM visits WHERE link_id = ?", [link_id])
        # Delete DDoS events
        execute_db("DELETE FROM ddos_events WHERE link_id = ?", [link_id])
        # Delete ad impressions referencing this link
        execute_db("DELETE FROM ad_impressions WHERE link_id = ?", [link_id])
        # Delete the link
        execute_db("DELETE FROM links WHERE id = ?", [link_id])
        _cleanup_unused_preview_image(link["preview_image"] if "preview_image" in link.keys() else None)
        
        track_user_activity(g.user["id"], "delete_link", f"Deleted link: {link['code']}")
        return jsonify({"success": True, "message": f"Link '{link['code']}' has been deleted successfully"})
    except Exception:
        current_app.logger.exception("Error deleting link %s", link_id)
        return jsonify({"success": False, "message": "Failed to delete link"}), 500


def _parse_optional_id(value, field_label):
    """Parse an optional positive integer id from JSON.

    Returns (id_or_None, error_message). Empty string / None means "clear".
    """
    if value is None:
        return None, None
    if isinstance(value, bool):
        return None, f"Invalid {field_label}"
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None, None
        if not (stripped.isascii() and stripped.isdigit()):
            return None, f"Invalid {field_label}"
        parsed = int(stripped)
    else:
        return None, f"Invalid {field_label}"
    if parsed < 1 or parsed > (1 << 63) - 1:
        return None, f"Invalid {field_label}"
    return parsed, None


def _parse_expires_at(value):
    """Parse an optional expiry timestamp from JSON.

    Accepts ISO 8601 strings ("YYYY-MM-DDTHH:MM" from datetime-local inputs,
    with optional seconds and a "Z"/offset suffix), also separated by a space.
    Aware values are converted to naive UTC to match how expires_at is stored
    and compared (utcnow()). Returns (iso_or_None, error).
    """
    if value is None:
        return None, None
    if not isinstance(value, str):
        return None, "Expiration must be a date/time string"
    raw = value.strip()
    if not raw:
        return None, None
    if len(raw) > 40:
        return None, "Invalid expiration date/time"
    candidate = raw.replace(" ", "T", 1)
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        return None, "Invalid expiration date/time"
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed.isoformat(), None


def _clean_preview_text(value, limit, label):
    if value is None:
        return None, None
    if not isinstance(value, str):
        return None, f"{label} must be text"
    cleaned = "".join(
        char for char in value
        if unicodedata.category(char) != "Cc" or char in "\r\n"
    ).strip()
    if len(cleaned) > limit:
        return None, f"{label} must be at most {limit} characters"
    return cleaned or None, None


def _clean_preview_image(value, *, allow_upload=True):
    """Validate a preview image reference: an http(s) URL or a stored upload name."""
    if value is None:
        return None, None
    if not isinstance(value, str):
        return None, "Preview image must be text"
    if not value.strip(" "):
        return None, None
    normalized = normalize_destination_url(value)
    if normalized is not None:
        return normalized, None
    # Stored upload filenames are accepted only in the preview_image field.
    cleaned = value.strip(" ")
    if allow_upload and len(cleaned) <= 2048 and cleaned == secure_filename(cleaned):
        return cleaned, None
    return None, "Preview image URL must be a valid http:// or https:// URL"


def _cleanup_unused_preview_image(preview_image):
    """Remove a local preview upload when no remaining link still references it."""
    if not preview_image or not isinstance(preview_image, str):
        return
    cleaned = preview_image.strip()
    if not cleaned or "://" in cleaned:
        return
    safe_name = os.path.basename(cleaned)
    if safe_name != cleaned:
        return
    remaining = query_db(
        "SELECT 1 FROM links WHERE preview_image = ? LIMIT 1",
        [cleaned],
        one=True,
    )
    if remaining:
        return
    upload_folder = current_app.config.get("UPLOAD_FOLDER") or UPLOAD_FOLDER
    if not upload_folder:
        return
    full_path = os.path.abspath(os.path.join(upload_folder, safe_name))
    upload_root = os.path.abspath(upload_folder)
    try:
        if os.path.commonpath([full_path, upload_root]) != upload_root:
            return
    except ValueError:
        return
    if os.path.isfile(full_path):
        os.remove(full_path)


# Link pause / resume route (#61)
@links_bp.route("/toggle-link/<int:link_id>", methods=["POST"])
@login_required
def toggle_link(link_id):
    """Pause an active link, or resume a manually paused link (owner only)."""
    from admin_panel import track_user_activity

    link = query_db(
        "SELECT * FROM links WHERE id = ? AND user_id = ?",
        [link_id, g.user["id"]], one=True,
    )
    if not link:
        return jsonify({"success": False, "message": "Link not found"}), 404

    if _link_is_paused(link):
        if link["auto_disabled"]:
            return jsonify({
                "success": False,
                "message": (
                    "This link was auto-disabled by DDoS protection. "
                    "Recover it from the DDoS dashboard before resuming."
                ),
                "state": PAUSED_STATE,
            }), 409
        # Restore the activity-based state the link would have otherwise.
        restored = evaluate_state(link_id, utcnow())
        execute_db(
            "UPDATE links SET manually_paused = 0, state = ? WHERE id = ? AND user_id = ?",
            [restored, link_id, g.user["id"]],
        )
        track_user_activity(g.user["id"], "resume_link", f"Resumed link: {link['code']}")
        return jsonify({
            "success": True, "paused": False, "state": restored,
            "message": f"Link '{link['code']}' has been resumed",
        })

    new_state = PAUSED_STATE if not link["auto_disabled"] else link["state"]
    execute_db(
        "UPDATE links SET manually_paused = 1, state = ? WHERE id = ? AND user_id = ?",
        [new_state, link_id, g.user["id"]],
    )
    track_user_activity(g.user["id"], "pause_link", f"Paused link: {link['code']}")
    return jsonify({
        "success": True, "paused": True, "state": new_state,
        "message": f"Link '{link['code']}' has been paused",
    })


# Link Update Route
@links_bp.route("/update-link", methods=["POST"])
@login_required
def update_link():
    """Update an existing link's redirect URLs"""
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

        raw_link_id = data.get("id")
        if isinstance(raw_link_id, bool):
            return jsonify({"success": False, "message": "Invalid link ID"}), 400
        if isinstance(raw_link_id, int):
            link_id = raw_link_id
        elif isinstance(raw_link_id, str):
            stripped_id = raw_link_id.strip()
            if not stripped_id or not (stripped_id.isascii() and stripped_id.isdigit()):
                return jsonify({"success": False, "message": "Invalid link ID"}), 400
            try:
                link_id = int(stripped_id)
            except (ValueError, TypeError):
                return jsonify({"success": False, "message": "Invalid link ID"}), 400
        else:
            return jsonify({"success": False, "message": "Invalid link ID"}), 400

        if link_id < 1 or link_id > (1 << 63) - 1:
            return jsonify({"success": False, "message": "Invalid link ID"}), 400

        raw_primary_url = data.get("primary_url")
        raw_returning_url = data.get("returning_url", "")
        raw_cta_url = data.get("cta_url", "")

        if (
            not isinstance(raw_primary_url, str)
            or not isinstance(raw_returning_url, str)
            or not isinstance(raw_cta_url, str)
        ):
            return jsonify({"success": False, "message": "URL fields must be strings"}), 400

        if not raw_primary_url.strip(" "):
            return jsonify({"success": False, "message": "Link ID and Primary URL are required"}), 400

        for raw, label in (
            (raw_primary_url, "Primary URL"),
            (raw_returning_url, "Returning URL"),
            (raw_cta_url, "CTA URL"),
        ):
            if raw.strip(" ") and normalize_destination_url(raw) is None:
                return jsonify({"success": False, "message": f"{label} must be a valid http:// or https:// URL"}), 400

        primary_url = normalize_destination_url(raw_primary_url)
        returning_url = normalize_destination_url(raw_returning_url) or ""
        cta_url = normalize_destination_url(raw_cta_url) or ""

        max_clicks_present = "max_clicks" in data
        max_clicks, max_clicks_error = parse_max_clicks(data.get("max_clicks"))
        if max_clicks_error:
            return jsonify({"success": False, "message": max_clicks_error}), 400
            
        behavior_rule = data.get("behavior_rule")
        password = data.get("password")
        if password is not None and not isinstance(password, str):
            return jsonify({"success": False, "message": "Password must be a string"}), 400
        if isinstance(password, str):
            password = password.strip()
        # Verify ownership
        link = query_db(
            "SELECT user_id, code, primary_url, returning_url, cta_url, behavior_rule, password_hash, preview_image, created_at FROM links WHERE id = ?",
            [link_id],
            one=True,
        )
        if not link or link["user_id"] != g.user["id"]:
            return jsonify({"success": False, "message": "Unauthorized"}), 403

        # Preserve existing optional URLs when fields are omitted.
        if "returning_url" not in data:
            returning_url = (link["returning_url"] or "")

        if "cta_url" not in data:
            cta_url = (link["cta_url"] or "")

        # Fall back to primary URL when optional URLs are blank.
        returning_url = returning_url or primary_url
        cta_url = cta_url or primary_url
        app_hosts = get_request_app_hosts()
        for field_label, candidate_url in (
            ("Primary URL", primary_url),
            ("Returning URL", returning_url),
            ("CTA URL", cta_url),
        ):
            if candidate_url:
                is_safe, safety_error = validate_destination_url(
                    candidate_url,
                    link_code=link["code"],
                    app_hosts=app_hosts,
                )
                if not is_safe:
                    return jsonify({"success": False, "message": f"{field_label}: {safety_error}"}), 400

        # Check Membership Limits for Behavior Rules
        user_dict = dict(g.user) if g.user else {}
        user_tier = get_effective_tier(user_dict)

        if behavior_rule and behavior_rule not in ALLOWED_BEHAVIOR_RULES:
            return jsonify({"success": False, "message": "Invalid behavior rule"}), 400
        
        # Enforce Feature Restrictions for Free Users
        if user_tier == "free" and behavior_rule in ["progression", "password_protected"]:
            return jsonify({"success": False, "message": f" The '{behavior_rule}' feature requires an upgrade."}), 403

        # Prepare update query
        update_fields = ["primary_url = ?", "returning_url = ?", "cta_url = ?"]
        update_values = [primary_url, returning_url, cta_url]
        if primary_url != link["primary_url"]:
            update_fields.extend([
                "health_status = NULL",
                "last_http_status = NULL",
                "last_health_check_at = NULL",
            ])
        
        # Update behavior rule if provided
        if behavior_rule:
            update_fields.append("behavior_rule = ?")
            update_values.append(behavior_rule)
            
            # clear specific fields based on rule
            if behavior_rule != "password_protected":
                update_fields.append("password_hash = NULL")
            else:
                if password:
                    password_hash = generate_password_hash(password)
                    update_fields.append("password_hash = ?")
                    update_values.append(password_hash)
                elif not link["password_hash"]:
                    return jsonify({
                        "success": False,
                        "message": "A password is required for password-protected links",
                    }), 400
        
        if max_clicks_present:
            update_fields.append("max_clicks = ?")
            update_values.append(max_clicks)

        # Optional editable settings (#61): preview metadata, assigned behavior
        # rule / security profile, and expiration. Only keys present in the
        # payload are changed, so existing clients keep their current behavior.
        for key, limit, label, column in (
            ("preview_title", PREVIEW_TITLE_MAX_LENGTH, "Preview title", "preview_title"),
            ("preview_description", PREVIEW_DESCRIPTION_MAX_LENGTH, "Preview description", "preview_description"),
        ):
            if key in data:
                cleaned, error = _clean_preview_text(data.get(key), limit, label)
                if error:
                    return jsonify({"success": False, "message": error}), 400
                update_fields.append(f"{column} = ?")
                update_values.append(cleaned)

        preview_image_changed = False
        if "preview_image" in data or "preview_image_url" in data:
            raw_image = data.get("preview_image") if "preview_image" in data else data.get("preview_image_url")
            cleaned, error = _clean_preview_image(raw_image, allow_upload="preview_image" in data)
            if error:
                return jsonify({"success": False, "message": error}), 400
            update_fields.append("preview_image = ?")
            update_values.append(cleaned)
            preview_image_changed = cleaned != link["preview_image"]

        if "behavior_rule_id" in data:
            rule_id, error = _parse_optional_id(data.get("behavior_rule_id"), "behavior rule")
            if error:
                return jsonify({"success": False, "message": error}), 400
            if rule_id is not None:
                owned = query_db(
                    "SELECT id FROM behavior_rules WHERE id = ? AND user_id = ?",
                    [rule_id, g.user["id"]], one=True,
                )
                if not owned:
                    return jsonify({"success": False, "message": "Behavior rule not found"}), 400
            update_fields.append("behavior_rule_id = ?")
            update_values.append(rule_id)

        if "security_profile_id" in data:
            profile_id, error = _parse_optional_id(data.get("security_profile_id"), "security profile")
            if error:
                return jsonify({"success": False, "message": error}), 400
            if profile_id is not None:
                if user_tier != "elite_pro":
                    return jsonify({
                        "success": False,
                        "message": "Security profiles are an Elite Pro feature.",
                    }), 403
                owned = query_db(
                    "SELECT id FROM security_profiles WHERE id = ? AND user_id = ?",
                    [profile_id, g.user["id"]], one=True,
                )
                if not owned:
                    return jsonify({"success": False, "message": "Security profile not found"}), 400
            update_fields.append("security_profile_id = ?")
            update_values.append(profile_id)

        if "expires_at" in data:
            expires_at, error = _parse_expires_at(data.get("expires_at"))
            if error:
                return jsonify({"success": False, "message": error}), 400
            validity_days = MEMBERSHIP_TIERS[user_tier]["validity_days"]
            if validity_days:
                max_expiry = datetime.fromisoformat(link["created_at"]) + timedelta(days=validity_days)
                if expires_at is None or datetime.fromisoformat(expires_at) > max_expiry:
                    return jsonify({"success": False, "message": "Free links are only available for 7 days after creation"}), 403
            update_fields.append("expires_at = ?")
            update_values.append(expires_at)

        update_values.append(link_id)
        
        from database import execute_db
        execute_db(
            f"UPDATE links SET {', '.join(update_fields)} WHERE id = ?",
            update_values
        )

        if preview_image_changed:
            _cleanup_unused_preview_image(link["preview_image"])

        # Track activity
        from admin_panel import track_user_activity
        track_user_activity(g.user["id"], "update_link", f"Updated link ID {link_id}")
        
        return jsonify({"success": True, "message": "Link updated successfully"})
        
    except Exception as e:
        print(f"Error updating link: {e}")
        return jsonify({"success": False, "message": "An error occurred while updating the link"}), 500

def _compute_week_trend(current_count, previous_count):
    """Compute 7-day vs prior 7-day percentage delta for analytics metric cards."""
    if previous_count <= 0:
        return {
            "has_prior": False,
            "pct": None,
            "direction": "flat",
            "label": "No prior week data",
        }
    pct = round(((current_count - previous_count) / previous_count) * 100)
    direction = "up" if pct > 0 else ("down" if pct < 0 else "flat")
    sign = "+" if pct > 0 else ""
    return {
        "has_prior": True,
        "pct": pct,
        "direction": direction,
        "label": f"{sign}{pct}%",
    }


def _can_view_link_analytics(link):
    """Allow link owners and authenticated administrators to view analytics."""
    user = g.get("user")
    return bool(session.get(ADMIN_SESSION_KEY) or (user and link["user_id"] == user["id"]))


ANALYTICS_DAY_PRESETS = ("7", "30", "90")


def _analytics_visit_filter(user_id):
    """Intersect retention with the requested UTC calendar dates."""
    clause, params = visit_retention_clause(user_id)
    args = request.args
    if any(len(args.getlist(key)) > 1 for key in ("days", "start", "end")):
        raise BadRequest("Provide each date option once.")
    if "days" in args:
        if "start" in args or "end" in args:
            raise BadRequest("Choose either a preset or a custom date range.")
        if args["days"] not in ANALYTICS_DAY_PRESETS:
            raise BadRequest("Choose a range of 7, 30, or 90 days.")
        end = utcnow().date()
        start = end - timedelta(days=int(args["days"]) - 1)
    elif "start" in args or "end" in args:
        try:
            start = date.fromisoformat(args.get("start", ""))
            end = date.fromisoformat(args.get("end", ""))
        except ValueError:
            raise BadRequest("Provide start and end as YYYY-MM-DD dates.") from None
        if start.isoformat() != args["start"] or end.isoformat() != args["end"]:
            raise BadRequest("Provide start and end as YYYY-MM-DD dates.")
        if start > end:
            raise BadRequest("Start date must be on or before end date.")
    else:
        return clause, params

    try:
        end_exclusive = end + timedelta(days=1)
    except OverflowError:
        raise BadRequest("End date is outside the supported range.") from None
    # Both supported timestamp separators sort after the YYYY-MM-DD prefix.
    return clause + " AND ts >= ? AND ts < ?", params + [start.isoformat(), end_exclusive.isoformat()]


def _query_visit_breakdowns(link_id, retention_clause, retention_params):
    """Aggregate top referrers, browsers, and operating systems in single SQL GROUP BY queries."""
    referrer_rows = query_db(
        """
        SELECT
            CASE
                WHEN referrer IS NULL OR TRIM(referrer) = '' OR LOWER(TRIM(referrer)) = 'no referrer'
                THEN 'Direct / No Referrer'
                ELSE TRIM(referrer)
            END as label,
            COUNT(*) as count
        FROM visits
        WHERE link_id = ?{retention_clause}
        GROUP BY label
        ORDER BY count DESC, label ASC
        LIMIT 10
        """.format(retention_clause=retention_clause),
        [link_id] + retention_params,
    )
    browser_rows = query_db(
        """
        SELECT
            CASE
                WHEN browser IS NULL OR TRIM(browser) = '' THEN 'Unknown'
                ELSE TRIM(browser)
            END as label,
            COUNT(*) as count
        FROM visits
        WHERE link_id = ?{retention_clause}
        GROUP BY label
        ORDER BY count DESC, label ASC
        LIMIT 10
        """.format(retention_clause=retention_clause),
        [link_id] + retention_params,
    )
    os_rows = query_db(
        """
        SELECT
            CASE
                WHEN os IS NULL OR TRIM(os) = '' THEN 'Unknown'
                ELSE TRIM(os)
            END as label,
            COUNT(*) as count
        FROM visits
        WHERE link_id = ?{retention_clause}
        GROUP BY label
        ORDER BY count DESC, label ASC
        LIMIT 10
        """.format(retention_clause=retention_clause),
        [link_id] + retention_params,
    )
    return (
        [dict(row) for row in referrer_rows],
        [dict(row) for row in browser_rows],
        [dict(row) for row in os_rows],
    )


@links_bp.route("/links/<code>")
@login_or_admin_required
def analytics(code):
    """Detailed analytics for a specific link"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity, log_admin_activity
    
    is_admin = bool(session.get(ADMIN_SESSION_KEY))
    try:
        link = query_db("SELECT * FROM links WHERE code = ?", [code], one=True)
        if not link or not _can_view_link_analytics(link):
            return "Link not found", 404

        retention_clause, retention_params = _analytics_visit_filter(link["user_id"])

        if g.get("user"):
            track_user_activity(g.user["id"], "view_analytics", f"Viewed analytics for link: {code}")
        elif is_admin:
             log_admin_activity("view_analytics", "link", link["id"], f"Viewed analytics for link {code}")

        # Get the behavior rule for this link
        behavior_rule = None
        if link["behavior_rule_id"]:
            behavior_rule = query_db("SELECT * FROM behavior_rules WHERE id = ?", [link["behavior_rule_id"]], one=True)
        
        if not behavior_rule:
            # Get user's default behavior rule (fallback to link owner's rule or g.user's)
            user_id = link["user_id"] or (g.user["id"] if g.user else None)
            if user_id:
                behavior_rule = query_db(
                    "SELECT * FROM behavior_rules WHERE user_id = ? AND is_default = 1",
                    [user_id], one=True
                )

        # Get the security profile for this link
        security_profile = None
        if link["security_profile_id"]:
            security_profile = query_db("SELECT * FROM security_profiles WHERE id = ?", [link["security_profile_id"]], one=True)
        
        if not security_profile:
            user_id = link["user_id"] or (g.user["id"] if g.user else None)
            if user_id:
                security_profile = query_db(
                    "SELECT * FROM security_profiles WHERE user_id = ? AND is_default = 1",
                    [user_id], one=True
                )

        visits = query_db(
            """
            SELECT ts, session_id, behavior, is_suspicious, region, device,
                   country, city, latitude, longitude, timezone, browser, os,
                   isp, hostname, org, referrer, user_agent, ip_hash, ip_address
            FROM visits
            WHERE link_id = ?{retention_clause}
            ORDER BY ts DESC
            LIMIT 200
            """.format(retention_clause=retention_clause),
            [link["id"]] + retention_params,
        )

        # Recalculate behavior classifications with custom rules
        now = utcnow()
        
        # Initialize rules before loop to ensure they exist even if visits is empty
        if behavior_rule:
            returning_window_hours = behavior_rule["returning_window_hours"]
            interested_threshold = behavior_rule["interested_threshold"]
            engaged_threshold = behavior_rule["engaged_threshold"]
        else:
            returning_window_hours = RETURNING_WINDOW_HOURS
            interested_threshold = 2
            engaged_threshold = MULTI_CLICK_THRESHOLD

        # Charts and attention use the full selected range. Only keep session
        # counters for the displayed rows, including their older visits.
        visits_raw = query_db(
            "SELECT ts, session_id, ip_hash, is_suspicious FROM visits "
            "WHERE link_id = ?" + retention_clause + " ORDER BY ts ASC",
            [link["id"]] + retention_params,
        )
        displayed = {visit["session_id"] for visit in visits}
        session_counts = Counter()
        recent_counts = Counter()
        suspicious_count = 0
        local_days = []
        local_hours = []
        seven_days_ago = now - timedelta(days=7)
        fourteen_days_ago = now - timedelta(days=14)
        current_clicks = 0
        previous_clicks = 0
        current_visitors = set()
        previous_visitors = set()
        for row in visits_raw:
            timestamp = parse_visit_timestamp(row["ts"])
            local_days.append(timestamp.weekday())
            local_hours.append(timestamp.hour)
            suspicious_count += row["is_suspicious"] == 1
            if timestamp >= seven_days_ago:
                current_clicks += 1
                if row["ip_hash"]:
                    current_visitors.add(row["ip_hash"])
            elif timestamp >= fourteen_days_ago:
                previous_clicks += 1
                if row["ip_hash"]:
                    previous_visitors.add(row["ip_hash"])
            sid = row["session_id"]
            if sid in displayed:
                session_counts[sid] += 1
                age = (now - timestamp).total_seconds()
                if age < returning_window_hours * 3600:
                    recent_counts[sid] += 1

        recalculated_visits = []
        for visit in visits:
            updated_visit = dict(visit)
            sid = updated_visit.pop("session_id")
            # Reclassify
            if session_counts[sid] >= engaged_threshold:
                new_behavior = "Highly engaged"
            elif recent_counts[sid] >= interested_threshold:
                new_behavior = "Interested"
            else:
                new_behavior = "Curious"
            
            # Create updated visit dict
            updated_visit["behavior"] = new_behavior
            recalculated_visits.append(updated_visit)

        # Calculate unique user behavior
        # Group visits by ip_hash to analyze user behavior
        user_behaviors = query_db(
            """
            SELECT 
                ip_hash,
                COUNT(*) as total_visits,
                SUM(CASE WHEN ts >= datetime('now', '-' || ? || ' hours') THEN 1 ELSE 0 END) as recent_visits
            FROM visits
            WHERE link_id = ?{retention_clause}
            GROUP BY ip_hash
            """.format(retention_clause=retention_clause),
            [returning_window_hours if behavior_rule else RETURNING_WINDOW_HOURS, link["id"]] + retention_params
        )

        curious_users = 0
        interested_users = 0
        engaged_users = 0

        for user in user_behaviors:
            is_engaged = user["total_visits"] >= (behavior_rule["engaged_threshold"] if behavior_rule else MULTI_CLICK_THRESHOLD)
            is_interested = user["recent_visits"] >= (behavior_rule["interested_threshold"] if behavior_rule else 2)
            
            if is_engaged:
                engaged_users += 1
            elif is_interested:
                interested_users += 1
            else:
                curious_users += 1

        # Process daily distribution (Mon=0...Sun=6)
        day_names_sun = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']
        day_counts = Counter(local_days)
        daily_data = []
        # Map Python's 0=Mon...6=Sun to display 0=Sun...6=Sat
        ordered_indices = [6, 0, 1, 2, 3, 4, 5]
        for i, idx in enumerate(ordered_indices):
            daily_data.append({"day": day_names_sun[i], "count": day_counts.get(idx, 0)})
        
        # Process hourly distribution (0-23)
        hour_counts = Counter(local_hours)
        hourly_data = []
        for h in range(24):
            hourly_data.append({"hour": h, "count": hour_counts.get(h, 0)})

        # Fix: Total visits is now the sum of valid processed visits (same as graph)
        total_visits = len(local_days)

        # user_behaviors already has one row per distinct IP hash.
        unique_visitors = len(user_behaviors)

        # Update totals dictionary with USER counts instead of VISIT counts
        curious_count = curious_users
        interested_count = interested_users
        engaged_count = engaged_users

        totals = {
            "total": total_visits,
            "unique_visitors": unique_visitors,
            "suspicious": suspicious_count,
            "curious": curious_count,
            "interested": interested_count,
            "engaged": engaged_count,
            "clicks_trend": _compute_week_trend(current_clicks, previous_clicks),
            "visitors_trend": _compute_week_trend(len(current_visitors), len(previous_visitors)),
        }
        
        # Get region distribution (grouped by continent) - using COUNT(*) for total clicks
        region_data_raw = query_db(
            """
            SELECT 
                CASE 
                    WHEN country IS NOT NULL AND country != 'Unknown' THEN country
                    ELSE region 
                END as location,
                COUNT(*) as count
            FROM visits
            WHERE link_id = ?{retention_clause}
              AND (country IS NOT NULL OR region IS NOT NULL)
            GROUP BY location
            ORDER BY count DESC
            """.format(retention_clause=retention_clause),
            [link["id"]] + retention_params,
        )
        
        # Group countries into continents
        continent_counts = {}
        for row in region_data_raw:
            continent = country_to_continent(row['location'])
            if continent in continent_counts:
                continent_counts[continent] += row['count']
            else:
                continent_counts[continent] = row['count']
        
        # Convert back to list format for template
        region_data = [{'location': continent, 'count': count} 
                      for continent, count in sorted(continent_counts.items(), 
                                                   key=lambda x: x[1], reverse=True)]

        # Get city distribution - using COUNT(*) for total clicks
        city_data = query_db(
            """
            SELECT city, country, COUNT(*) as count 
            FROM visits
            WHERE link_id = ?{retention_clause}
              AND city IS NOT NULL AND city != 'Unknown'
            GROUP BY city, country
            ORDER BY count DESC
            LIMIT 20
            """.format(retention_clause=retention_clause),
            [link["id"]] + retention_params
        )

        # Get ISP distribution - using COUNT(*) for total clicks
        isp_counts_raw = query_db(
            """
            SELECT isp, COUNT(*) as count
            FROM visits
            WHERE link_id = ?{retention_clause}
            GROUP BY isp
            """.format(retention_clause=retention_clause),
            [link["id"]] + retention_params
        )
        
        normalized_isp_counts = {}
        for row in isp_counts_raw:
            provider = normalize_isp(row['isp'])
            # Aggregate counts for normalized names
            normalized_isp_counts[provider] = normalized_isp_counts.get(provider, 0) + row['count']
        
        # Convert to list of dicts for template, sorted by count
        isp_data = [
            {'provider': k, 'count': v} 
            for k, v in sorted(normalized_isp_counts.items(), key=lambda x: x[1], reverse=True)
        ][:10]

        # Get device distribution - using COUNT(*) for total clicks
        device_data = query_db(
            """
            SELECT device, COUNT(*) as count
            FROM visits
            WHERE link_id = ?{retention_clause} AND device IS NOT NULL
            GROUP BY device
            """.format(retention_clause=retention_clause),
            [link["id"]] + retention_params,
        )



        # Calculate weekend vs weekday insight
        weekday_total = sum(day_counts.get(i, 0) for i in range(5)) # Mon-Fri
        weekend_total = sum(day_counts.get(i, 0) for i in range(5, 7)) # Sat-Sun
        weekday_avg = weekday_total / 5.0
        weekend_avg = weekend_total / 2.0
        
        weekend_insight = ""
        if weekday_total > 0 and weekend_total > 0:
            weekend_percentage = ((weekend_avg - weekday_avg) / weekday_avg) * 100
            if weekend_percentage > 20:
                weekend_insight = f"Weekend traffic shows {abs(weekend_percentage):.0f}% increase compared to weekdays, suggesting consumer-focused audience behavior."
            elif weekend_percentage < -20:
                weekend_insight = f"Weekday traffic shows {abs(weekend_percentage):.0f}% increase compared to weekends, suggesting business-focused audience behavior."
            else:
                weekend_insight = "Traffic is fairly consistent between weekdays and weekends."
        else:
            weekend_insight = "Gathering engagement pattern data..."

        trust = trust_score(link["id"], visit_filter=(retention_clause, retention_params))
        
        attention = attention_decay(visits_raw)

        # Use the same visitor identity as the detail summary.
        country_data_raw = query_db(
            """
            SELECT country, COUNT(DISTINCT ip_hash) as count
            FROM visits
            WHERE link_id = ?{retention_clause}
              AND country IS NOT NULL AND country NOT IN ('', 'Unknown')
            GROUP BY country
            ORDER BY count DESC
            """.format(retention_clause=retention_clause),
            [link["id"]] + retention_params,
        )
        # Create a simple list of dicts {country: "USA", count: 10}
        country_data = [{'country': row['country'], 'count': row['count']} for row in country_data_raw]

        referrer_data, browser_data, os_data = _query_visit_breakdowns(
            link["id"], retention_clause, retention_params
        )

        analytics_payload = {
            "totals": {"total": total_visits, "unique_visitors": unique_visitors},
            "intent": {
                "curious": curious_count,
                "interested": interested_count,
                "engaged": engaged_count
            },
            "quality": {
                "human": total_visits - suspicious_count,
                "suspicious": suspicious_count
            },
            "attention": attention,
            "hourly": hourly_data,
            "daily": daily_data,
            "region": region_data,
            "country": country_data,  # Included new country data
            "cities": [dict(row) for row in city_data],
            "device": [dict(row) for row in device_data],
            "isp": [dict(row) for row in isp_data],
            "referrer": referrer_data,
            "browser": browser_data,
            "os": os_data,
            "weekend_insight": weekend_insight
        }
        
        # Prepare detailed visitor list for Grabify-like log
        detailed_visitors = []
        for visit in recalculated_visits[:50]:  # Limit to 50 most recent
            # Use real IP address if available, otherwise fallback to hashed IP (masked)
            ip_display = visit.get('ip_address')
            if not ip_display or ip_display == 'unknown':
                 ip_display = f"hashed: {visit.get('ip_hash', '')[-8:]}" if visit.get('ip_hash') else 'N/A'

            visitor = {
                'timestamp': visit.get('ts', ''),
                'ip_address': ip_display,
                'country': visit.get('country', 'Unknown'),
                'city': visit.get('city', 'Unknown'),
                'region': visit.get('region', 'Unknown'),
                'browser': visit.get('browser') or 'Unknown',
                'os': visit.get('os', 'Unknown'),
                'device': visit.get('device', 'Unknown'),
                'user_agent': visit.get('user_agent', 'Unknown'),
                'referrer': visit.get('referrer', 'no referrer'),
                'isp': visit.get('isp') or 'Unknown',
                'hostname': visit.get('hostname', 'Unknown'),
                'org': visit.get('org', 'Unknown'),
                'timezone': visit.get('timezone', 'Unknown'),
                'latitude': visit.get('latitude'),
                'longitude': visit.get('longitude'),
                'behavior': visit.get('behavior', 'Unknown'),
                'is_suspicious': visit.get('is_suspicious', False)
            }
            detailed_visitors.append(visitor)

        return render_template(
            "analytics.html",
            day_presets=ANALYTICS_DAY_PRESETS,
            date_args={k: request.args[k] for k in ("days", "start", "end") if k in request.args},
            link=link,
            visits=recalculated_visits,
            totals=totals,
            trust=trust,
            attention=attention,
            region_data=region_data,
            city_data=city_data,
            device_data=device_data,
            hourly_data=hourly_data,
            daily_data=daily_data,
            weekend_insight=weekend_insight,
            analytics_payload=analytics_payload,
            behavior_rule=behavior_rule,
            detailed_visitors=detailed_visitors,
            isp_data=isp_data,
            referrer_data=referrer_data,
            browser_data=browser_data,
            os_data=os_data,
            is_admin=is_admin,
            security_profile=security_profile,
        )
    except BadRequest:
        raise
    except Exception as e:
        import traceback
        traceback.print_exc()
        flash(f"Error loading analytics: {str(e)}", "danger")
        return redirect(url_for("main.index"))


OVERVIEW_FILTER_STATES = ("Active", "High Interest", "Decaying", "Inactive", PAUSED_STATE)
OVERVIEW_FILTER_RULES = ("standard", "progression", "password_protected")


def _build_overview_link_filters(user_id, search, state, behavior_rule, table_alias=""):
    """Build parameterized SQL WHERE clause and params for overview link filters."""
    prefix = f"{table_alias}." if table_alias else ""
    clauses = [f"{prefix}user_id = ?"]
    params = [user_id]
    if search:
        pattern = escape_like_pattern(search)
        clauses.append(
            f"(LOWER({prefix}code) LIKE LOWER(?) ESCAPE '!' OR LOWER({prefix}primary_url) LIKE LOWER(?) ESCAPE '!')"
        )
        params.extend([pattern, pattern])
    if state == PAUSED_STATE:
        clauses.append(f"({prefix}manually_paused = 1 OR {prefix}state = ?)")
        params.append(state)
    elif state:
        clauses.append(f"{prefix}state = ? AND COALESCE({prefix}manually_paused, 0) = 0")
        params.append(state)
    if behavior_rule:
        clauses.append(f"{prefix}behavior_rule = ?")
        params.append(behavior_rule)
    return " AND ".join(clauses), params


def _safe_excel_cell(value):
    """Neutralize spreadsheet formulas and escape HTML for Excel HTML export cells."""
    text = "" if value is None else str(value)
    return html.escape(str(sanitize_csv_cell(text)), quote=True)


@links_bp.route("/links/<int:link_id>/check-health", methods=["POST"])
@login_required
def check_link_health(link_id):
    """Run an SSRF-checked destination health probe for an owned link."""
    wants_json = (
        request.headers.get("X-Requested-With") == "XMLHttpRequest"
        or request.is_json
        or request.accept_mimetypes.best == "application/json"
    )
    link = query_db(
        "SELECT id, code, primary_url, user_id FROM links WHERE id = ?",
        [link_id],
        one=True,
    )
    if not link:
        if wants_json:
            return jsonify({"success": False, "message": "Link not found"}), 404
        flash("Link not found", "danger")
        return redirect(url_for("links.analytics_overview"))

    if link["user_id"] != g.user["id"]:
        if wants_json:
            return jsonify({"success": False, "message": "Unauthorized"}), 403
        flash("You do not have permission to check this link.", "danger")
        return redirect(url_for("links.analytics_overview"))

    result = check_link_health_by_id(link_id, app_hosts=get_request_app_hosts())
    status = result["health_status"]
    http_status = result["last_http_status"]
    status_detail = f" (HTTP {http_status})" if http_status is not None else ""
    message = f"Link '{link['code']}' is {status}{status_detail}."

    if wants_json:
        return jsonify({"success": True, "message": message, **result}), 200

    category = "success" if status == "healthy" else ("danger" if status == "broken" else "warning")
    flash(message, category)
    return redirect(url_for("links.analytics_overview"))


def _overview_sort():
    return "clicks" if request.args.get("sort") == "clicks" else "newest"


def _overview_links(where, params, retention, sort, *, limit=None, offset=0):
    """Fetch matching links with retained click counts, optionally paginated."""
    retention_clause, retention_params = retention
    order = "clicks DESC, " if sort == "clicks" else ""
    sql = f"""
        SELECT l.id, l.code, l.primary_url, l.returning_url, l.cta_url,
               l.behavior_rule, l.state, l.created_at, l.preview_title,
               l.preview_description, l.preview_image, l.behavior_rule_id,
               l.expires_at, l.auto_disabled, l.max_clicks,
               l.health_status, l.last_http_status, l.last_health_check_at,
               COALESCE(l.manually_paused, 0) AS manually_paused,
               (SELECT COUNT(*) FROM visits v
                WHERE v.link_id = l.id{retention_clause}) AS clicks
        FROM links l WHERE {where}
        ORDER BY {order}l.created_at DESC, l.id DESC
    """
    bindings = retention_params + params
    if limit is not None:
        sql += " LIMIT ? OFFSET ?"
        bindings.extend([limit, offset])
    return query_db(sql, bindings)


@links_bp.route("/analytics-overview")
@login_required
def analytics_overview():
    """Analytics overview dashboard"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    user_id = g.user["id"]
    search = request.args.get("q", "").strip()
    state = request.args.get("state", "").strip()
    behavior_rule = request.args.get("behavior_rule", "").strip()
    per_page = request.args.get("per_page", 25, type=int)
    if per_page not in (10, 25, 50, 100):
        per_page = 25
    page = max(1, request.args.get("page", 1, type=int))
    states = OVERVIEW_FILTER_STATES
    rules = OVERVIEW_FILTER_RULES
    sort = _overview_sort()
    where, params = _build_overview_link_filters(user_id, search, state, behavior_rule, table_alias="l")
    retention = visit_retention_clause(user_id, column="v.ts")
    filtered_count = query_db(
        "SELECT COUNT(*) AS count FROM links l WHERE " + where, params, one=True
    )["count"]
    total_pages = max(1, (filtered_count + per_page - 1) // per_page)
    page = min(page, total_pages)
    offset = (page - 1) * per_page
    links = _overview_links(where, params, retention, sort, limit=per_page, offset=offset)

    # Get link status distribution for chart
    link_stats = query_db(
        """
        SELECT state, COUNT(*) as count
        FROM links
        WHERE user_id = ?
        GROUP BY state
        """,
        [g.user["id"]],
    )
    
    # Account totals remain independent of pagination and filters.
    retention_clause, retention_params = retention
    account_visits = (
        " FROM visits v JOIN links l ON v.link_id = l.id "
        "WHERE l.user_id = ?" + retention_clause
    )
    account_params = [user_id] + retention_params
    totals = query_db(
        "SELECT COUNT(*) AS clicks, COUNT(DISTINCT v.session_id) AS visitors" + account_visits,
        account_params,
        one=True,
    )
    total_clicks = totals["clicks"]
    unique_visitors = totals["visitors"]

    link_click_stats = {link["id"]: {"clicks": link["clicks"]} for link in links}
    daily = query_db(
        "SELECT substr(v.ts, 1, 10) AS date, COUNT(*) AS count" + account_visits
        + " GROUP BY date ORDER BY date",
        account_params,
    )

    # Prepare chart data
    chart_data = {
        "linkStats": [{"state": row["state"], "count": row["count"]} for row in link_stats],
        "dailyClicks": [dict(row) for row in daily],
    }
    
    # Track analytics overview view
    track_user_activity(g.user["id"], "view_analytics_overview", "Viewed analytics overview")
    
    return render_template(
        "analytics_overview.html",
        links=links,
        chart_data=chart_data,
        total_clicks=total_clicks,
        unique_visitors=unique_visitors,
        link_stats=link_click_stats,
        total_links=sum(row['count'] for row in link_stats),
        status_counts={row['state']: row['count'] for row in link_stats},
        filtered_count=filtered_count, page=page, per_page=per_page,
        total_pages=total_pages, offset=offset, search=search,
        state=state, behavior_rule=behavior_rule, states=states, rules=rules, sort=sort,
    )

@links_bp.route("/links/<code_id>/csv")
@login_or_admin_required
def export_csv(code_id):
    """Export link analytics as CSV.

    Hourly click counts default to UTC (``Hourly (UTC)``) so they match the
    ``hourly_data`` series built by ``analytics()``. Pass ``?tz=visitor`` to
    bucket visits in each visitor's stored timezone (``Hourly (Visitor Local Time)``)
    or pass a valid IANA zone name like ``?tz=Asia/Kolkata``; invalid values
    safely fall back to UTC.
    """
    link = query_db("SELECT * FROM links WHERE code = ?", [code_id], one=True)

    if not link or not _can_view_link_analytics(link):
        return "Link not found", 404

    retention_clause, retention_params = _analytics_visit_filter(link["user_id"])

    # Reuse aggregation logic (simplified for export)
    # Note: In a production app, we would refactor this common logic into helper functions.
    # For now, we will query fresh data to ensure accuracy.
    
    # 1. Totals & Intent
    totals = query_db("""
        SELECT 
            COUNT(*) as total,
            SUM(is_suspicious) as suspicious,
            SUM(CASE WHEN behavior = 'Curious' THEN 1 ELSE 0 END) as curious,
            SUM(CASE WHEN behavior = 'Interested' THEN 1 ELSE 0 END) as interested,
            SUM(CASE WHEN behavior = 'Highly engaged' THEN 1 ELSE 0 END) as engaged
        FROM visits WHERE link_id = ?{retention_clause}
    """.format(retention_clause=retention_clause),
    [link["id"]] + retention_params, one=True)
    
    # 2. Region (using continent data for better grouping)
    region_data_raw = query_db(
        """
        SELECT 
            CASE 
                WHEN country IS NOT NULL AND country != 'Unknown' THEN country
                ELSE region 
            END as location,
            COUNT(*) as count
        FROM visits
        WHERE link_id = ?{retention_clause}
          AND (country IS NOT NULL OR region IS NOT NULL)
        GROUP BY location
        ORDER BY count DESC
        """.format(retention_clause=retention_clause),
        [link["id"]] + retention_params
    )
    
    # Group countries into continents for CSV
    continent_counts = {}
    for row in region_data_raw:
        continent = country_to_continent(row['location'])
        if continent in continent_counts:
            continent_counts[continent] += row['count']
        else:
            continent_counts[continent] = row['count']
    
    region_data = [{'location': continent, 'count': count} 
                  for continent, count in sorted(continent_counts.items(), 
                                               key=lambda x: x[1], reverse=True)]

    # 2b. City data
    city_data = query_db(
        """
        SELECT city, country, COUNT(*) as count 
        FROM visits
        WHERE link_id = ?{retention_clause}
          AND city IS NOT NULL AND city != 'Unknown'
        GROUP BY city, country
        ORDER BY count DESC
        """.format(retention_clause=retention_clause),
        [link["id"]] + retention_params
    )
    
    # 3. Device
    device_data = query_db(
        "SELECT device, COUNT(*) as count FROM visits WHERE link_id = ?"
        + retention_clause + " GROUP BY device",
        [link["id"]] + retention_params,
    )
    
    # 4. Hourly distribution (defaults to UTC to match analytics(); optional ?tz= override)
    hourly_raw = query_db(
        "SELECT ts, timezone FROM visits WHERE link_id = ?" + retention_clause,
        [link["id"]] + retention_params,
    )
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    tz_param = (request.args.get("tz") or "").strip()
    target_tz = timezone.utc
    use_visitor_tz = False
    hourly_label = "Hourly (UTC)"

    if tz_param.lower() == "visitor":
        use_visitor_tz = True
        hourly_label = "Hourly (Visitor Local Time)"
    elif tz_param and tz_param.upper() != "UTC":
        try:
            target_tz = ZoneInfo(tz_param)
            hourly_label = f"Hourly ({tz_param})"
        except (ZoneInfoNotFoundError, ValueError):
            target_tz = timezone.utc
            hourly_label = "Hourly (UTC)"

    bucketed_hours = []
    for row in hourly_raw:
        try:
            ts_str = row["ts"]
            if isinstance(ts_str, str) and ts_str.endswith("Z"):
                ts_str = ts_str[:-1] + "+00:00"
            dt = datetime.fromisoformat(ts_str)
            dt_utc = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
            if use_visitor_tz:
                tz_name = row["timezone"] or "UTC"
                try:
                    row_tz = ZoneInfo(tz_name)
                except (ZoneInfoNotFoundError, ValueError):
                    row_tz = timezone.utc
            else:
                row_tz = target_tz

            bucketed_hours.append(dt_utc.astimezone(row_tz).hour)
        except (TypeError, ValueError):
            pass
    hour_counts = Counter(bucketed_hours)

    # Build CSV
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['Category', 'Key', 'Value'])
    
    # Helper to treat None as 0
    val = lambda x: x if x is not None else 0

    # Summary
    if totals:
        total_clicks = val(totals['total'])
        suspicious_count = val(totals['suspicious'])
        writer.writerow(['Summary', 'Total Clicks', total_clicks])
        writer.writerow(['Summary', 'Human Traffic', total_clicks - suspicious_count])
        writer.writerow(['Summary', 'Suspicious', suspicious_count])
    else:
        # Should not happen given COUNT(*), but safety first
        writer.writerow(['Summary', 'Total Clicks', 0])
        writer.writerow(['Summary', 'Human Traffic', 0])
        writer.writerow(['Summary', 'Suspicious', 0])
    
    # Region
    for r in region_data:
        writer.writerow(['Continent', sanitize_csv_cell(r['location']), r['count']])
    
    # Cities
    for c in city_data:
        city_country = f"{c['city']}, {c['country']}" if c['country'] else c['city']
        writer.writerow(['City', sanitize_csv_cell(city_country), c['count']])
        
    # Device
    for d in device_data:
        writer.writerow(['Device', sanitize_csv_cell(d['device']), d['count']])

    referrer_data, browser_data, os_data = _query_visit_breakdowns(
        link["id"], retention_clause, retention_params
    )
    for r in referrer_data:
        writer.writerow(['Referrer', sanitize_csv_cell(r['label']), r['count']])
    for b in browser_data:
        writer.writerow(['Browser', sanitize_csv_cell(b['label']), b['count']])
    for o in os_data:
        writer.writerow(['OS', sanitize_csv_cell(o['label']), o['count']])
        
    # Hourly
    for h in sorted(hour_counts):
        writer.writerow([hourly_label, f"{h}:00", hour_counts[h]])

    # Track CSV export activity
    if g.user:
        from admin_panel import track_user_activity
        track_user_activity(g.user["id"], "export_analytics", f"Exported analytics (CSV) for link: {code_id}")

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-disposition": f"attachment; filename=analytics_{code_id}.csv"}
    )


def _resolve_api_analytics_actor():
    """Authenticate an API analytics export via session cookie, admin session, or Bearer API key.

    Returns ``(actor_user_id, is_admin, error_response, rate_limit_headers)``.
    Bearer requests share the per-key ``api_limiter`` quota with ``/api/v1/*``
    so export calls cannot bypass an exhausted API key allowance.
    """
    is_admin = bool(session.get(ADMIN_SESSION_KEY))
    user = g.get("user")
    if user:
        return user["id"], is_admin, None, {}
    if is_admin:
        return None, True, None, {}

    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        raw_token = auth_header[7:].strip()
        if not raw_token:
            return None, False, (jsonify({"error": "Authentication required"}), 401), {}
        candidate_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        key_row = query_db(
            "SELECT id, user_id, key_hash, revoked_at FROM api_keys WHERE key_hash = ?",
            [candidate_hash],
            one=True,
        )
        if not key_row or not hmac.compare_digest(key_row["key_hash"], candidate_hash):
            return None, False, (jsonify({"error": "Invalid API key"}), 401), {}
        if key_row["revoked_at"] is not None:
            return None, False, (jsonify({"error": "API key has been revoked"}), 401), {}

        rate_limit_headers = {}
        limiter = current_app.extensions.get("api_limiter")
        if limiter is not None:
            allowed, limit, remaining, retry_after = limiter.check_and_record(key_row["id"])
            rate_limit_headers = {
                "X-RateLimit-Limit": str(limit),
                "X-RateLimit-Remaining": str(remaining),
            }
            if not allowed:
                unit = "second" if retry_after == 1 else "seconds"
                response = jsonify({
                    "error": f"Rate limit exceeded. Please try again in {retry_after} {unit}.",
                    "retry_after": retry_after,
                })
                response.headers["Retry-After"] = str(retry_after)
                for header_name, header_value in rate_limit_headers.items():
                    response.headers[header_name] = header_value
                return None, False, (response, 429), rate_limit_headers

        execute_db(
            "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
            [utcnow().isoformat(), key_row["id"]],
        )
        return key_row["user_id"], False, None, rate_limit_headers

    return None, False, (jsonify({"error": "Authentication required"}), 401), {}


def _find_link_by_code_or_id(code_or_id):
    """Look up a link by short code first, falling back to positive integer ID."""
    key = (code_or_id or "").strip()
    if not key:
        return None
    link = query_db("SELECT * FROM links WHERE code = ?", [key], one=True)
    if link:
        return link
    if key.isascii() and key.isdigit():
        numeric_id = int(key)
        if 1 <= numeric_id <= (1 << 63) - 1:
            return query_db("SELECT * FROM links WHERE id = ?", [numeric_id], one=True)
    return None


def _safe_csv_filename_part(value, fallback="link"):
    """Sanitize a link identifier for safe inclusion in Content-Disposition filenames."""
    cleaned = re.sub(r"[^A-Za-z0-9_-]+", "-", str(value or "")).strip("-")
    return cleaned or fallback


def _format_csv_cell(value):
    """Convert a database field to a formula-safe CSV string value."""
    if value is None:
        return ""
    return sanitize_csv_cell(str(value))


@links_bp.route("/api/links/<code_or_id>/export-csv", methods=["GET"])
def api_export_link_analytics_csv(code_or_id):
    """Export per-click analytics for a single link as an RFC 4180 CSV file."""
    actor_user_id, is_admin, auth_error, rate_limit_headers = _resolve_api_analytics_actor()
    if auth_error is not None:
        return auth_error

    def with_rate_limit_headers(response, status):
        for header_name, header_value in rate_limit_headers.items():
            response.headers[header_name] = header_value
        return response, status

    link = _find_link_by_code_or_id(code_or_id)
    if not link:
        return with_rate_limit_headers(jsonify({"error": "Link not found"}), 404)

    if not is_admin and link["user_id"] != actor_user_id:
        return with_rate_limit_headers(jsonify({"error": "Forbidden"}), 403)

    try:
        retention_clause, retention_params = _analytics_visit_filter(link["user_id"])
    except BadRequest as exc:
        return with_rate_limit_headers(jsonify({"error": exc.description}), 400)
    visits = query_db(
        """
        SELECT ts, referrer, user_agent, browser, os, country
        FROM visits
        WHERE link_id = ?{retention_clause}
        ORDER BY ts DESC, id DESC
        """.format(retention_clause=retention_clause),
        [link["id"]] + retention_params,
    )

    output = io.StringIO(newline="")
    writer = csv.writer(output, dialect="excel", lineterminator="\r\n")
    writer.writerow(["Timestamp", "Referrer", "User Agent", "Browser", "OS", "Country"])
    for visit in visits:
        writer.writerow([
            _format_csv_cell(visit["ts"]),
            _format_csv_cell(visit["referrer"]),
            _format_csv_cell(visit["user_agent"]),
            _format_csv_cell(visit["browser"]),
            _format_csv_cell(visit["os"]),
            _format_csv_cell(visit["country"]),
        ])

    from admin_panel import log_admin_activity, track_user_activity

    if actor_user_id is not None:
        track_user_activity(
            actor_user_id,
            "export_analytics",
            f"Exported click analytics (CSV) for link: {link['code']}",
        )
    elif is_admin:
        log_admin_activity(
            "export_analytics",
            "link",
            link["id"],
            f"Exported click analytics (CSV) for link: {link['code']}",
        )

    safe_code = _safe_csv_filename_part(link["code"], fallback=str(link["id"]))
    filename = f"link-analytics-{safe_code}.csv"
    return Response(
        output.getvalue(),
        status=200,
        mimetype="text/csv",
        headers={
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            **rate_limit_headers,
        },
    )


@links_bp.route("/links/<code_id>/export-excel")
@login_or_admin_required
def export_link_analytics_excel(code_id):
    """Export detailed visitor log as Excel"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity, log_admin_activity
    
    try:
        link = query_db("SELECT * FROM links WHERE code = ?", [code_id], one=True)
        if not link or not _can_view_link_analytics(link):
            return "Link not found", 404

        retention_clause, retention_params = _analytics_visit_filter(link["user_id"])

        # Use the same unique visitor logic as the analytics route
        visits = query_db(
            """
            SELECT ts, ip_address, country, city, browser, isp, hostname, org, timezone, device, behavior, is_suspicious, latitude, longitude, user_agent, referrer
            FROM visits
            WHERE link_id = ?{retention_clause}
            ORDER BY ts DESC
            """.format(retention_clause=retention_clause),
            [link["id"]] + retention_params,
        )
        
        # Escape helper for HTML-formatted Excel export (#18)
        def _esc(value):
            return html.escape(str(value), quote=True)

        # Create Excel content using HTML table format
        html_content = f"""
        <html>
        <head>
            <meta charset="utf-8">
            <style>
                table {{ border-collapse: collapse; width: 100%; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; font-size: 10pt; }}
                th {{ background-color: #f2f2f2; font-weight: bold; }}
                .center {{ text-align: center; }}
                .header {{ background-color: #333; color: white; padding: 15px; margin-bottom: 20px; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h2>Detailed Visitor Log - {_esc(link['code'])}</h2>
                <p>Original URL: {_esc(link['primary_url'])}</p>
                <p>Generated on: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
                <p>Total Records: {len(visits)}</p>
            </div>
            <table>
                <tr>
                    <th>Srno</th>
                    <th>Time (UTC)</th>
                    <th>IP Address</th>
                    <th>Country</th>
                    <th>City</th>
                    <th>Browser</th>
                    <th>ISP</th>
                    <th>Coordinate</th>
                </tr>
        """
        
        # Add data rows
        for i, v in enumerate(visits, 1):
            # Normalize ISP for the export as well
            provider = normalize_isp(v['isp'])
            
            # Format coordinate
            coordinate = f"{v['latitude']}, {v['longitude']}" if v['latitude'] and v['longitude'] else "N/A"
            
            html_content += f"""
                <tr>
                    <td class="center">{i}</td>
                    <td>{_esc(str(v['ts'])[:19])}</td>
                    <td>{_esc(v['ip_address'])}</td>
                    <td>{_esc(v['country'])}</td>
                    <td>{_esc(v['city'])}</td>
                    <td>{_esc(v['browser'])}</td>
                    <td>{_esc(provider)}</td>
                    <td>{_esc(coordinate)}</td>
                </tr>
            """
        
        html_content += """
            </table>
        </body>
        </html>
        """
        
        # Track Excel export activity
        if g.get("user"):
            track_user_activity(g.user["id"], "export_analytics", f"Exported detailed visitor log (Excel) for link: {code_id}")
        else:
            log_admin_activity("export_analytics", "link", link["id"], f"Exported detailed visitor log (Excel) for link: {code_id}")

        safe_code = secure_filename(str(code_id)) or "export"
        return Response(
            html_content,
            mimetype="application/vnd.ms-excel",
            headers={
                "Content-disposition": f"attachment; filename=visitor_log_{safe_code}.xls",
                "Content-Type": "application/vnd.ms-excel; charset=utf-8"
            }
        )
    except BadRequest:
        raise
    except Exception as e:
        import traceback
        traceback.print_exc()
        return f"Export Error: {html.escape(str(e), quote=True)}", 500


@links_bp.route("/analytics-overview/export-csv")
@login_required
def export_analytics_overview_csv():
    """Download one row per matching link, including links with zero retained visits."""
    from admin_panel import track_user_activity

    user_id = g.user["id"]
    where, params = _build_overview_link_filters(
        user_id, request.args.get("q", "").strip(), request.args.get("state", "").strip(),
        request.args.get("behavior_rule", "").strip(), table_alias="l",
    )
    links = _overview_links(where, params, visit_retention_clause(user_id, column="v.ts"), _overview_sort())
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["Code", "Rule", "State", "Clicks", "Primary URL", "Returning URL", "CTA URL", "Created At"])
    for link in links:
        state = PAUSED_STATE if link["manually_paused"] else link["state"]
        writer.writerow(_format_csv_cell(value) for value in (
            link["code"], link["behavior_rule"], state, link["clicks"], link["primary_url"],
            link["returning_url"], link["cta_url"], link["created_at"],
        ))
    track_user_activity(g.user["id"], "export_analytics", f"Exported analytics overview (CSV) with {len(links)} links")
    return Response(output.getvalue(), mimetype="text/csv", headers={
        "Content-Disposition": "attachment; filename=analytics_overview.csv",
    })


@links_bp.route("/analytics-overview/export-excel")
@login_required
def export_analytics_overview_excel():
    """Export filtered analytics overview summary as Excel."""
    from admin_panel import track_user_activity

    user_id = g.user["id"]
    search = request.args.get("q", "").strip()
    state = request.args.get("state", "").strip()
    behavior_rule = request.args.get("behavior_rule", "").strip()

    where, params = _build_overview_link_filters(user_id, search, state, behavior_rule)
    links = query_db(
        """SELECT id, code, primary_url, returning_url, cta_url,
                  behavior_rule, state, created_at,
                  COALESCE(manually_paused, 0) AS manually_paused
           FROM links WHERE """
        + where
        + " ORDER BY created_at DESC, id DESC",
        params,
    )

    clicks_by_link = {link["id"]: 0 for link in links}
    if links:
        joined_where, joined_params = _build_overview_link_filters(
            user_id, search, state, behavior_rule, table_alias="l"
        )
        retention_clause, retention_params = visit_retention_clause(
            user_id, column="v.ts"
        )
        click_rows = query_db(
            "SELECT v.link_id, COUNT(*) AS clicks "
            "FROM visits v JOIN links l ON v.link_id = l.id "
            f"WHERE {joined_where}{retention_clause} "
            "GROUP BY v.link_id",
            joined_params + retention_params,
        )
        for row in click_rows:
            if row["link_id"] in clicks_by_link:
                clicks_by_link[row["link_id"]] = row["clicks"]

    generated_at = utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
    rows_html = []
    for index, link in enumerate(links, 1):
        display_state = PAUSED_STATE if link["manually_paused"] else link["state"]
        click_count = clicks_by_link.get(link["id"], 0)
        rows_html.append(
            f"""
                <tr>
                    <td class="center">{index}</td>
                    <td>{_safe_excel_cell(link["code"])}</td>
                    <td>{_safe_excel_cell(link["behavior_rule"])}</td>
                    <td>{_safe_excel_cell(display_state)}</td>
                    <td>{click_count}</td>
                    <td>{_safe_excel_cell(link["primary_url"])}</td>
                    <td>{_safe_excel_cell(link["returning_url"])}</td>
                    <td>{_safe_excel_cell(link["cta_url"])}</td>
                    <td>{_safe_excel_cell(link["created_at"])}</td>
                </tr>"""
        )

    html_content = f"""
        <html>
        <head>
            <meta charset="utf-8">
            <style>
                table {{ border-collapse: collapse; width: 100%; }}
                th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; font-size: 10pt; }}
                th {{ background-color: #f2f2f2; font-weight: bold; }}
                .center {{ text-align: center; }}
                .header {{ background-color: #333; color: white; padding: 15px; margin-bottom: 20px; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h2>Analytics Overview Export</h2>
                <p>Generated on: {_safe_excel_cell(generated_at)}</p>
                <p>Total Links: {len(links)}</p>
            </div>
            <table>
                <tr>
                    <th>Sr. No.</th>
                    <th>Code</th>
                    <th>Rule</th>
                    <th>State</th>
                    <th>Clicks</th>
                    <th>Primary URL</th>
                    <th>Returning URL</th>
                    <th>CTA URL</th>
                    <th>Created At</th>
                </tr>
                {"".join(rows_html)}
            </table>
        </body>
        </html>
        """

    track_user_activity(
        user_id,
        "export_analytics",
        f"Exported analytics overview (Excel) with {len(links)} links",
    )

    return Response(
        html_content,
        mimetype="application/vnd.ms-excel",
        headers={
            "Content-disposition": "attachment; filename=analytics_overview.xls",
            "Content-Type": "application/vnd.ms-excel; charset=utf-8",
        },
    )
