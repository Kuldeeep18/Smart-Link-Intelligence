"""
Smart Link Intelligence - Link Management Routes
Link creation, redirection, password protection, and deletion
"""

import os
import re
import sqlite3
import csv
import hmac
import io
import secrets
import time
from urllib.parse import urlparse
from datetime import datetime, timedelta, timezone
from collections import Counter
from flask import Blueprint, current_app, render_template, request, redirect, url_for, flash, session, abort, g, Response, jsonify
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from decorators import login_required, login_or_admin_required
from database import query_db, execute_db
from config import DATABASE, MEMBERSHIP_TIERS, RETURNING_WINDOW_HOURS, MULTI_CLICK_THRESHOLD, UPLOAD_FOLDER, ALLOWED_EXTENSIONS
from utils import (
    generate_code, utcnow, get_link_password_hash, ensure_session, 
    get_client_ip, hash_value, detect_region, detect_device, 
    get_detailed_location, parse_browser, parse_os, get_isp_info,
    classify_behavior, detect_suspicious, decide_target, evaluate_state,
    trust_score, attention_decay, country_to_continent, normalize_isp, sanitize_csv_cell
)

links_bp = Blueprint('links', __name__)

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
    
    # Check Membership Limits
    user_dict = dict(g.user) if g.user else {}
    user_tier = user_dict.get("membership_tier", "free")
    if not user_tier: 
        user_tier = "free"
        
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

    # Enforce Feature Restrictions for Free Users
    requested_rule = data.get("behavior_rule", "standard")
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

    code = data.get("code") or generate_code()
    if query_db("SELECT id FROM links WHERE code = ?", [code], one=True):
        flash("Code already exists, please choose another", "danger")
        return redirect(url_for("main.index"))

    # Get behavior rule ID (optional)
    behavior_rule_id = data.get("behavior_rule_id")
    if behavior_rule_id:
        behavior_rule_id = int(behavior_rule_id)
    else:
        behavior_rule_id = None

    # Get security profile ID (Elite Pro only)
    security_profile_id = data.get("security_profile_id")
    if security_profile_id and user_tier == "elite_pro":
        security_profile_id = int(security_profile_id)
    else:
        security_profile_id = None

    # Handle password protection
    password = data.get("password")
    password_hash = None
    if password:
        password_hash = generate_password_hash(password)

    # Handle social share preview image / logo upload
    preview_image = None
    preview_title = data.get("preview_title", "").strip() or None
    preview_description = data.get("preview_description", "").strip() or None
    
    if "preview_image" in request.files:
        file = request.files["preview_image"]
        if file and file.filename:
            filename = file.filename
            if '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS:
                ext = filename.rsplit('.', 1)[1].lower()
                clean_code = secure_filename(code) if code else "preview"
                unique_filename = f"preview_{clean_code}_{int(datetime.now().timestamp())}.{ext}"
                os.makedirs(UPLOAD_FOLDER, exist_ok=True)
                file_path = os.path.join(UPLOAD_FOLDER, unique_filename)
                file.save(file_path)
                preview_image = unique_filename
    
    # Fallback to preview_image_url if no file was uploaded
    if not preview_image and data.get("preview_image_url"):
        preview_image = data.get("preview_image_url").strip()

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
        flash(f"Database Integrity Error: {str(e)}", "danger")
        return redirect(url_for("main.index"))
    except Exception as e:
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


@links_bp.route("/r/<code>")
def redirect_link(code):
    """Redirect to target URL based on link behavior"""
    # Import here to avoid circular imports
    from admin_panel import track_ad_impression
    from ddos_protection import DDoSProtection
    
    link = query_db("SELECT * FROM links WHERE code = ?", [code], one=True)
    if not link:
        abort(404)
    if link["state"] == "Paused":
        flash("This link is currently paused.", "warning")
        return redirect(url_for("main.landing"))

    # Check if link is password protected - ALWAYS require password
    password_hash = get_link_password_hash(link)
    if password_hash:
        # Always redirect to password page for password-protected links
        return redirect(url_for("links.password_protected", code=code))

    # Check Expiration
    if link["expires_at"]:
        try:
            expires_at = datetime.fromisoformat(link["expires_at"])
            if utcnow() > expires_at:
                flash("This link has expired.", "warning")
                return redirect(url_for("main.landing"))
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
            flash("This link has reached its click limit and has expired.", "warning")
            return redirect(url_for("main.landing"))

    # DDoS Protection Check
    link_owner = query_db("SELECT membership_tier, is_premium FROM users WHERE id = ?", [link["user_id"]], one=True)
    tier_name = link_owner["membership_tier"] if link_owner and link_owner["membership_tier"] else "free"
    
    tier_config = MEMBERSHIP_TIERS.get(tier_name, MEMBERSHIP_TIERS["free"])
    has_ddos_protection = tier_config["ddos_protection"]

    ip_address = get_client_ip()
    ip_hash = hash_value(ip_address)

    if has_ddos_protection:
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
                                        description="This link has been automatically protected due to detected attacks.")

        # Check if link is under protection
        is_protected, protection_status = ddos_protection.is_link_protected(link["id"])
        if is_protected:
            if protection_status == 'disabled':
                flash("This link has been temporarily disabled due to suspicious activity.", "warning")
                return render_template("ddos_blocked.html", 
                                    message="Link Disabled", 
                                    description="This link has been automatically disabled due to detected DDoS attacks.")
            elif protection_status == 'temporary_disabled':
                flash("This link is temporarily unavailable due to high traffic.", "warning")
                return render_template("ddos_blocked.html", 
                                    message="Temporarily Unavailable", 
                                    description="This link is temporarily disabled due to unusual traffic patterns. Please try again later.")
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
                                    description="You're making requests too quickly. Please wait a moment and try again.")
            elif rate_status == 'burst_attack':
                flash("Suspicious activity detected.", "danger")
                return render_template("ddos_blocked.html", 
                                    message="Blocked", 
                                    description="Suspicious activity detected from your connection.")

    sess_id = ensure_session()
    user_agent = request.headers.get("User-Agent", "unknown")[:255]
    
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
    
    # Get referrer (Smart Tracking)
    # 1. Check URL parameters first (robust for mobile apps/PDFs)
    referrer = (
        request.args.get("ref") or 
        request.args.get("source") or 
        request.args.get("utm_source")
    )
    
    # 2. Check User-Agent for social media apps (they often strip referrer)
    # This takes priority over HTTP Referer to detect WhatsApp, Instagram, etc.
    if not referrer:
        referrer = detect_ua_referrer(user_agent)
    
    # 3. Check HTTP Referer header
    if not referrer:
        http_referrer = request.headers.get("Referer", "")
        
        if http_referrer:
            from urllib.parse import urlparse
            try:
                ref_domain = urlparse(http_referrer).netloc.lower()
                current_domain = urlparse(request.host_url).netloc.lower()
                
                # Check if it's an external referrer
                if ref_domain and ref_domain != current_domain:
                    # Check for known social media domains
                    if any(x in ref_domain for x in ['whatsapp.com', 'wa.me', 'chat.whatsapp.com']):
                        referrer = 'WhatsApp'
                    elif any(x in ref_domain for x in ['facebook.com', 'fb.com', 'messenger.com', 'fb.me', 'm.facebook.com', 'l.facebook.com', 'lm.facebook.com']):
                        referrer = 'Facebook'
                    elif any(x in ref_domain for x in ['instagram.com', 'l.instagram.com']):
                        referrer = 'Instagram'
                    elif any(x in ref_domain for x in ['t.co', 'twitter.com', 'x.com', 'mobile.twitter.com']):
                        referrer = 'Twitter'
                    elif any(x in ref_domain for x in ['linkedin.com', 'lnkd.in']):
                        referrer = 'LinkedIn'
                    elif any(x in ref_domain for x in ['youtube.com', 'youtu.be', 'm.youtube.com']):
                        referrer = 'YouTube'
                    elif any(x in ref_domain for x in ['t.me', 'telegram.me', 'telegram.org']):
                        referrer = 'Telegram'
                    elif any(x in ref_domain for x in ['google.com', 'google.', 'www.google.']):
                        referrer = 'Google'
                    elif 'mail.google.com' in ref_domain:
                        referrer = 'Gmail'
                    else:
                        # External referrer - use the full URL
                        referrer = http_referrer
                else:
                    # Internal referrer (from your own dashboard) - mark as no referrer
                    referrer = "no referrer"
            except:
                # If parsing fails, use the referrer as-is if it looks like a URL
                if http_referrer.startswith(('http://', 'https://')):
                    referrer = http_referrer
                else:
                    referrer = "no referrer"
        else:
            referrer = "no referrer"
            
    referrer = referrer[:500]  # Truncate for DB safety
    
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
    behavior_rule = None
    if link["behavior_rule_id"]:
        behavior_rule = query_db("SELECT * FROM behavior_rules WHERE id = ?", [link["behavior_rule_id"]], one=True)
    
    if not behavior_rule:
        # Fallback to user's default behavioral rule
        behavior_rule = query_db("SELECT * FROM behavior_rules WHERE user_id = ? AND is_default = 1", [link["user_id"]], one=True)
    
    behavior, per_session_count = classify_behavior(link["id"], sess_id, visits, now, dict(behavior_rule) if behavior_rule else None)
    suspicious = detect_suspicious(visits, now, ip_hash, ddos_rules)
    target_url = decide_target(link, behavior, per_session_count)

    # Bot Detection - Filter out preview bots to prevent double counting
    is_bot = is_preview_bot(user_agent)
    
    # DEBUG: Print to console to verify (will show in server logs)
    if is_bot:
        print(f"DEBUG: Bot detected! UA='{user_agent}' -> IGNORING visit.")
    else:
        print(f"DEBUG: Real User? UA='{user_agent}' -> LOGGING visit.")

    if not is_bot:
        execute_db(
            """
            INSERT INTO visits
                (link_id, session_id, ip_hash, user_agent, ts, behavior, is_suspicious, target_url, region, device, country, city, latitude, longitude, timezone, browser, os, isp, hostname, org, referrer, ip_address)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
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
            ],
        )

        new_state = evaluate_state(link["id"], now, ddos_rules)
        if new_state != link["state"]:
            if new_state == "Inactive":
                # Mark as auto-disabled so DDoS recovery works consistent with state
                execute_db(
                    "UPDATE links SET state = ?, auto_disabled = 1, protection_level = 5, ddos_detected_at = ? WHERE id = ?", 
                    [new_state, now.isoformat(), link["id"]]
                )
            else:
                execute_db("UPDATE links SET state = ? WHERE id = ?", [new_state, link["id"]])
    else:
        # It's a bot/preview, just ensure state doesn't change
        new_state = link["state"]

    if new_state == "Inactive":
        flash("Link became inactive due to decay or abnormal behavior", "warning")
        return redirect(url_for("main.index"))

    # Return rich Open Graph preview for crawlers (WhatsApp, Telegram, Facebook, etc.) or preview mode
    if is_bot or request.args.get('preview') == '1':
        preview_img = link["preview_image"] if "preview_image" in link.keys() else None
        if preview_img:
            if preview_img.startswith("http://") or preview_img.startswith("https://"):
                og_image = preview_img
            else:
                og_image = url_for("static", filename="uploads/" + preview_img, _external=True)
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
            is_preview_mode=(request.args.get('preview') == '1')
        )

    # Check if user wants to skip ads
    skip_ads = request.args.get('direct', '').lower() == 'true'
    
    # Check if the link owner has ad-free experience
    link_owner_tier = link_owner["membership_tier"] if link_owner and link_owner["membership_tier"] else "free"
    link_owner_config = MEMBERSHIP_TIERS.get(link_owner_tier, MEMBERSHIP_TIERS["free"])
    has_ad_free_experience = link_owner_config["ad_free"]
    
    # Also check legacy premium status for backward compatibility
    is_premium_link = link_owner and link_owner["is_premium"]
    
    # Skip ads if: direct parameter, premium user, or Elite Pro user
    if skip_ads or is_premium_link or has_ad_free_experience:
        return redirect(target_url)
    
    # Redirect to ads page for Free and Elite users
    return redirect(url_for("links.show_ads", code=code, target=target_url))


@links_bp.route("/ads/<code>")
def show_ads(code):
    """Show ads page before redirecting to target"""
    # Import here to avoid circular imports
    from admin_panel import track_ad_impression
    
    target_url = request.args.get('target')
    if not target_url:
        flash("Invalid redirect target", "danger")
        return redirect(url_for("main.index"))
    
    link = query_db("SELECT * FROM links WHERE code = ?", [code], one=True)
    if not link:
        flash("Link not found", "danger")
        return redirect(url_for("main.index"))
    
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
        if link["state"] == "Paused":
            flash("This link is currently paused.", "warning")
            return redirect(url_for("main.landing"))
        # If link is not password protected, redirect to normal flow
        password_hash = get_link_password_hash(link)
        if not password_hash:
            return redirect(url_for("links.redirect_link", code=code))
        
        if request.method == "POST":
            password = request.form.get("password", "").strip()
            
            if password and password_hash and check_password_hash(password_hash, password):
                # Password is correct, redirect directly to the link destination
                flash("Password verified successfully!", "success")
                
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
                
                # Get referrer (Smart Tracking) - same logic as redirect_link
                # 1. Check URL parameters first
                referrer = (
                    request.args.get("ref") or 
                    request.args.get("source") or 
                    request.args.get("utm_source")
                )
                
                # 2. Check User-Agent for social media apps
                if not referrer:
                    ua_lower = user_agent.lower()
                    if 'whatsapp' in ua_lower:
                        referrer = 'WhatsApp'
                    elif 'instagram' in ua_lower:
                        referrer = 'Instagram'
                    elif any(x in ua_lower for x in ['fban', 'fbav']):
                        referrer = 'Facebook'
                
                # 3. Fallback to HTTP Header (filter internal referrers)
                if not referrer:
                    http_referrer = request.headers.get("Referer", "no referrer")
                    
                    if http_referrer and http_referrer != 'no referrer':
                        from urllib.parse import urlparse
                        try:
                            ref_domain = urlparse(http_referrer).netloc
                            current_domain = urlparse(request.host_url).netloc
                            
                            if ref_domain and ref_domain != current_domain:
                                referrer = http_referrer
                            else:
                                referrer = "no referrer"
                        except:
                            referrer = http_referrer
                    else:
                        referrer = "no referrer"
                        
                referrer = referrer[:500]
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
                
                # Get the link owner's default behavior rule
                behavior_rule = query_db(
                    """
                    SELECT * FROM behavior_rules 
                    WHERE user_id = ? AND is_default = 1
                    """,
                    [link["user_id"]], one=True
                )
                
                behavior, per_session_count = classify_behavior(link["id"], sess_id, visits, now, behavior_rule)
                suspicious = detect_suspicious(visits, now, ip_hash)
                target_url = decide_target(link, behavior, per_session_count)
                

                
                # Bot Detection
                is_bot = is_preview_bot(user_agent)

                if is_bot:
                    print(f"DEBUG: Bot detected (Password)! UA='{user_agent}' -> IGNORING visit.")
                else:
                    print(f"DEBUG: Real User (Password)? UA='{user_agent}' -> LOGGING visit.")

                if not is_bot:
                    # Log the visit
                    execute_db(
                        """
                        INSERT INTO visits
                            (link_id, session_id, ip_hash, user_agent, ts, behavior, is_suspicious, target_url, region, device, country, city, latitude, longitude, timezone, browser, os, isp, hostname, org, referrer, ip_address)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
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
                        ],
                    )
                
                # Check if user wants to skip ads or if link owner has ad-free experience
                skip_ads = request.args.get('direct', '').lower() == 'true'
                link_owner = query_db("SELECT membership_tier, is_premium FROM users WHERE id = ?", [link["user_id"]], one=True)
                
                # Check for Elite Pro ad-free experience
                link_owner_tier = link_owner["membership_tier"] if link_owner and link_owner["membership_tier"] else "free"
                link_owner_config = MEMBERSHIP_TIERS.get(link_owner_tier, MEMBERSHIP_TIERS["free"])
                has_ad_free_experience = link_owner_config["ad_free"]
                
                # Also check legacy premium status for backward compatibility
                is_premium_link = link_owner and link_owner["is_premium"]
                
                # Skip ads if: direct parameter, premium user, or Elite Pro user
                if skip_ads or is_premium_link or has_ad_free_experience:
                    return redirect(target_url)
                else:
                    return redirect(url_for("links.show_ads", code=code, target=target_url))
            else:
                flash("Incorrect password. Please try again.", "danger")
        
        return render_template("password_protected.html", link=link, code=code)
        
    except Exception as e:
        print(f"Error in password_protected route: {e}")
        flash("An error occurred. Please try again.", "danger")
        return redirect(url_for("main.landing"))
@links_bp.route("/toggle-link/<int:link_id>", methods=["POST"])
@login_required
def toggle_link(link_id):
    """Pause or resume a link owned by the current user."""
    try:
        link = query_db(
            "SELECT id, user_id, state, auto_disabled FROM links WHERE id = ?",
            [link_id],
            one=True
        )

        if not link:
            return jsonify({"success": False, "message": "Link not found"}), 404

        if link["user_id"] != g.user["id"]:
            return jsonify({"success": False, "message": "Unauthorized"}), 403

        if link["auto_disabled"]:
            return jsonify({
                "success": False,
                "message": "Recover this security-disabled link first."
            }), 409

        if link["state"] == "Paused":
            new_state = "Active"
            manually_paused = 0
            activity = "resumed_link"
        else:
            new_state = "Paused"
            manually_paused = 1
            activity = "paused_link"

        execute_db(
            "UPDATE links SET state = ?, manually_paused = ? WHERE id = ? AND user_id = ?",
            [new_state, manually_paused, link_id, g.user["id"]]
        )

        from admin_panel import track_user_activity
        track_user_activity(
            g.user["id"], activity, f"{new_state} link ID {link_id}"
        )

        return jsonify({
            "success": True,
            "state": new_state,
            "message": f"Link {new_state.lower()} successfully"
        })

    except Exception as e:
        print(f"Error toggling link: {e}")
        return jsonify({
            "success": False,
            "message": "Unable to change link status"
        }), 500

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
        
        track_user_activity(g.user["id"], "delete_link", f"Deleted link: {link['code']}")
        return jsonify({"success": True, "message": f"Link '{link['code']}' has been deleted successfully"})
    except Exception as e:
        return jsonify({"success": False, "message": f"Error deleting link: {str(e)}"}), 500

# Link Update Route
@links_bp.route("/update-link", methods=["POST"])
@login_required

@login_required
def update_link():
    """Update an existing link and its settings."""
    try:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify({"success": False, "message": "Invalid JSON payload"}), 400

        raw_link_id = data.get("id")
        if isinstance(raw_link_id, bool):
            return jsonify({"success": False, "message": "Invalid link ID"}), 400

        if isinstance(raw_link_id, int):
            link_id = raw_link_id
        elif isinstance(raw_link_id, str) and raw_link_id.strip().isascii() and raw_link_id.strip().isdigit():
            link_id = int(raw_link_id.strip())
        else:
            return jsonify({"success": False, "message": "Invalid link ID"}), 400

        if link_id < 1 or link_id > (1 << 63) - 1:
            return jsonify({"success": False, "message": "Invalid link ID"}), 400

        fields = [
            "primary_url", "returning_url", "cta_url",
            "preview_title", "preview_description", "preview_image"
        ]

        for field in fields:
            if field in data and not isinstance(data[field], str):
                return jsonify({"success": False, "message": f"{field} must be a string"}), 400

        primary_url = data.get("primary_url", "").strip()
        if not primary_url:
<<<<<<< HEAD
            return jsonify({"success": False, "message": "Link ID and Primary URL are required"}), 400

        max_clicks_present = "max_clicks" in data
        max_clicks, max_clicks_error = parse_max_clicks(data.get("max_clicks"))
        if max_clicks_error:
            return jsonify({"success": False, "message": max_clicks_error}), 400
            
=======
            return jsonify({"success": False, "message": "Primary URL is required"}), 400

>>>>>>> 17d89b3 (fix: complete link pause and edit functionality)
        behavior_rule = data.get("behavior_rule")
        password = data.get("password")

        if behavior_rule is not None and not isinstance(behavior_rule, str):
            return jsonify({"success": False, "message": "Invalid behavior rule"}), 400

        if password is not None and not isinstance(password, str):
            return jsonify({"success": False, "message": "Invalid password"}), 400

        link = query_db(
            "SELECT user_id FROM links WHERE id = ?",
            [link_id],
            one=True
        )

        if not link or link["user_id"] != g.user["id"]:
            return jsonify({"success": False, "message": "Unauthorized"}), 403

        user_tier = dict(g.user).get("membership_tier", "free")

        if user_tier == "free" and behavior_rule in ["progression", "password_protected"]:
            return jsonify({
                "success": False,
                "message": f"The '{behavior_rule}' feature requires an upgrade."
            }), 403

        update_fields = [
            "primary_url = ?",
            "returning_url = ?",
            "cta_url = ?"
        ]

        update_values = [
            primary_url,
            data.get("returning_url", "").strip(),
            data.get("cta_url", "").strip()
        ]

        # Preview metadata
        for field in ["preview_title", "preview_description", "preview_image"]:
            if field in data:
                update_fields.append(f"{field} = ?")
                update_values.append(data[field].strip() or None)

        # Behavior rule and password
        if behavior_rule:
            update_fields.append("behavior_rule = ?")
            update_values.append(behavior_rule)

            if behavior_rule == "standard":
                update_fields.append("password_hash = NULL")
<<<<<<< HEAD
            elif behavior_rule == "password_protected":
                # Password handling
                if password:
                    from werkzeug.security import generate_password_hash
                    password_hash = generate_password_hash(password)
                    update_fields.append("password_hash = ?")
                    update_values.append(password_hash)
        
        if max_clicks_present:
            update_fields.append("max_clicks = ?")
            update_values.append(max_clicks)

        update_values.append(link_id)
        
=======
            elif behavior_rule == "password_protected" and password:
                from werkzeug.security import generate_password_hash
                update_fields.append("password_hash = ?")
                update_values.append(generate_password_hash(password))

        # Security profile
        if "security_profile_id" in data:
            raw_profile_id = data["security_profile_id"]

            if raw_profile_id in (None, ""):
                profile_id = None
            else:
                if isinstance(raw_profile_id, bool):
                    return jsonify({"success": False, "message": "Invalid security profile"}), 400
                try:
                    profile_id = int(raw_profile_id)
                    if profile_id < 1:
                        raise ValueError
                except (ValueError, TypeError):
                    return jsonify({"success": False, "message": "Invalid security profile"}), 400

                if user_tier != "elite_pro":
                    return jsonify({"success": False, "message": "Security profiles require an upgrade."}), 403

                profile = query_db(
                    "SELECT id FROM security_profiles WHERE id = ? AND user_id = ?",
                    [profile_id, g.user["id"]],
                    one=True
                )
                if not profile:
                    return jsonify({"success": False, "message": "Security profile not found"}), 404

            update_fields.append("security_profile_id = ?")
            update_values.append(profile_id)

        # Expiration
        if "expires_at" in data:
            raw_expiration = data["expires_at"]

            if raw_expiration in (None, ""):
                expiration = None
            elif isinstance(raw_expiration, str):
                try:
                    expiration = datetime.fromisoformat(raw_expiration).isoformat()
                except ValueError:
                    return jsonify({"success": False, "message": "Invalid expiration date"}), 400
            else:
                return jsonify({"success": False, "message": "Invalid expiration date"}), 400

            update_fields.append("expires_at = ?")
            update_values.append(expiration)

        update_values.extend([link_id, g.user["id"]])

>>>>>>> 17d89b3 (fix: complete link pause and edit functionality)
        from database import execute_db
        execute_db(
            f"UPDATE links SET {', '.join(update_fields)} WHERE id = ? AND user_id = ?",
            update_values
        )

        from admin_panel import track_user_activity
        track_user_activity(
            g.user["id"], "update_link", f"Updated link ID {link_id}"
        )

        return jsonify({"success": True, "message": "Link updated successfully"})

    except Exception as e:
        print(f"Error updating link: {e}")
        return jsonify({
            "success": False,
            "message": "An error occurred while updating the link"
        }), 500

# Analytics routes (temporarily placed here due to file system issues)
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
    return bool(session.get("admin_uid") or (user and link["user_id"] == user["id"]))


@links_bp.route("/links/<code>")
@login_or_admin_required
def analytics(code):
    """Detailed analytics for a specific link"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity, log_admin_activity
    
    is_admin = bool(session.get("admin_uid"))
    try:
        link = query_db("SELECT * FROM links WHERE code = ?", [code], one=True)
        if not link or not _can_view_link_analytics(link):
            return "Link not found", 404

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
            WHERE link_id = ?
            ORDER BY ts DESC
            LIMIT 200
            """,
            [link["id"]],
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

        # Charts and attention use the full history. Only keep session
        # counters for the displayed rows, including their older visits.
        visits_raw = query_db(
            "SELECT ts, session_id, ip_hash, is_suspicious FROM visits "
            "WHERE link_id = ? ORDER BY ts ASC",
            [link["id"]],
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
            timestamp = datetime.fromisoformat(row["ts"])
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
            WHERE link_id = ? 
            GROUP BY ip_hash
            """,
            [returning_window_hours if behavior_rule else RETURNING_WINDOW_HOURS, link["id"]]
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
            WHERE link_id = ? AND (country IS NOT NULL OR region IS NOT NULL)
            GROUP BY location
            ORDER BY count DESC
            """,
            [link["id"]],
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
            WHERE link_id = ? AND city IS NOT NULL AND city != 'Unknown'
            GROUP BY city, country
            ORDER BY count DESC
            LIMIT 20
            """, 
            [link["id"]]
        )

        # Get ISP distribution - using COUNT(*) for total clicks
        isp_counts_raw = query_db(
            """
            SELECT isp, COUNT(*) as count
            FROM visits
            WHERE link_id = ?
            GROUP BY isp
            """,
            [link["id"]]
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
            WHERE link_id = ? AND device IS NOT NULL
            GROUP BY device
            """,
            [link["id"]],
        )



        # Calculate weekend vs weekday insight
        weekday_total = sum(day_counts.get(i, 0) for i in range(5)) # Mon-Fri
        weekend_total = sum(day_counts.get(i, 0) for i in range(5, 7)) # Sat-Sun
        
        weekend_insight = ""
        if weekday_total > 0 and weekend_total > 0:
            weekend_percentage = ((weekend_total - weekday_total) / weekday_total) * 100
            if weekend_percentage > 20:
                weekend_insight = f"Weekend traffic shows {abs(weekend_percentage):.0f}% increase compared to weekdays, suggesting consumer-focused audience behavior."
            elif weekend_percentage < -20:
                weekend_insight = f"Weekday traffic shows {abs(weekend_percentage):.0f}% increase compared to weekends, suggesting business-focused audience behavior."
            else:
                weekend_insight = "Traffic is fairly consistent between weekdays and weekends."
        else:
            weekend_insight = "Gathering engagement pattern data..."

        trust = trust_score(link["id"])
        
        attention = attention_decay(visits_raw)

        # Get country data explicitly for the Country Chart - using COUNT(*) for total clicks
        country_data_raw = query_db(
            """
            SELECT country, COUNT(*) as count
            FROM visits
            WHERE link_id = ? AND country IS NOT NULL AND country != 'Unknown'
            GROUP BY country
            ORDER BY count DESC
            """,
            [link["id"]],
        )
        # Create a simple list of dicts {country: "USA", count: 10}
        country_data = [{'country': row['country'], 'count': row['count']} for row in country_data_raw]

        analytics_payload = {
            "debug_version": "v1.0.1_country_added",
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
                'browser': visit.get('browser', 'Unknown'),
                'os': visit.get('os', 'Unknown'),
                'device': visit.get('device', 'Unknown'),
                'user_agent': visit.get('user_agent', 'Unknown'),
                'referrer': visit.get('referrer', 'no referrer'),
                'isp': visit.get('isp', 'Unknown'),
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
            is_admin=is_admin,
            security_profile=security_profile,
        )
    except Exception as e:
        import traceback
        traceback.print_exc()
        flash(f"Error loading analytics: {str(e)}", "danger")
        return redirect(url_for("main.index"))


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
    states = ("Active", "High Interest", "Decaying", "Inactive")
    rules = ("standard", "progression", "password_protected")
    clauses = ["user_id = ?"]
    params = [user_id]
    if search:
        pattern = "%" + search.replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        clauses.append("(LOWER(code) LIKE LOWER(?) ESCAPE '!' OR LOWER(primary_url) LIKE LOWER(?) ESCAPE '!')")
        params.extend([pattern, pattern])
    if state:
        clauses.append("state = ?")
        params.append(state)
    if behavior_rule:
        clauses.append("behavior_rule = ?")
        params.append(behavior_rule)
    where = " AND ".join(clauses)
    filtered_count = query_db(
        "SELECT COUNT(*) AS count FROM links WHERE " + where, params, one=True
    )["count"]
    total_pages = max(1, (filtered_count + per_page - 1) // per_page)
    page = min(page, total_pages)
    offset = (page - 1) * per_page
    links = query_db(
        """SELECT id, code, primary_url, returning_url, cta_url,
                  behavior_rule, state, created_at FROM links WHERE """
        + where + " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        params + [per_page, offset],
    )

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
    totals = query_db(
        """
        SELECT COUNT(*) AS clicks, COUNT(DISTINCT v.session_id) AS visitors
        FROM visits v
        JOIN links l ON v.link_id = l.id
        WHERE l.user_id = ?
        """,
        [user_id],
        one=True,
    )
    total_clicks = totals["clicks"]
    unique_visitors = totals["visitors"]

    link_click_stats = {link["id"]: {"clicks": 0} for link in links}
    if links:
        placeholders = ", ".join("?" for _ in links)
        counts = query_db(
            "SELECT link_id, COUNT(*) AS clicks FROM visits "
            f"WHERE link_id IN ({placeholders}) GROUP BY link_id",
            list(link_click_stats),
        )
        for row in counts:
            link_click_stats[row["link_id"]]["clicks"] = row["clicks"]

    # Prepare chart data
    chart_data = {
        "linkStats": [{"state": row["state"], "count": row["count"]} for row in link_stats]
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
        state=state, behavior_rule=behavior_rule, states=states, rules=rules,
    )

@links_bp.route("/links/<code_id>/csv")
@login_or_admin_required
def export_csv(code_id):
    """Export link analytics as CSV"""
    link = query_db("SELECT * FROM links WHERE code = ?", [code_id], one=True)

    if not link or not _can_view_link_analytics(link):
        return "Link not found", 404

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
        FROM visits WHERE link_id = ?
    """, [link["id"]], one=True)
    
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
        WHERE link_id = ? AND (country IS NOT NULL OR region IS NOT NULL)
        GROUP BY location
        ORDER BY count DESC
        """, 
        [link["id"]]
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
        WHERE link_id = ? AND city IS NOT NULL AND city != 'Unknown'
        GROUP BY city, country
        ORDER BY count DESC
        """, 
        [link["id"]]
    )
    
    # 3. Device
    device_data = query_db("SELECT device, COUNT(*) as count FROM visits WHERE link_id = ? GROUP BY device", [link["id"]])
    
    # 4. Hourly distribution using visitor's local timezone
    hourly_raw = query_db("SELECT ts, timezone FROM visits WHERE link_id = ?", [link["id"]])
    from zoneinfo import ZoneInfo
    local_hours = []
    for row in hourly_raw:
        try:
            dt_utc = datetime.fromisoformat(row["ts"]).replace(tzinfo=timezone.utc)
            tz_name = row["timezone"] or "UTC"
            try:
                visitor_tz = ZoneInfo(tz_name)
            except:
                visitor_tz = timezone.utc
            
            dt_local = dt_utc.astimezone(visitor_tz)
            local_hours.append(dt_local.hour)
        except: 
            pass
    hour_counts = Counter(local_hours)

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
        
    # Hourly
    for h, c in hour_counts.items():
        writer.writerow(['Hourly', f"{h}:00", c])

    # Track CSV export activity
    if g.user:
        from admin_panel import track_user_activity
        track_user_activity(g.user["id"], "export_analytics", f"Exported analytics (CSV) for link: {code_id}")

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-disposition": f"attachment; filename=analytics_{code_id}.csv"}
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
        
        # Use the same unique visitor logic as the analytics route
        visits = query_db(
            """
            SELECT ts, ip_address, country, city, browser, isp, hostname, org, timezone, device, behavior, is_suspicious, latitude, longitude, user_agent, referrer
            FROM visits
            WHERE link_id = ?
            ORDER BY ts DESC
            """,
            [link["id"]],
        )
        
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
                <h2>Detailed Visitor Log - {link['code']}</h2>
                <p>Original URL: {link['primary_url']}</p>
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
                    <td>{str(v['ts'])[:19]}</td>
                    <td>{str(v['ip_address'])}</td>
                    <td>{str(v['country'])}</td>
                    <td>{str(v['city'])}</td>
                    <td>{str(v['browser'])}</td>
                    <td>{provider}</td>
                    <td>{coordinate}</td>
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

        return Response(
            html_content,
            mimetype="application/vnd.ms-excel",
            headers={
                "Content-disposition": f"attachment; filename=visitor_log_{code_id}.xls",
                "Content-Type": "application/vnd.ms-excel; charset=utf-8"
            }
        )
    except Exception as e:
        import traceback
        traceback.print_exc()
        return f"Export Error: {str(e)}", 500