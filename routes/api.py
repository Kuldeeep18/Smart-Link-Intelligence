"""
Smart Link Intelligence - REST API v1 Blueprint
Bearer-authenticated JSON endpoints for link management, rules, profiles,
bulk actions, analytics, and OpenAPI schema discovery.
"""

import hashlib
import hmac
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, make_response, request
from werkzeug.security import generate_password_hash

from config import MEMBERSHIP_TIERS
from database import execute_db, get_db, query_db, visit_retention_clause
from routes.links import (
    ALLOWED_BEHAVIOR_RULES,
    OVERVIEW_FILTER_STATES,
    PAUSED_STATE,
    _build_overview_link_filters,
    _clean_preview_image,
    _clean_preview_text,
    _cleanup_unused_preview_image,
    _parse_expires_at,
    _parse_link_id_list,
    _parse_optional_id,
    evaluate_state,
    parse_max_clicks,
)
from utils import (
    check_link_health_by_id,
    generate_code,
    get_effective_tier,
    get_request_app_hosts,
    is_valid_http_url,
    problem_response,
    utcnow,
    validate_destination_url,
)

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")

_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
_RESERVED_CODES = frozenset({"bulk"})
_LINK_FIELDS = (
    "id, code, primary_url, returning_url, cta_url, behavior_rule, "
    "behavior_rule_id, security_profile_id, password_hash, "
    "preview_title, preview_description, preview_image, "
    "state, created_at, expires_at, max_clicks, "
    "health_status, last_http_status, last_health_check_at"
)


def _serialize_link(row):
    return {
        "id": row["id"],
        "code": row["code"],
        "primary_url": row["primary_url"],
        "returning_url": row["returning_url"],
        "cta_url": row["cta_url"],
        "behavior_rule": row["behavior_rule"],
        "behavior_rule_id": row["behavior_rule_id"],
        "security_profile_id": row["security_profile_id"],
        "password_protected": bool(row["password_hash"]),
        "preview_title": row["preview_title"],
        "preview_description": row["preview_description"],
        "preview_image": row["preview_image"],
        "state": row["state"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "max_clicks": row["max_clicks"],
        "health_status": row["health_status"],
        "last_http_status": row["last_http_status"],
        "last_health_check_at": row["last_health_check_at"],
    }


def _serialize_behavior_rule(row):
    return {
        "id": row["id"],
        "rule_name": row["rule_name"],
        "returning_window_hours": row["returning_window_hours"],
        "interested_threshold": row["interested_threshold"],
        "engaged_threshold": row["engaged_threshold"],
        "requests_per_ip_per_minute": row["requests_per_ip_per_minute"],
        "requests_per_ip_per_hour": row["requests_per_ip_per_hour"],
        "requests_per_link_per_minute": row["requests_per_link_per_minute"],
        "burst_threshold": row["burst_threshold"],
        "suspicious_threshold": row["suspicious_threshold"],
        "ddos_threshold": row["ddos_threshold"],
        "is_default": bool(row["is_default"]),
        "created_at": row["created_at"],
    }


def _serialize_security_profile(row):
    return {
        "id": row["id"],
        "profile_name": row["profile_name"],
        "requests_per_ip_per_minute": row["requests_per_ip_per_minute"],
        "requests_per_ip_per_hour": row["requests_per_ip_per_hour"],
        "requests_per_link_per_minute": row["requests_per_link_per_minute"],
        "burst_threshold": row["burst_threshold"],
        "suspicious_threshold": row["suspicious_threshold"],
        "ddos_threshold": row["ddos_threshold"],
        "rapid_click_limit": row["rapid_click_limit"],
        "health_kill_switch": row["health_kill_switch"],
        "detection_window_minutes": row["detection_window_minutes"],
        "is_default": bool(row["is_default"]),
        "created_at": row["created_at"],
    }


def _validate_expiry_for_tier(raw_expires_at, tier_rules, reference_time):
    """Validate optional expires_at and enforce tier validity caps."""
    expires_at, error = _parse_expires_at(raw_expires_at)
    if error:
        return None, problem_response(400, error)

    validity_days = tier_rules["validity_days"]
    if validity_days:
        if expires_at is None:
            return (
                None,
                problem_response(
                    403,
                    f"{tier_rules['name']} links must expire within {validity_days} days",
                ),
            )
        max_expiry = reference_time + timedelta(days=validity_days)
        if datetime.fromisoformat(expires_at) > max_expiry:
            return (
                None,
                problem_response(
                    403,
                    f"{tier_rules['name']} links can expire at most {validity_days} days from creation",
                ),
            )
    return expires_at, None


def _validate_behavior_rule_id(raw_id, user_id):
    rule_id, error = _parse_optional_id(raw_id, "behavior rule")
    if error:
        return None, problem_response(400, error)
    if rule_id is not None:
        owned = query_db(
            "SELECT id FROM behavior_rules WHERE id = ? AND user_id = ?",
            [rule_id, user_id],
            one=True,
        )
        if not owned:
            return None, problem_response(400, "Behavior rule not found")
    return rule_id, None


def _validate_security_profile_id(raw_id, user_id, user_tier):
    profile_id, error = _parse_optional_id(raw_id, "security profile")
    if error:
        return None, problem_response(400, error)
    if profile_id is not None:
        if user_tier != "elite_pro":
            return None, problem_response(403, "Security profiles are an Elite Pro feature.")
        owned = query_db(
            "SELECT id FROM security_profiles WHERE id = ? AND user_id = ?",
            [profile_id, user_id],
            one=True,
        )
        if not owned:
            return None, problem_response(400, "Security profile not found")
    return profile_id, None


def _parse_code_list(raw_codes):
    """Validate and deduplicate a non-empty list of short-link codes."""
    if not isinstance(raw_codes, list) or not raw_codes:
        return None, "codes must be a non-empty list of strings"
    seen = set()
    parsed = []
    for raw_code in raw_codes:
        if not isinstance(raw_code, str):
            return None, "Invalid link code in codes"
        cleaned = raw_code.strip()
        if not cleaned or len(cleaned) > 64:
            return None, "Invalid link code in codes"
        if cleaned not in seen:
            seen.add(cleaned)
            parsed.append(cleaned)
    return parsed, None


def _parse_naive_utc(iso_value, fallback):
    if not iso_value or not isinstance(iso_value, str):
        return fallback
    try:
        candidate = iso_value.strip().replace(" ", "T", 1)
        if candidate.endswith(("Z", "z")):
            candidate = candidate[:-1] + "+00:00"
        parsed = datetime.fromisoformat(candidate)
        if parsed.tzinfo is not None:
            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except (TypeError, ValueError):
        return fallback


def api_key_required(fn):
    """Authenticate requests via Authorization: Bearer <token> and apply per-key rate limits."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return problem_response(401, "Missing or invalid Authorization header")
        raw_token = auth_header[7:].strip()
        if not raw_token:
            return problem_response(401, "Missing or invalid Authorization header")

        candidate_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        key_row = query_db(
            "SELECT k.id, k.user_id, k.key_hash, k.revoked_at, "
            "u.username, u.membership_tier, u.premium_expires_at "
            "FROM api_keys k JOIN users u ON k.user_id = u.id "
            "WHERE k.key_hash = ?",
            [candidate_hash],
            one=True,
        )
        if not key_row or not hmac.compare_digest(key_row["key_hash"], candidate_hash):
            return problem_response(401, "Invalid API key")
        if key_row["revoked_at"] is not None:
            return problem_response(401, "API key has been revoked")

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
                return problem_response(
                    429,
                    f"Rate limit exceeded. Please try again in {retry_after} {unit}.",
                    headers={"Retry-After": str(retry_after), **rate_limit_headers},
                    retry_after=retry_after,
                )

        execute_db(
            "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
            [utcnow().isoformat(), key_row["id"]],
        )
        g.api_user = {
            "id": key_row["user_id"],
            "username": key_row["username"],
            "membership_tier": get_effective_tier(key_row),
        }
        g.api_key_id = key_row["id"]
        resp = make_response(fn(*args, **kwargs))
        for h_name, h_value in rate_limit_headers.items():
            resp.headers[h_name] = h_value
        return resp

    return wrapper


def _track_api_activity(user_id, activity_type, details):
    """Record a user_activity audit entry for an API v1 mutation."""
    from admin_panel import track_user_activity

    track_user_activity(user_id, activity_type, details)


def _get_owned_link(code):
    row = query_db(
        f"SELECT {_LINK_FIELDS}, user_id, manually_paused, auto_disabled FROM links WHERE code = ?",
        [code],
        one=True,
    )
    if not row:
        return None, problem_response(404, "Link not found")
    if row["user_id"] != g.api_user["id"]:
        return None, problem_response(403, "Forbidden")
    return row, None


@api_bp.route("/links", methods=["GET"])
@api_key_required
def list_links():
    """List links owned by the authenticated API user with pagination and filtering."""
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 20))
    except (TypeError, ValueError):
        return problem_response(400, "Invalid pagination parameters")

    if page < 1 or page > 1_000_000 or per_page < 1 or per_page > 100:
        return problem_response(400, "Invalid pagination parameters")

    search = (request.args.get("q") or "").strip()
    state_filter = (request.args.get("state") or "").strip()
    rule_filter = (request.args.get("behavior_rule") or "").strip()

    if state_filter and state_filter not in OVERVIEW_FILTER_STATES:
        return problem_response(
            400,
            "state must be one of: " + ", ".join(OVERVIEW_FILTER_STATES),
        )
    if rule_filter and rule_filter not in ALLOWED_BEHAVIOR_RULES:
        return problem_response(
            400,
            "behavior_rule must be one of: " + ", ".join(sorted(ALLOWED_BEHAVIOR_RULES)),
        )

    where_sql, params = _build_overview_link_filters(
        g.api_user["id"], search, state_filter, rule_filter
    )
    offset = (page - 1) * per_page
    total_row = query_db(
        f"SELECT COUNT(*) AS count FROM links WHERE {where_sql}",
        params,
        one=True,
    )
    total = total_row["count"] if total_row else 0
    rows = query_db(
        f"SELECT {_LINK_FIELDS} FROM links WHERE {where_sql} "
        "ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        params + [per_page, offset],
    )
    total_pages = (total + per_page - 1) // per_page if total > 0 else 0
    return (
        jsonify(
            {
                "links": [_serialize_link(r) for r in rows],
                "pagination": {
                    "page": page,
                    "per_page": per_page,
                    "total": total,
                    "total_pages": total_pages,
                },
                "filters": {
                    "q": search or None,
                    "state": state_filter or None,
                    "behavior_rule": rule_filter or None,
                },
            }
        ),
        200,
    )


@api_bp.route("/links", methods=["POST"])
@api_key_required
def create_link():
    """Create a short link via REST API v1."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return problem_response(400, "JSON object body is required")

    user_id = g.api_user["id"]
    user_tier = g.api_user["membership_tier"]
    tier_rules = MEMBERSHIP_TIERS.get(user_tier, MEMBERSHIP_TIERS["free"])

    current_count = query_db(
        "SELECT COUNT(*) AS count FROM links WHERE user_id = ?",
        [user_id],
        one=True,
    )["count"]
    if current_count >= tier_rules["max_links"]:
        return problem_response(
            403,
            f"Tier limit reached: {tier_rules['name']} allows "
            f"at most {tier_rules['max_links']} links",
        )

    primary_url = data.get("primary_url")
    if not is_valid_http_url(primary_url):
        return problem_response(400, "primary_url must be a valid http or https URL")

    # Explicit JSON null means the same as omitting these optional URLs:
    # both fall back to primary_url instead of failing validation.
    returning_url = data.get("returning_url")
    if returning_url is None:
        returning_url = primary_url
    if not is_valid_http_url(returning_url):
        return problem_response(400, "returning_url must be a valid http or https URL")

    cta_url = data.get("cta_url")
    if cta_url is None:
        cta_url = primary_url
    if not is_valid_http_url(cta_url):
        return problem_response(400, "cta_url must be a valid http or https URL")

    raw_behavior_rule = data.get("behavior_rule", "standard")
    if not isinstance(raw_behavior_rule, str):
        return problem_response(400, "Invalid behavior_rule")
    behavior_rule = raw_behavior_rule.strip().lower() or "standard"
    if behavior_rule not in ALLOWED_BEHAVIOR_RULES:
        return problem_response(
            400,
            "behavior_rule must be one of: " + ", ".join(sorted(ALLOWED_BEHAVIOR_RULES)),
        )
    if user_tier == "free" and behavior_rule in ("progression", "password_protected"):
        return problem_response(403, f"The '{behavior_rule}' feature requires an upgrade.")

    password_hash = None
    raw_password = data.get("password")
    if behavior_rule == "password_protected":
        if not isinstance(raw_password, str) or not raw_password.strip():
            return problem_response(
                400,
                "password is required when behavior_rule is 'password_protected'",
            )
        password_hash = generate_password_hash(raw_password.strip())
    elif raw_password not in (None, ""):
        return problem_response(
            400,
            "password can only be set when behavior_rule is 'password_protected'",
        )

    behavior_rule_id = None
    if "behavior_rule_id" in data:
        behavior_rule_id, err = _validate_behavior_rule_id(
            data.get("behavior_rule_id"), user_id
        )
        if err:
            return err

    security_profile_id = None
    if "security_profile_id" in data:
        security_profile_id, err = _validate_security_profile_id(
            data.get("security_profile_id"), user_id, user_tier
        )
        if err:
            return err

    preview_title, err_msg = _clean_preview_text(
        data.get("preview_title"), 200, "Preview title"
    )
    if err_msg:
        return problem_response(400, err_msg)

    preview_description, err_msg = _clean_preview_text(
        data.get("preview_description"), 500, "Preview description"
    )
    if err_msg:
        return problem_response(400, err_msg)

    raw_preview_image = (
        data.get("preview_image")
        if "preview_image" in data
        else data.get("preview_image_url")
    )
    preview_image, err_msg = _clean_preview_image(raw_preview_image)
    if err_msg:
        return problem_response(400, err_msg)

    max_clicks, max_clicks_error = parse_max_clicks(data.get("max_clicks"))
    if max_clicks_error:
        return problem_response(400, max_clicks_error)

    raw_code = data.get("code")
    if raw_code is not None:
        if not isinstance(raw_code, str) or not _CODE_RE.match(raw_code.strip()):
            return problem_response(
                400,
                "code must be 3-32 alphanumeric, hyphen, or underscore characters",
            )
        code = raw_code.strip()
        if code.lower() in _RESERVED_CODES:
            return problem_response(400, f"Link code '{code}' is reserved")
        if query_db("SELECT id FROM links WHERE code = ?", [code], one=True):
            return problem_response(400, "Link code already exists")
    else:
        code = generate_code()

    app_hosts = get_request_app_hosts()
    for field_name, candidate_url in (
        ("primary_url", primary_url),
        ("returning_url", returning_url),
        ("cta_url", cta_url),
    ):
        is_safe, safety_error = validate_destination_url(
            candidate_url,
            link_code=code,
            app_hosts=app_hosts,
        )
        if not is_safe:
            return problem_response(400, f"{field_name}: {safety_error}")

    now = utcnow()
    if "expires_at" in data:
        expires_at, err = _validate_expiry_for_tier(
            data.get("expires_at"), tier_rules, now
        )
        if err:
            return err
    else:
        expires_at = (
            (now + timedelta(days=tier_rules["validity_days"])).isoformat()
            if tier_rules["validity_days"]
            else None
        )

    try:
        execute_db(
            """
            INSERT INTO links
                (code, primary_url, returning_url, cta_url, behavior_rule,
                 behavior_rule_id, security_profile_id, password_hash,
                 preview_title, preview_description, preview_image,
                 created_at, state, user_id, expires_at, max_clicks)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Active', ?, ?, ?)
            """,
            [
                code,
                primary_url,
                returning_url,
                cta_url,
                behavior_rule,
                behavior_rule_id,
                security_profile_id,
                password_hash,
                preview_title,
                preview_description,
                preview_image,
                now.isoformat(),
                user_id,
                expires_at,
                max_clicks,
            ],
        )
    except sqlite3.IntegrityError:
        return problem_response(400, "Link code already exists")
    except Exception:
        return problem_response(500, "Failed to create link")

    created = query_db(
        f"SELECT {_LINK_FIELDS} FROM links WHERE code = ?",
        [code],
        one=True,
    )
    _track_api_activity(
        user_id,
        "create_link",
        f"Created link via API v1: {code} -> {primary_url} (key #{g.api_key_id})",
    )
    return jsonify({"link": _serialize_link(created)}), 201


@api_bp.route("/links/bulk", methods=["POST"])
@api_key_required
def bulk_links():
    """Bulk pause, resume, or delete owned links by link_ids or codes."""
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return problem_response(400, "JSON object body is required")

    raw_action = data.get("action")
    if not isinstance(raw_action, str):
        return problem_response(400, "action must be 'pause', 'resume', or 'delete'")
    action = raw_action.strip().lower()
    if action not in ("pause", "resume", "delete"):
        return problem_response(400, "action must be 'pause', 'resume', or 'delete'")

    has_ids = "link_ids" in data or "ids" in data
    has_codes = "codes" in data
    if has_ids and has_codes:
        return problem_response(400, "Provide either link_ids or codes, not both")
    if not has_ids and not has_codes:
        return problem_response(400, "link_ids or codes is required")

    user_id = g.api_user["id"]
    if has_codes:
        codes, error = _parse_code_list(data.get("codes"))
        if error:
            return problem_response(400, error)
        placeholders = ", ".join("?" for _ in codes)
        owned_links = query_db(
            f"SELECT id, code, state, auto_disabled, "
            f"COALESCE(manually_paused, 0) AS manually_paused, preview_image "
            f"FROM links WHERE user_id = ? AND code IN ({placeholders})",
            [user_id] + codes,
        )
        requested_codes = codes
        requested_ids = None
    else:
        raw_ids = data.get("link_ids") if "link_ids" in data else data.get("ids")
        link_ids, error = _parse_link_id_list(raw_ids)
        if error:
            return problem_response(400, error)
        placeholders = ", ".join("?" for _ in link_ids)
        owned_links = query_db(
            f"SELECT id, code, state, auto_disabled, "
            f"COALESCE(manually_paused, 0) AS manually_paused, preview_image "
            f"FROM links WHERE user_id = ? AND id IN ({placeholders})",
            [user_id] + link_ids,
        )
        requested_ids = link_ids
        requested_codes = None

    if not owned_links:
        return problem_response(404, "No matching links found")

    owned_ids_set = {row["id"] for row in owned_links}
    owned_codes_set = {row["code"] for row in owned_links}
    skipped_ids = (
        [lid for lid in requested_ids if lid not in owned_ids_set]
        if requested_ids is not None
        else []
    )
    skipped_codes = (
        [c for c in requested_codes if c not in owned_codes_set]
        if requested_codes is not None
        else []
    )

    db = get_db()
    if action == "delete":
        owned_ids = [row["id"] for row in owned_links]
        owned_codes = [row["code"] for row in owned_links]
        preview_images = [row["preview_image"] for row in owned_links]
        del_placeholders = ", ".join("?" for _ in owned_ids)
        try:
            db.execute(
                f"DELETE FROM visits WHERE link_id IN ({del_placeholders})", owned_ids
            )
            db.execute(
                f"DELETE FROM ddos_events WHERE link_id IN ({del_placeholders})",
                owned_ids,
            )
            db.execute(
                f"DELETE FROM ad_impressions WHERE link_id IN ({del_placeholders})",
                owned_ids,
            )
            db.execute(
                f"DELETE FROM links WHERE user_id = ? AND id IN ({del_placeholders})",
                [user_id] + owned_ids,
            )
            db.commit()
        except Exception:
            db.rollback()
            return problem_response(500, "Failed to delete selected links")

        for preview_image in preview_images:
            _cleanup_unused_preview_image(preview_image)

        _track_api_activity(
            user_id,
            "bulk_delete_links",
            f"Bulk deleted {len(owned_ids)} link(s) via API v1 (key #{g.api_key_id})",
        )
        payload = {
            "action": "delete",
            "deleted_count": len(owned_ids),
            "deleted_ids": owned_ids,
            "deleted_codes": owned_codes,
            "skipped_ids": skipped_ids,
        }
        if requested_codes is not None:
            payload["skipped_codes"] = skipped_codes
        return jsonify(payload), 200

    updated_ids = []
    updated_codes = []
    skipped_auto_disabled_ids = []
    now = utcnow()
    try:
        for row in owned_links:
            lid = row["id"]
            if action == "pause":
                new_state = PAUSED_STATE if not row["auto_disabled"] else row["state"]
                db.execute(
                    "UPDATE links SET manually_paused = 1, state = ? "
                    "WHERE id = ? AND user_id = ?",
                    [new_state, lid, user_id],
                )
                updated_ids.append(lid)
                updated_codes.append(row["code"])
            else:
                if row["auto_disabled"]:
                    skipped_auto_disabled_ids.append(lid)
                    continue
                restored = evaluate_state(lid, now)
                db.execute(
                    "UPDATE links SET manually_paused = 0, state = ? "
                    "WHERE id = ? AND user_id = ?",
                    [restored, lid, user_id],
                )
                updated_ids.append(lid)
                updated_codes.append(row["code"])
        db.commit()
    except Exception:
        db.rollback()
        return problem_response(500, "Failed to update selected links")

    if action == "resume" and not updated_ids and skipped_auto_disabled_ids:
        return problem_response(
            409,
            "Selected links were auto-disabled by DDoS protection and cannot be resumed via bulk action",
            updated_count=0,
            updated_ids=[],
            skipped_auto_disabled_ids=skipped_auto_disabled_ids,
        )

    if updated_ids:
        act_type = "bulk_pause_links" if action == "pause" else "bulk_resume_links"
        verb = "paused" if action == "pause" else "resumed"
        _track_api_activity(
            user_id,
            act_type,
            f"Bulk {verb} {len(updated_ids)} link(s) via API v1 (key #{g.api_key_id})",
        )

    payload = {
        "action": action,
        "updated_count": len(updated_ids),
        "updated_ids": updated_ids,
        "updated_codes": updated_codes,
        "skipped_ids": skipped_ids,
        "skipped_auto_disabled_ids": skipped_auto_disabled_ids,
    }
    if requested_codes is not None:
        payload["skipped_codes"] = skipped_codes
    return jsonify(payload), 200


@api_bp.route("/links/<code>", methods=["GET"])
@api_key_required
def get_link(code):
    """Retrieve a single owned link by code."""
    row, err = _get_owned_link(code)
    if err:
        return err
    return jsonify({"link": _serialize_link(row)}), 200


@api_bp.route("/links/<code>", methods=["PATCH"])
@api_key_required
def update_link(code):
    """Update an owned link's URLs, behavior rule, metadata, expiry, max_clicks, or state."""
    row, err = _get_owned_link(code)
    if err:
        return err

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return problem_response(400, "JSON object body is required")

    user_id = g.api_user["id"]
    user_tier = g.api_user["membership_tier"]
    tier_rules = MEMBERSHIP_TIERS.get(user_tier, MEMBERSHIP_TIERS["free"])

    updates = []
    values = []
    replaced_preview_image = None

    app_hosts = get_request_app_hosts()
    for field in ("primary_url", "returning_url", "cta_url"):
        if field in data:
            if not is_valid_http_url(data[field]):
                return problem_response(400, f"{field} must be a valid http or https URL")
            cleaned_url = data[field]
            is_safe, safety_error = validate_destination_url(
                cleaned_url,
                link_code=row["code"],
                app_hosts=app_hosts,
            )
            if not is_safe:
                return problem_response(400, f"{field}: {safety_error}")
            updates.append(f"{field} = ?")
            values.append(cleaned_url)
            if field == "primary_url" and cleaned_url != row["primary_url"]:
                updates.extend([
                    "health_status = NULL",
                    "last_http_status = NULL",
                    "last_health_check_at = NULL",
                ])

    target_rule = row["behavior_rule"] or "standard"
    if "behavior_rule" in data:
        raw_rule = data.get("behavior_rule")
        if not isinstance(raw_rule, str):
            return problem_response(400, "Invalid behavior_rule")
        new_rule = raw_rule.strip().lower()
        if new_rule not in ALLOWED_BEHAVIOR_RULES:
            return problem_response(
                400,
                "behavior_rule must be one of: " + ", ".join(sorted(ALLOWED_BEHAVIOR_RULES)),
            )
        if user_tier == "free" and new_rule in ("progression", "password_protected"):
            return problem_response(403, f"The '{new_rule}' feature requires an upgrade.")
        target_rule = new_rule
        updates.append("behavior_rule = ?")
        values.append(new_rule)

    if target_rule == "password_protected":
        if "password" in data:
            raw_password = data.get("password")
            if not isinstance(raw_password, str) or not raw_password.strip():
                return problem_response(
                    400,
                    "password must be a non-empty string for 'password_protected' links",
                )
            updates.append("password_hash = ?")
            values.append(generate_password_hash(raw_password.strip()))
        elif not row["password_hash"]:
            return problem_response(
                400,
                "password is required when behavior_rule is 'password_protected'",
            )
    else:
        if "password" in data and data.get("password") not in (None, ""):
            return problem_response(
                400,
                "password can only be set when behavior_rule is 'password_protected'",
            )
        if "behavior_rule" in data:
            updates.append("password_hash = NULL")

    if "behavior_rule_id" in data:
        rule_id, err = _validate_behavior_rule_id(data.get("behavior_rule_id"), user_id)
        if err:
            return err
        updates.append("behavior_rule_id = ?")
        values.append(rule_id)

    if "security_profile_id" in data:
        profile_id, err = _validate_security_profile_id(
            data.get("security_profile_id"), user_id, user_tier
        )
        if err:
            return err
        updates.append("security_profile_id = ?")
        values.append(profile_id)

    for key, limit, label, column in (
        ("preview_title", 200, "Preview title", "preview_title"),
        ("preview_description", 500, "Preview description", "preview_description"),
    ):
        if key in data:
            cleaned, err_msg = _clean_preview_text(data.get(key), limit, label)
            if err_msg:
                return problem_response(400, err_msg)
            updates.append(f"{column} = ?")
            values.append(cleaned)

    if "preview_image" in data or "preview_image_url" in data:
        raw_image = (
            data.get("preview_image")
            if "preview_image" in data
            else data.get("preview_image_url")
        )
        cleaned, err_msg = _clean_preview_image(raw_image)
        if err_msg:
            return problem_response(400, err_msg)
        updates.append("preview_image = ?")
        values.append(cleaned)
        replaced_preview_image = row["preview_image"]

    if "expires_at" in data:
        created_ref = _parse_naive_utc(row["created_at"], utcnow())
        expires_at, err = _validate_expiry_for_tier(
            data.get("expires_at"), tier_rules, created_ref
        )
        if err:
            return err
        updates.append("expires_at = ?")
        values.append(expires_at)

    if "max_clicks" in data:
        max_clicks, max_clicks_error = parse_max_clicks(data.get("max_clicks"))
        if max_clicks_error:
            return problem_response(400, max_clicks_error)
        updates.append("max_clicks = ?")
        values.append(max_clicks)

    if "state" in data:
        state = data["state"]
        if state not in ("Active", "Paused"):
            return problem_response(400, "state must be 'Active' or 'Paused'")
        if state == "Active" and row["auto_disabled"]:
            return problem_response(
                409,
                "Link was automatically disabled by DDoS protection and cannot be resumed",
            )
        updates.append("state = ?")
        values.append(state)
        updates.append("manually_paused = ?")
        values.append(1 if state == "Paused" else 0)

    if not updates:
        return problem_response(400, "No valid updatable fields provided")

    values.extend([row["id"], user_id])
    try:
        execute_db(
            f"UPDATE links SET {', '.join(updates)} WHERE id = ? AND user_id = ?",
            values,
        )
    except Exception:
        return problem_response(500, "Failed to update link")

    if replaced_preview_image:
        _cleanup_unused_preview_image(replaced_preview_image)

    updated = query_db(
        f"SELECT {_LINK_FIELDS} FROM links WHERE id = ?",
        [row["id"]],
        one=True,
    )
    _track_api_activity(
        user_id,
        "update_link",
        f"Updated link via API v1: {row['code']} (key #{g.api_key_id})",
    )
    return jsonify({"link": _serialize_link(updated)}), 200


@api_bp.route("/links/<code>", methods=["DELETE"])
@api_key_required
def delete_link(code):
    """Delete an owned link and its associated rows."""
    row, err = _get_owned_link(code)
    if err:
        return err

    db = get_db()
    try:
        db.execute("DELETE FROM visits WHERE link_id = ?", [row["id"]])
        db.execute("DELETE FROM ddos_events WHERE link_id = ?", [row["id"]])
        db.execute("DELETE FROM ad_impressions WHERE link_id = ?", [row["id"]])
        db.execute(
            "DELETE FROM links WHERE id = ? AND user_id = ?",
            [row["id"], g.api_user["id"]],
        )
        db.commit()
    except Exception:
        db.rollback()
        return problem_response(500, "Failed to delete link")

    _cleanup_unused_preview_image(row["preview_image"])
    _track_api_activity(
        g.api_user["id"],
        "delete_link",
        f"Deleted link via API v1: {code} (key #{g.api_key_id})",
    )
    return jsonify({"deleted": True, "code": code}), 200


@api_bp.route("/links/<code>/stats", methods=["GET"])
@api_key_required
def get_link_stats(code):
    """Return click and visitor analytics for an owned link."""
    row, err = _get_owned_link(code)
    if err:
        return err

    try:
        retention_clause, retention_params = visit_retention_clause(g.api_user["id"])
        visit_params = [row["id"], *retention_params]
        summary = query_db(
            "SELECT COUNT(*) AS total_clicks, "
            "COUNT(DISTINCT session_id) AS unique_visitors, "
            "SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_clicks "
            f"FROM visits WHERE link_id = ?{retention_clause}",
            visit_params,
            one=True,
        )
        top_countries = query_db(
            "SELECT COALESCE(country, 'Unknown') AS country, COUNT(*) AS count "
            f"FROM visits WHERE link_id = ?{retention_clause} "
            "GROUP BY country ORDER BY count DESC LIMIT 5",
            visit_params,
        )
        top_devices = query_db(
            "SELECT COALESCE(device, 'Unknown') AS device, COUNT(*) AS count "
            f"FROM visits WHERE link_id = ?{retention_clause} "
            "GROUP BY device ORDER BY count DESC LIMIT 5",
            visit_params,
        )
    except Exception:
        return problem_response(500, "Failed to fetch link statistics")

    return (
        jsonify(
            {
                "code": code,
                "total_clicks": summary["total_clicks"] if summary else 0,
                "unique_visitors": summary["unique_visitors"] if summary else 0,
                "suspicious_clicks": (summary["suspicious_clicks"] or 0) if summary else 0,
                "top_countries": [dict(r) for r in top_countries],
                "top_devices": [dict(r) for r in top_devices],
            }
        ),
        200,
    )


@api_bp.route("/links/<code>/check-health", methods=["POST"])
@api_key_required
def check_link_health(code):
    """Probe an owned link's destination on demand and persist its health.

    Ownership is checked before probing, and check_link_health_by_id()
    re-validates the destination (including every redirect hop) against
    SSRF, redirect-loop, and blocked-domain rules before any request.
    """
    row, err = _get_owned_link(code)
    if err:
        return err

    result = check_link_health_by_id(
        row["id"], app_hosts=get_request_app_hosts()
    )
    if result is None:
        return problem_response(404, "Link not found")

    updated = query_db(
        f"SELECT {_LINK_FIELDS} FROM links WHERE id = ?",
        [row["id"]],
        one=True,
    )
    return (
        jsonify(
            {
                "code": result["code"],
                "link_id": result["link_id"],
                "health_status": result["health_status"],
                "last_http_status": result["last_http_status"],
                "last_health_check_at": result["last_health_check_at"],
                "error": result.get("error"),
                "link": _serialize_link(updated) if updated else None,
            }
        ),
        200,
    )


@api_bp.route("/analytics/overview", methods=["GET"])
@api_key_required
def analytics_overview():
    """Return account-wide analytics for the authenticated user's links.

    Visit totals respect the user's analytics retention window, matching
    the per-link stats endpoint and the dashboard overview.
    """
    user_id = g.api_user["id"]
    try:
        retention_clause, retention_params = visit_retention_clause(
            user_id, column="v.ts"
        )
        account_visits = (
            " FROM visits v JOIN links l ON v.link_id = l.id "
            "WHERE l.user_id = ?" + retention_clause
        )
        account_params = [user_id] + retention_params
        totals = query_db(
            "SELECT COUNT(*) AS total_clicks, "
            "COUNT(DISTINCT v.session_id) AS unique_visitors, "
            "SUM(CASE WHEN v.is_suspicious = 1 THEN 1 ELSE 0 END) "
            "AS suspicious_clicks" + account_visits,
            account_params,
            one=True,
        )
        link_stats = query_db(
            "SELECT state, COUNT(*) AS count FROM links "
            "WHERE user_id = ? GROUP BY state",
            [user_id],
        )
        daily = query_db(
            "SELECT substr(v.ts, 1, 10) AS date, COUNT(*) AS count"
            + account_visits
            + " GROUP BY date ORDER BY date",
            account_params,
        )
        # Per-link clicks need the retention clause on the visits alias
        # inside the correlated subquery, so reuse the same fragment.
        top_links = query_db(
            "SELECT l.code, "
            "(SELECT COUNT(*) FROM visits v "
            f"WHERE v.link_id = l.id{retention_clause}) AS clicks "
            "FROM links l WHERE l.user_id = ? "
            "ORDER BY clicks DESC, l.created_at DESC, l.id DESC LIMIT 5",
            retention_params + [user_id],
        )
    except Exception:
        return problem_response(500, "Failed to fetch analytics overview")

    status_counts = {row["state"]: row["count"] for row in link_stats}
    return (
        jsonify(
            {
                "total_links": sum(status_counts.values()),
                "total_clicks": totals["total_clicks"] if totals else 0,
                "unique_visitors": totals["unique_visitors"] if totals else 0,
                "suspicious_clicks": (
                    (totals["suspicious_clicks"] or 0) if totals else 0
                ),
                "status_counts": status_counts,
                "daily_clicks": [dict(row) for row in daily],
                "top_links": [dict(row) for row in top_links],
            }
        ),
        200,
    )


@api_bp.route("/behavior-rules", methods=["GET"])
@api_key_required
def list_behavior_rules():
    """List custom behavior rules owned by the authenticated API user."""
    rows = query_db(
        "SELECT id, rule_name, returning_window_hours, interested_threshold, "
        "engaged_threshold, requests_per_ip_per_minute, requests_per_ip_per_hour, "
        "requests_per_link_per_minute, burst_threshold, suspicious_threshold, "
        "ddos_threshold, is_default, created_at "
        "FROM behavior_rules WHERE user_id = ? "
        "ORDER BY is_default DESC, rule_name ASC",
        [g.api_user["id"]],
    )
    return jsonify({"behavior_rules": [_serialize_behavior_rule(r) for r in rows]}), 200


@api_bp.route("/security-profiles", methods=["GET"])
@api_key_required
def list_security_profiles():
    """List DDoS security profiles owned by the authenticated Elite Pro API user."""
    if g.api_user["membership_tier"] != "elite_pro":
        return problem_response(403, "Security profiles are an Elite Pro feature.")
    rows = query_db(
        "SELECT id, profile_name, requests_per_ip_per_minute, requests_per_ip_per_hour, "
        "requests_per_link_per_minute, burst_threshold, suspicious_threshold, "
        "ddos_threshold, rapid_click_limit, health_kill_switch, "
        "detection_window_minutes, is_default, created_at "
        "FROM security_profiles WHERE user_id = ? "
        "ORDER BY is_default DESC, profile_name ASC",
        [g.api_user["id"]],
    )
    return (
        jsonify({"security_profiles": [_serialize_security_profile(r) for r in rows]}),
        200,
    )


def _build_openapi_spec():
    rate_limit_headers = {
        "X-RateLimit-Limit": {
            "description": "Maximum requests allowed per sliding window for this API key.",
            "schema": {"type": "integer"},
        },
        "X-RateLimit-Remaining": {
            "description": "Remaining requests allowed in the current sliding window.",
            "schema": {"type": "integer"},
        },
    }
    rate_limit_429 = {
        "description": "API key rate limit exceeded",
        "headers": {
            **rate_limit_headers,
            "Retry-After": {
                "description": "Seconds to wait before retrying.",
                "schema": {"type": "integer"},
            },
        },
        "content": {
            "application/problem+json": {
                "schema": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string"},
                        "title": {"type": "string"},
                        "status": {"type": "integer"},
                        "detail": {"type": "string"},
                        "instance": {"type": "string"},
                        "retry_after": {"type": "integer"},
                    },
                    "required": ["type", "title", "status", "detail"],
                }
            }
        },
    }

    return {
        "openapi": "3.0.3",
        "info": {
            "title": "Smart Link Intelligence REST API",
            "version": "1.0.0",
            "description": (
                "Bearer-authenticated REST API v1 for managing smart links, "
                "behavior rules, security profiles, bulk operations, and analytics."
            ),
        },
        "servers": [{"url": "/api/v1"}],
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "API Key (sli_...)",
                }
            },
            "schemas": {
                "Error": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string"},
                        "title": {"type": "string"},
                        "status": {"type": "integer"},
                        "detail": {"type": "string"},
                        "instance": {"type": "string"},
                    },
                    "required": ["type", "title", "status", "detail"],
                },
                "Link": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "code": {"type": "string"},
                        "primary_url": {"type": "string", "format": "uri"},
                        "returning_url": {"type": "string", "format": "uri"},
                        "cta_url": {"type": "string", "format": "uri"},
                        "behavior_rule": {
                            "type": "string",
                            "enum": ["standard", "progression", "password_protected"],
                        },
                        "behavior_rule_id": {"type": "integer", "nullable": True},
                        "security_profile_id": {"type": "integer", "nullable": True},
                        "password_protected": {"type": "boolean"},
                        "preview_title": {"type": "string", "nullable": True},
                        "preview_description": {"type": "string", "nullable": True},
                        "preview_image": {"type": "string", "nullable": True},
                        "state": {"type": "string"},
                        "created_at": {"type": "string"},
                        "expires_at": {"type": "string", "nullable": True},
                        "max_clicks": {"type": "integer", "nullable": True},
                        "health_status": {
                            "type": "string",
                            "enum": ["healthy", "broken", "unreachable"],
                            "nullable": True,
                        },
                        "last_http_status": {"type": "integer", "nullable": True},
                        "last_health_check_at": {
                            "type": "string",
                            "nullable": True,
                        },
                    },
                },
                "LinkCreate": {
                    "type": "object",
                    "required": ["primary_url"],
                    "properties": {
                        "primary_url": {"type": "string", "format": "uri"},
                        "returning_url": {
                            "type": "string",
                            "format": "uri",
                            "nullable": True,
                            "description": (
                                "Optional; null or omitted defaults to primary_url."
                            ),
                        },
                        "cta_url": {
                            "type": "string",
                            "format": "uri",
                            "nullable": True,
                            "description": (
                                "Optional; null or omitted defaults to primary_url."
                            ),
                        },
                        "code": {"type": "string", "pattern": "^[A-Za-z0-9_-]{3,32}$"},
                        "behavior_rule": {
                            "type": "string",
                            "enum": ["standard", "progression", "password_protected"],
                            "default": "standard",
                        },
                        "password": {"type": "string"},
                        "behavior_rule_id": {"type": "integer", "nullable": True},
                        "security_profile_id": {"type": "integer", "nullable": True},
                        "expires_at": {"type": "string", "nullable": True},
                        "max_clicks": {"type": "integer", "minimum": 1, "nullable": True},
                        "preview_title": {"type": "string", "maxLength": 200, "nullable": True},
                        "preview_description": {
                            "type": "string",
                            "maxLength": 500,
                            "nullable": True,
                        },
                        "preview_image": {"type": "string", "nullable": True},
                    },
                },
                "LinkUpdate": {
                    "type": "object",
                    "properties": {
                        "primary_url": {"type": "string", "format": "uri"},
                        "returning_url": {"type": "string", "format": "uri"},
                        "cta_url": {"type": "string", "format": "uri"},
                        "behavior_rule": {
                            "type": "string",
                            "enum": ["standard", "progression", "password_protected"],
                        },
                        "password": {"type": "string"},
                        "behavior_rule_id": {"type": "integer", "nullable": True},
                        "security_profile_id": {"type": "integer", "nullable": True},
                        "expires_at": {"type": "string", "nullable": True},
                        "max_clicks": {"type": "integer", "minimum": 1, "nullable": True},
                        "preview_title": {"type": "string", "maxLength": 200, "nullable": True},
                        "preview_description": {
                            "type": "string",
                            "maxLength": 500,
                            "nullable": True,
                        },
                        "preview_image": {"type": "string", "nullable": True},
                        "state": {"type": "string", "enum": ["Active", "Paused"]},
                    },
                },
                "BulkActionRequest": {
                    "type": "object",
                    "required": ["action"],
                    "properties": {
                        "action": {"type": "string", "enum": ["pause", "resume", "delete"]},
                        "link_ids": {
                            "type": "array",
                            "items": {"type": "integer", "minimum": 1},
                        },
                        "codes": {"type": "array", "items": {"type": "string"}},
                    },
                },
                "BehaviorRule": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "rule_name": {"type": "string"},
                        "returning_window_hours": {"type": "integer"},
                        "interested_threshold": {"type": "integer"},
                        "engaged_threshold": {"type": "integer"},
                        "requests_per_ip_per_minute": {"type": "integer"},
                        "requests_per_ip_per_hour": {"type": "integer"},
                        "requests_per_link_per_minute": {"type": "integer"},
                        "burst_threshold": {"type": "integer"},
                        "suspicious_threshold": {"type": "integer"},
                        "ddos_threshold": {"type": "integer"},
                        "is_default": {"type": "boolean"},
                        "created_at": {"type": "string"},
                    },
                },
                "SecurityProfile": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "integer"},
                        "profile_name": {"type": "string"},
                        "requests_per_ip_per_minute": {"type": "integer"},
                        "requests_per_ip_per_hour": {"type": "integer"},
                        "requests_per_link_per_minute": {"type": "integer"},
                        "burst_threshold": {"type": "integer"},
                        "suspicious_threshold": {"type": "integer"},
                        "ddos_threshold": {"type": "integer"},
                        "rapid_click_limit": {"type": "number"},
                        "health_kill_switch": {"type": "integer"},
                        "detection_window_minutes": {"type": "integer"},
                        "is_default": {"type": "boolean"},
                        "created_at": {"type": "string"},
                    },
                },
            },
        },
        "paths": {
            "/links": {
                "get": {
                    "summary": "List owned links",
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {"name": "page", "in": "query", "schema": {"type": "integer", "default": 1}},
                        {
                            "name": "per_page",
                            "in": "query",
                            "schema": {"type": "integer", "default": 20, "maximum": 100},
                        },
                        {"name": "q", "in": "query", "schema": {"type": "string"}},
                        {
                            "name": "state",
                            "in": "query",
                            "schema": {"type": "string", "enum": list(OVERVIEW_FILTER_STATES)},
                        },
                        {
                            "name": "behavior_rule",
                            "in": "query",
                            "schema": {
                                "type": "string",
                                "enum": sorted(ALLOWED_BEHAVIOR_RULES),
                            },
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Paginated links list",
                            "headers": rate_limit_headers,
                        },
                        "400": {"description": "Invalid query parameter"},
                        "401": {"description": "Unauthorized"},
                        "429": rate_limit_429,
                    },
                },
                "post": {
                    "summary": "Create a smart link",
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/LinkCreate"}
                            }
                        },
                    },
                    "responses": {
                        "201": {
                            "description": "Link created",
                            "headers": rate_limit_headers,
                        },
                        "400": {"description": "Validation error"},
                        "401": {"description": "Unauthorized"},
                        "403": {"description": "Tier limit or feature gate exceeded"},
                        "429": rate_limit_429,
                    },
                },
            },
            "/links/bulk": {
                "post": {
                    "summary": "Bulk pause, resume, or delete owned links",
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/BulkActionRequest"}
                            }
                        },
                    },
                    "responses": {
                        "200": {
                            "description": "Bulk operation completed",
                            "headers": rate_limit_headers,
                        },
                        "400": {"description": "Validation error"},
                        "401": {"description": "Unauthorized"},
                        "404": {"description": "No matching owned links found"},
                        "409": {"description": "All matched links are auto-disabled"},
                        "429": rate_limit_429,
                    },
                }
            },
            "/links/{code}": {
                "parameters": [
                    {"name": "code", "in": "path", "required": True, "schema": {"type": "string"}}
                ],
                "get": {
                    "summary": "Get an owned link",
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {"description": "Link details", "headers": rate_limit_headers},
                        "401": {"description": "Unauthorized"},
                        "403": {"description": "Forbidden"},
                        "404": {"description": "Link not found"},
                        "429": rate_limit_429,
                    },
                },
                "patch": {
                    "summary": "Update an owned link",
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/LinkUpdate"}
                            }
                        },
                    },
                    "responses": {
                        "200": {"description": "Link updated", "headers": rate_limit_headers},
                        "400": {"description": "Validation error"},
                        "401": {"description": "Unauthorized"},
                        "403": {"description": "Forbidden or feature gate"},
                        "404": {"description": "Link not found"},
                        "409": {"description": "Link is auto-disabled by DDoS protection"},
                        "429": rate_limit_429,
                    },
                },
                "delete": {
                    "summary": "Delete an owned link",
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {"description": "Link deleted", "headers": rate_limit_headers},
                        "401": {"description": "Unauthorized"},
                        "403": {"description": "Forbidden"},
                        "404": {"description": "Link not found"},
                        "429": rate_limit_429,
                    },
                },
            },
            "/links/{code}/stats": {
                "parameters": [
                    {"name": "code", "in": "path", "required": True, "schema": {"type": "string"}}
                ],
                "get": {
                    "summary": "Get click and visitor statistics for an owned link",
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {"description": "Link statistics", "headers": rate_limit_headers},
                        "401": {"description": "Unauthorized"},
                        "403": {"description": "Forbidden"},
                        "404": {"description": "Link not found"},
                        "429": rate_limit_429,
                    },
                },
            },
            "/links/{code}/check-health": {
                "parameters": [
                    {"name": "code", "in": "path", "required": True, "schema": {"type": "string"}}
                ],
                "post": {
                    "summary": (
                        "Probe an owned link's destination health on demand "
                        "(SSRF-checked) and persist the result"
                    ),
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {
                            "description": (
                                "Health check result with health_status, "
                                "last_http_status, last_health_check_at, and "
                                "the updated link"
                            ),
                            "headers": rate_limit_headers,
                        },
                        "401": {"description": "Unauthorized"},
                        "403": {"description": "Forbidden"},
                        "404": {"description": "Link not found"},
                        "429": rate_limit_429,
                    },
                },
            },
            "/analytics/overview": {
                "get": {
                    "summary": (
                        "Account-wide analytics overview for owned links, "
                        "respecting the analytics retention window"
                    ),
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {
                            "description": (
                                "Total links/clicks/visitors, suspicious "
                                "clicks, status counts, daily clicks, and "
                                "top links"
                            ),
                            "headers": rate_limit_headers,
                        },
                        "401": {"description": "Unauthorized"},
                        "429": rate_limit_429,
                    },
                }
            },
            "/behavior-rules": {
                "get": {
                    "summary": "List owned behavior rules",
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {"description": "Behavior rules list", "headers": rate_limit_headers},
                        "401": {"description": "Unauthorized"},
                        "429": rate_limit_429,
                    },
                }
            },
            "/security-profiles": {
                "get": {
                    "summary": "List owned security profiles (Elite Pro)",
                    "security": [{"bearerAuth": []}],
                    "responses": {
                        "200": {
                            "description": "Security profiles list",
                            "headers": rate_limit_headers,
                        },
                        "401": {"description": "Unauthorized"},
                        "403": {"description": "Elite Pro membership required"},
                        "429": rate_limit_429,
                    },
                }
            },
            "/openapi.json": {
                "get": {
                    "summary": "Retrieve OpenAPI 3.0 specification",
                    "responses": {
                        "200": {"description": "OpenAPI 3.0.3 JSON document"}
                    },
                }
            },
        },
    }


@api_bp.route("/openapi.json", methods=["GET"])
def openapi_spec():
    """Serve the OpenAPI 3.0.3 specification for REST API v1."""
    return jsonify(_build_openapi_spec()), 200
