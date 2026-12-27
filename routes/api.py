"""
Smart Link Intelligence - REST API v1 Blueprint
Bearer-authenticated JSON endpoints for link management and analytics.
"""

import hashlib
import hmac
import re
import sqlite3
from datetime import timedelta
from functools import wraps
from urllib.parse import urlparse

from flask import Blueprint, g, jsonify, request

from config import MEMBERSHIP_TIERS
from database import execute_db, query_db
from routes.links import parse_max_clicks
from utils import generate_code, utcnow

api_bp = Blueprint("api", __name__, url_prefix="/api/v1")

_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{3,32}$")
_LINK_FIELDS = (
    "id, code, primary_url, returning_url, cta_url, behavior_rule, "
    "state, created_at, expires_at, max_clicks"
)


def _is_valid_http_url(raw_url):
    if not isinstance(raw_url, str):
        return False
    cleaned = raw_url.strip()
    if not cleaned:
        return False
    parsed = urlparse(cleaned)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _serialize_link(row):
    return {
        "id": row["id"],
        "code": row["code"],
        "primary_url": row["primary_url"],
        "returning_url": row["returning_url"],
        "cta_url": row["cta_url"],
        "behavior_rule": row["behavior_rule"],
        "state": row["state"],
        "created_at": row["created_at"],
        "expires_at": row["expires_at"],
        "max_clicks": row["max_clicks"],
    }


def api_key_required(fn):
    """Authenticate requests via Authorization: Bearer <token>."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Missing or invalid Authorization header"}), 401
        raw_token = auth_header[7:].strip()
        if not raw_token:
            return jsonify({"error": "Missing or invalid Authorization header"}), 401

        candidate_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
        key_row = query_db(
            "SELECT k.id, k.user_id, k.key_hash, k.revoked_at, "
            "u.username, u.membership_tier "
            "FROM api_keys k JOIN users u ON k.user_id = u.id "
            "WHERE k.key_hash = ?",
            [candidate_hash],
            one=True,
        )
        if not key_row or not hmac.compare_digest(key_row["key_hash"], candidate_hash):
            return jsonify({"error": "Invalid API key"}), 401
        if key_row["revoked_at"] is not None:
            return jsonify({"error": "API key has been revoked"}), 401

        execute_db(
            "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
            [utcnow().isoformat(), key_row["id"]],
        )
        g.api_user = {
            "id": key_row["user_id"],
            "username": key_row["username"],
            "membership_tier": key_row["membership_tier"] or "free",
        }
        g.api_key_id = key_row["id"]
        return fn(*args, **kwargs)

    return wrapper


def _get_owned_link(code):
    row = query_db(
        f"SELECT {_LINK_FIELDS}, user_id, manually_paused, auto_disabled FROM links WHERE code = ?",
        [code],
        one=True,
    )
    if not row:
        return None, (jsonify({"error": "Link not found"}), 404)
    if row["user_id"] != g.api_user["id"]:
        return None, (jsonify({"error": "Forbidden"}), 403)
    return row, None


@api_bp.route("/links", methods=["GET"])
@api_key_required
def list_links():
    """List links owned by the authenticated API user (paginated)."""
    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 20))
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid pagination parameters"}), 400

    if page < 1 or page > 1_000_000 or per_page < 1 or per_page > 100:
        return jsonify({"error": "Invalid pagination parameters"}), 400

    offset = (page - 1) * per_page
    total_row = query_db(
        "SELECT COUNT(*) AS count FROM links WHERE user_id = ?",
        [g.api_user["id"]],
        one=True,
    )
    total = total_row["count"] if total_row else 0
    rows = query_db(
        f"SELECT {_LINK_FIELDS} FROM links WHERE user_id = ? "
        "ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        [g.api_user["id"], per_page, offset],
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
        return jsonify({"error": "JSON object body is required"}), 400

    user_tier = g.api_user["membership_tier"]
    tier_rules = MEMBERSHIP_TIERS.get(user_tier, MEMBERSHIP_TIERS["free"])

    current_count = query_db(
        "SELECT COUNT(*) AS count FROM links WHERE user_id = ?",
        [g.api_user["id"]],
        one=True,
    )["count"]
    if current_count >= tier_rules["max_links"]:
        return (
            jsonify(
                {
                    "error": (
                        f"Tier limit reached: {tier_rules['name']} allows "
                        f"at most {tier_rules['max_links']} links"
                    )
                }
            ),
            403,
        )

    primary_url = data.get("primary_url")
    if not _is_valid_http_url(primary_url):
        return jsonify({"error": "primary_url must be a valid http or https URL"}), 400
    primary_url = primary_url.strip()

    returning_url = data.get("returning_url", primary_url)
    if not _is_valid_http_url(returning_url):
        return jsonify({"error": "returning_url must be a valid http or https URL"}), 400
    returning_url = returning_url.strip()

    cta_url = data.get("cta_url", primary_url)
    if not _is_valid_http_url(cta_url):
        return jsonify({"error": "cta_url must be a valid http or https URL"}), 400
    cta_url = cta_url.strip()

    max_clicks, max_clicks_error = parse_max_clicks(data.get("max_clicks"))
    if max_clicks_error:
        return jsonify({"error": max_clicks_error}), 400

    raw_code = data.get("code")
    if raw_code is not None:
        if not isinstance(raw_code, str) or not _CODE_RE.match(raw_code.strip()):
            return (
                jsonify(
                    {"error": "code must be 3-32 alphanumeric, hyphen, or underscore characters"}
                ),
                400,
            )
        code = raw_code.strip()
        if query_db("SELECT id FROM links WHERE code = ?", [code], one=True):
            return jsonify({"error": "Link code already exists"}), 400
    else:
        code = generate_code()

    now = utcnow()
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
                 created_at, state, user_id, expires_at, max_clicks)
            VALUES (?, ?, ?, ?, 'standard', ?, 'Active', ?, ?, ?)
            """,
            [
                code,
                primary_url,
                returning_url,
                cta_url,
                now.isoformat(),
                g.api_user["id"],
                expires_at,
                max_clicks,
            ],
        )
    except sqlite3.IntegrityError:
        return jsonify({"error": "Link code already exists"}), 400
    except Exception:
        return jsonify({"error": "Failed to create link"}), 500

    created = query_db(
        f"SELECT {_LINK_FIELDS} FROM links WHERE code = ?",
        [code],
        one=True,
    )
    return jsonify({"link": _serialize_link(created)}), 201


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
    """Update an owned link's URLs, max_clicks, or state."""
    row, err = _get_owned_link(code)
    if err:
        return err

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "JSON object body is required"}), 400

    updates = []
    values = []

    for field in ("primary_url", "returning_url", "cta_url"):
        if field in data:
            if not _is_valid_http_url(data[field]):
                return jsonify({"error": f"{field} must be a valid http or https URL"}), 400
            updates.append(f"{field} = ?")
            values.append(data[field].strip())

    if "max_clicks" in data:
        max_clicks, max_clicks_error = parse_max_clicks(data.get("max_clicks"))
        if max_clicks_error:
            return jsonify({"error": max_clicks_error}), 400
        updates.append("max_clicks = ?")
        values.append(max_clicks)

    if "state" in data:
        state = data["state"]
        if state not in ("Active", "Paused"):
            return jsonify({"error": "state must be 'Active' or 'Paused'"}), 400
        if state == "Active" and row["auto_disabled"]:
            return (
                jsonify(
                    {
                        "error": "Link was automatically disabled by DDoS protection and cannot be resumed"
                    }
                ),
                409,
            )
        updates.append("state = ?")
        values.append(state)
        updates.append("manually_paused = ?")
        values.append(1 if state == "Paused" else 0)

    if not updates:
        return jsonify({"error": "No valid updatable fields provided"}), 400

    values.extend([row["id"], g.api_user["id"]])
    try:
        execute_db(
            f"UPDATE links SET {', '.join(updates)} WHERE id = ? AND user_id = ?",
            values,
        )
    except Exception:
        return jsonify({"error": "Failed to update link"}), 500

    updated = query_db(
        f"SELECT {_LINK_FIELDS} FROM links WHERE id = ?",
        [row["id"]],
        one=True,
    )
    return jsonify({"link": _serialize_link(updated)}), 200


@api_bp.route("/links/<code>", methods=["DELETE"])
@api_key_required
def delete_link(code):
    """Delete an owned link and its visits."""
    row, err = _get_owned_link(code)
    if err:
        return err

    try:
        execute_db("DELETE FROM visits WHERE link_id = ?", [row["id"]])
        execute_db("DELETE FROM ddos_events WHERE link_id = ?", [row["id"]])
        execute_db("DELETE FROM ad_impressions WHERE link_id = ?", [row["id"]])
        execute_db(
            "DELETE FROM links WHERE id = ? AND user_id = ?",
            [row["id"], g.api_user["id"]],
        )
    except Exception:
        return jsonify({"error": "Failed to delete link"}), 500

    return jsonify({"deleted": True, "code": code}), 200


@api_bp.route("/links/<code>/stats", methods=["GET"])
@api_key_required
def get_link_stats(code):
    """Return click and visitor analytics for an owned link."""
    row, err = _get_owned_link(code)
    if err:
        return err

    try:
        summary = query_db(
            "SELECT COUNT(*) AS total_clicks, "
            "COUNT(DISTINCT session_id) AS unique_visitors, "
            "SUM(CASE WHEN is_suspicious = 1 THEN 1 ELSE 0 END) AS suspicious_clicks "
            "FROM visits WHERE link_id = ?",
            [row["id"]],
            one=True,
        )
        top_countries = query_db(
            "SELECT COALESCE(country, 'Unknown') AS country, COUNT(*) AS count "
            "FROM visits WHERE link_id = ? GROUP BY country ORDER BY count DESC LIMIT 5",
            [row["id"]],
        )
        top_devices = query_db(
            "SELECT COALESCE(device, 'Unknown') AS device, COUNT(*) AS count "
            "FROM visits WHERE link_id = ? GROUP BY device ORDER BY count DESC LIMIT 5",
            [row["id"]],
        )
    except Exception:
        return jsonify({"error": "Failed to fetch link statistics"}), 500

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
