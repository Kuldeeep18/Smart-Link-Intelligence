
"""
Smart Link Intelligence - Main Routes
Landing page, dashboard, maintenance, documentation, and chat
"""

import os
import sqlite3

from flask import (
    Blueprint, render_template, request, redirect, url_for, g,
    jsonify, session, flash, send_file, current_app, abort
)
from datetime import datetime
from decorators import login_required
from database import query_db, get_user_preferences
from config import MEMBERSHIP_TIERS, USER_SESSION_KEY
from chatbot import get_chat_response
from utils import escape_like_pattern, get_effective_tier

main_bp = Blueprint('main', __name__)


@main_bp.route("/health")
def health():
    """Unauthenticated health check for Docker/Render/uptime probes.

    Runs the lightest possible query so a 200 means both the web
    process and SQLite are responsive. Internal error details are
    deliberately not returned to anonymous callers.
    """
    try:
        query_db("SELECT 1", one=True)
    except Exception:
        return jsonify({"status": "error", "database": "unavailable"}), 503
    return jsonify({"status": "ok", "database": "ok"}), 200


@main_bp.route("/")
def landing():
    """Landing page"""
    # If user is already logged in, redirect to dashboard
    if g.user:
        return redirect(url_for("main.index"))
    return render_template("landing.html")


@main_bp.route("/maintenance")
def maintenance():
    """Public maintenance page"""
    # Clear user session to force re-login after maintenance
    session.pop(USER_SESSION_KEY, None)
    g.user = None

    # Handle database errors if the table doesn't exist yet
    try:
        msg_setting = query_db(
            "SELECT setting_value FROM system_settings WHERE setting_key = 'maintenance_message'",
            one=True
        )
        message = (
            msg_setting['setting_value']
            if msg_setting
            else "We are currently performing scheduled maintenance. We will be back shortly."
        )
    except sqlite3.Error:
        message = "We are currently performing scheduled maintenance. We will be back shortly."

    return render_template(
        "maintenance.html",
        maintenance_message=message,
        now=datetime.now()
    )



@main_bp.route("/dashboard")
@login_required
def index():
    """Main dashboard"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity

    states = ("Active", "High Interest", "Decaying", "Inactive", "Paused")
    rules = {
        "standard": "Standard",
        "progression": "Progressive",
        "password_protected": "Password protected"
    }

    q = request.args.get("q", "").strip()
    state = request.args.get("state", "").strip()
    rule = request.args.get("rule", "").strip()

    if state not in states:
        state = ""
    if rule not in rules:
        rule = ""

    clauses = ["user_id = ?"]
    params = [g.user["id"]]

    if q:
        pattern = escape_like_pattern(q)
        clauses.append("(code LIKE ? ESCAPE '!' OR primary_url LIKE ? ESCAPE '!')")
        params.extend([pattern, pattern])

    if state:
        clauses.append("CASE WHEN manually_paused THEN 'Paused' ELSE state END = ?")
        params.append(state)

    if rule:
        clauses.append("behavior_rule = ?")
        params.append(rule)

    where = " AND ".join(clauses)

    filtered_count = query_db(
        "SELECT COUNT(*) AS count FROM links WHERE " + where,
        params,
        one=True
    )["count"]

    per_page = 10
    total_pages = max(1, (filtered_count + per_page - 1) // per_page)
    page = min(total_pages, max(1, request.args.get("page", 1, type=int)))

    links = query_db(
        """SELECT id, code, primary_url, returning_url, cta_url,
                  behavior_rule, state, created_at,
                  COALESCE(manually_paused, 0) AS manually_paused
           FROM links WHERE """ + where +
        " ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page],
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

    # Prepare chart data
    chart_data = {
        "linkStats": [
            {"state": row["state"], "count": row["count"]}
            for row in link_stats
        ]
    }

    new_link = session.pop('new_link', None)

    # Get Tier Info
    user_dict = dict(g.user) if g.user else {}
    user_tier = get_effective_tier(user_dict)
    tier_info = MEMBERSHIP_TIERS.get(user_tier, MEMBERSHIP_TIERS["free"])

    # Quotas and the chart always cover the whole account.
    link_count = sum(row["count"] for row in link_stats)

    # Track dashboard view
    track_user_activity(
        g.user["id"],
        "view_dashboard",
        "Viewed main dashboard"
    )

    return render_template(
        "index.html",
        links=links,
        q=q,
        state=state,
        rule=rule,
        states=states,
        rules=rules,
        page=page,
        total_pages=total_pages,
        filtered_count=filtered_count,
        chart_data=chart_data,
        new_link=new_link,
        tier_info=tier_info,
        link_count=link_count,
        user_tier=user_tier,
        preferences=get_user_preferences(g.user["id"])
    )



@main_bp.route("/terms")
def terms():
    """Public terms and conditions page"""
    return render_template("terms.html")


@main_bp.route("/documentation")
def documentation():
    """Public documentation page"""
    return render_template("documentation.html")


@main_bp.route("/contact", methods=["POST"])
def contact():
    """Handle contact form submissions"""
    try:
        from rate_limiter import enforce_auth_rate_limit

        email = request.form.get("email", "").strip().lower()
        limited = enforce_auth_rate_limit(
            "contact",
            identifier=email or None,
            json_only=True,
        )

        if limited is not None:
            return limited

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip()
        subject = request.form.get("subject", "").strip()
        message = request.form.get("message", "").strip()

        # Validate required fields
        if not all([name, email, subject, message]):
            return jsonify({
                "success": False,
                "message": "All fields are required"
            }), 400

        # Basic email validation
        if "@" not in email or "." not in email:
            return jsonify({
                "success": False,
                "message": "Please enter a valid email address"
            }), 400

        # Insert feedback into database
        from database import execute_db

        execute_db(
            """
            INSERT INTO feedbacks (name, email, subject, message, submitted_at, status)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                name,
                email,
                subject,
                message,
                datetime.now().isoformat(),
                "new"
            ]
        )

        return jsonify({
            "success": True,
            "message": "Thank you for your feedback! We'll get back to you soon."
        })

    except Exception as e:
        print(f"Error submitting feedback: {e}")
        return jsonify({
            "success": False,
            "message": "An error occurred. Please try again later."
        }), 500


MAX_MESSAGE_LENGTH = 1000


@main_bp.route("/chat", methods=["POST"])
def chat():
    """AI Chat endpoint"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "error": "Invalid JSON payload; expected an object"
        }), 400

    message = data.get("message")

    if not isinstance(message, str):
        return jsonify({"error": "Message must be a string"}), 400

    message = message.strip()

    if not message:
        return jsonify({
            "error": "Message must be a non-empty string"
        }), 400

    if len(message) > MAX_MESSAGE_LENGTH:
        return jsonify({
            "error": f"Message must be at most {MAX_MESSAGE_LENGTH} characters"
        }), 400

    response = get_chat_response(message)

    # Track AI chat activity
    if getattr(g, "user", None):
        track_user_activity(
            g.user["id"],
            "use_ai_chat",
            "Interacted with AI chatbot"
        )

    return jsonify({"response": response})


@main_bp.route("/brochure")
def brochure():
    """Download the brochure PDF"""
    file_path = os.path.join(current_app.root_path, 'brochure.pdf')

    if not os.path.isfile(file_path):
        abort(404)

    return send_file(
        file_path,
        as_attachment=True,
        download_name="Binaryfy_Brochure.pdf"
    )