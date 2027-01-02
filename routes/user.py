"""
Smart Link Intelligence - User Management Routes
User settings, notifications, upgrade, and account management
"""

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from flask import Blueprint, render_template, request, redirect, url_for, flash, g, session, jsonify
from werkzeug.security import check_password_hash, generate_password_hash
from decorators import login_required
from database import (
    query_db,
    execute_db,
    get_db,
    get_user_preferences,
    save_user_preferences,
    get_user_webhook_config,
    get_user_webhook_delivery_config,
    save_user_webhook_config,
    delete_user_webhook_config,
)
from config import MEMBERSHIP_TIERS
from utils import validate_password_strength, get_effective_tier
from webhook_alerts import (
    WebhookEncryptionKeyError,
    WebhookValidationError,
    deliver_webhook_event,
    encrypt_webhook_secret,
    is_webhook_encryption_configured,
    validate_webhook_url,
)

user_bp = Blueprint('user', __name__)


@user_bp.route("/settings")
@login_required
def settings():
    """User account settings"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Get user statistics
    total_links = query_db("SELECT COUNT(*) as count FROM links WHERE user_id = ?", [g.user["id"]], one=True)["count"]
    total_clicks = query_db("SELECT COUNT(*) as count FROM visits v JOIN links l ON v.link_id = l.id WHERE l.user_id = ?", [g.user["id"]], one=True)["count"]
    
    # Track settings view
    track_user_activity(g.user["id"], "view_settings", "Viewed account settings")

    api_keys = query_db(
        "SELECT id, name, key_prefix, created_at, last_used_at, revoked_at "
        "FROM api_keys WHERE user_id = ? ORDER BY created_at DESC, id DESC",
        [g.user["id"]],
    )
    new_api_key = session.pop("new_api_key", None)

    return render_template("settings.html", total_links=total_links, total_clicks=total_clicks,
                           preferences=get_user_preferences(g.user["id"]),
                           api_keys=api_keys, new_api_key=new_api_key,
                           webhook_config=get_user_webhook_config(g.user["id"]),
                           webhook_encryption_configured=is_webhook_encryption_configured())


@user_bp.route("/settings/api-keys", methods=["GET"])
@login_required
def list_api_keys():
    """List API key metadata for the current user."""
    rows = query_db(
        "SELECT id, name, key_prefix, created_at, last_used_at, revoked_at "
        "FROM api_keys WHERE user_id = ? ORDER BY created_at DESC, id DESC",
        [g.user["id"]],
    )
    return jsonify({"api_keys": [dict(r) for r in rows]}), 200


@user_bp.route("/settings/api-keys", methods=["POST"])
@login_required
def create_api_key():
    """Create a new SHA-256 hashed API key and reveal the raw token once."""
    active_count = query_db(
        "SELECT COUNT(*) AS count FROM api_keys WHERE user_id = ? AND revoked_at IS NULL",
        [g.user["id"]],
        one=True,
    )["count"]
    if active_count >= 5:
        flash("Maximum of 5 active API keys allowed. Revoke an existing key first.", "warning")
        return redirect(url_for("user.settings"))

    name = (request.form.get("name") or "").strip()
    if not name or len(name) > 64:
        flash("API key name must be between 1 and 64 characters", "danger")
        return redirect(url_for("user.settings"))

    raw_token = f"sli_{secrets.token_urlsafe(32)}"
    key_prefix = raw_token[:12]
    key_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now_iso = datetime.now(timezone.utc).isoformat()

    execute_db(
        "INSERT INTO api_keys (user_id, name, key_prefix, key_hash, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        [g.user["id"], name, key_prefix, key_hash, now_iso],
    )
    from admin_panel import track_user_activity

    track_user_activity(
        g.user["id"],
        "create_api_key",
        f"Created API key: {name} ({key_prefix})",
    )
    session["new_api_key"] = {"name": name, "token": raw_token}
    flash("API key created. Copy it now — it will not be shown again.", "success")
    return redirect(url_for("user.settings"))


@user_bp.route("/settings/api-keys/<int:key_id>/revoke", methods=["POST"])
@login_required
def revoke_api_key(key_id):
    """Revoke an owned API key."""
    row = query_db(
        "SELECT id, user_id, name, key_prefix, revoked_at FROM api_keys WHERE id = ?",
        [key_id],
        one=True,
    )
    if not row or row["user_id"] != g.user["id"]:
        flash("API key not found", "danger")
        return redirect(url_for("user.settings"))

    if not row["revoked_at"]:
        now_iso = datetime.now(timezone.utc).isoformat()
        execute_db(
            "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND user_id = ?",
            [now_iso, key_id, g.user["id"]],
        )
        from admin_panel import track_user_activity

        track_user_activity(
            g.user["id"],
            "revoke_api_key",
            f"Revoked API key: {row['name']} ({row['key_prefix']})",
        )
        flash("API key revoked", "info")
    return redirect(url_for("user.settings"))


def _require_elite_pro_webhook_api():
    """Return a JSON (401/403) error response unless the caller is an active Elite Pro user."""
    if not g.get("user"):
        return jsonify({"success": False, "error": "Authentication required"}), 401
    if get_effective_tier(dict(g.user)) != "elite_pro":
        return jsonify({
            "success": False,
            "error": "DDoS webhook alerts are exclusive to Elite Pro accounts.",
        }), 403
    return None


@user_bp.route("/settings/webhook", methods=["GET"])
def get_webhook_settings():
    """Return the current Elite Pro user's safe DDoS webhook configuration."""
    err = _require_elite_pro_webhook_api()
    if err is not None:
        return err
    cfg = get_user_webhook_config(g.user["id"])
    cfg["encryption_configured"] = is_webhook_encryption_configured()
    return jsonify({"success": True, "webhook": cfg}), 200


@user_bp.route("/settings/webhook", methods=["POST", "PUT"])
def save_webhook_settings():
    """Validate and save DDoS webhook settings for an Elite Pro user."""
    err = _require_elite_pro_webhook_api()
    if err is not None:
        return err

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Request body must be a JSON object."}), 400

    raw_url = data.get("url", "")
    if not isinstance(raw_url, str):
        return jsonify({"success": False, "error": "Webhook URL must be a string."}), 400
    url = raw_url.strip()

    raw_enabled = data.get("enabled", False)
    if not isinstance(raw_enabled, bool):
        return jsonify({"success": False, "error": "enabled must be a boolean."}), 400
    enabled = raw_enabled

    raw_clear_secret = data.get("clear_secret", False)
    if not isinstance(raw_clear_secret, bool):
        return jsonify({"success": False, "error": "clear_secret must be a boolean."}), 400
    clear_secret = raw_clear_secret

    raw_secret = data.get("secret", None)
    new_secret = None
    if raw_secret is not None:
        if not isinstance(raw_secret, str):
            return jsonify({"success": False, "error": "Signing secret must be a string."}), 400
        stripped = raw_secret.strip()
        if stripped:
            if len(stripped) < 16:
                return jsonify({
                    "success": False,
                    "error": "Signing secret must be at least 16 characters.",
                }), 400
            if len(stripped) > 256:
                return jsonify({
                    "success": False,
                    "error": "Signing secret must be at most 256 characters.",
                }), 400
            new_secret = stripped

    existing = get_user_webhook_config(g.user["id"])
    has_secret_after = bool(new_secret) or (existing["has_secret"] and not clear_secret)

    if url:
        try:
            url, _ = validate_webhook_url(url, resolve_dns=True)
        except WebhookValidationError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400

    if enabled:
        if not url:
            return jsonify({
                "success": False,
                "error": "A valid webhook URL is required when enabling alerts.",
            }), 400
        if not has_secret_after:
            return jsonify({
                "success": False,
                "error": "A signing secret is required when enabling webhook alerts.",
            }), 400

    secret_enc = None
    if new_secret is not None:
        try:
            secret_enc = encrypt_webhook_secret(new_secret)
        except WebhookEncryptionKeyError as exc:
            return jsonify({"success": False, "error": str(exc)}), 503
        clear_secret = False

    save_user_webhook_config(
        g.user["id"],
        url=url,
        enabled=enabled,
        secret_enc=secret_enc,
        clear_secret=clear_secret,
    )

    from admin_panel import track_user_activity
    track_user_activity(g.user["id"], "update_webhook", "Updated DDoS webhook settings")

    updated = get_user_webhook_config(g.user["id"])
    updated["encryption_configured"] = is_webhook_encryption_configured()
    return jsonify({
        "success": True,
        "message": "Webhook settings saved.",
        "webhook": updated,
    }), 200


@user_bp.route("/settings/webhook", methods=["DELETE"])
def remove_webhook_settings():
    """Delete the current user's DDoS webhook URL and signing secret."""
    if not g.get("user"):
        return jsonify({"success": False, "error": "Authentication required"}), 401

    delete_user_webhook_config(g.user["id"])
    from admin_panel import track_user_activity
    track_user_activity(g.user["id"], "delete_webhook", "Removed DDoS webhook settings")

    cfg = get_user_webhook_config(g.user["id"])
    cfg["encryption_configured"] = is_webhook_encryption_configured()
    return jsonify({
        "success": True,
        "message": "Webhook settings removed.",
        "webhook": cfg,
    }), 200


@user_bp.route("/settings/webhook/test", methods=["POST"])
def test_webhook_settings():
    """Send a signed test webhook event to the user's configured DDoS webhook URL."""
    err = _require_elite_pro_webhook_api()
    if err is not None:
        return err

    delivery_cfg = get_user_webhook_delivery_config(g.user["id"])
    if not delivery_cfg:
        return jsonify({
            "success": False,
            "error": "Save and enable a webhook URL with a signing secret before testing.",
        }), 400

    result = deliver_webhook_event(
        delivery_cfg["url"],
        delivery_cfg["secret"],
        "ddos.test",
        {
            "message": "Smart Link Intelligence webhook test delivery.",
            "user_id": g.user["id"],
        },
        max_retries=0,
    )
    if result["ok"]:
        return jsonify({
            "success": True,
            "message": f"Test webhook delivered (HTTP {result['status_code']}).",
            "result": result,
        }), 200
    return jsonify({
        "success": False,
        "error": result["error"] or "Test webhook delivery failed.",
        "result": result,
    }), 502


@user_bp.route("/settings/update", methods=["POST"])
@login_required
def update_settings():
    """Update user settings"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    email = request.form.get("email", "").strip()
    current_password = request.form.get("current_password", "").strip()
    new_password = request.form.get("new_password", "").strip()
    confirm_new_password = request.form.get("confirm_new_password", "").strip()

    # Validate a password change before writing anything, so a rejected
    # change leaves both the stored hash and the email untouched.
    if new_password:
        if not current_password:
            flash("Current password is required to change your password", "danger")
            return redirect(url_for("user.settings"))
        if not check_password_hash(g.user["password_hash"], current_password):
            flash("Current password is incorrect", "danger")
            return redirect(url_for("user.settings"))
        password_errors = validate_password_strength(new_password)
        if new_password != confirm_new_password:
            password_errors.append("Passwords do not match")
        if password_errors:
            for error in password_errors:
                flash(error, "danger")
            return redirect(url_for("user.settings"))

    # Update email if provided
    if email:
        execute_db("UPDATE users SET email = ? WHERE id = ?", [email, g.user["id"]])

    # Update password if provided (already validated above)
    if new_password:
        new_hash = generate_password_hash(new_password)
        execute_db("UPDATE users SET password_hash = ? WHERE id = ?", [new_hash, g.user["id"]])
        flash("Password updated successfully", "success")

    track_user_activity(g.user["id"], "update_settings", "Updated account security/email settings")
    flash("Settings updated successfully", "success")
    return redirect(url_for("user.settings"))


@user_bp.route("/settings/preferences", methods=["POST"])
@login_required
def update_preferences():
    """Update user preferences"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Only accept the values the form actually offers, so a tampered
    # POST can't store arbitrary strings that later break the page.
    default_behavior = request.form.get("default_behavior", "standard")
    if default_behavior not in ("standard", "progression"):
        flash("Invalid default link behavior", "danger")
        return redirect(url_for("user.settings"))

    try:
        analytics_retention = int(request.form.get("analytics_retention", "90"))
    except (TypeError, ValueError):
        analytics_retention = -1
    if analytics_retention not in (30, 90, 365, 0):
        flash("Invalid analytics retention period", "danger")
        return redirect(url_for("user.settings"))

    # Unchecked checkboxes are simply absent from the form data.
    save_user_preferences(g.user["id"], {
        "default_behavior": default_behavior,
        "analytics_retention": analytics_retention,
        "email_notifications": 1 if request.form.get("email_notifications") else 0,
        "auto_generate_codes": 1 if request.form.get("auto_generate_codes") else 0,
    })

    track_user_activity(g.user["id"], "update_preferences", "Updated user preferences")
    
    flash("Preferences updated successfully", "success")
    return redirect(url_for("user.settings"))


@user_bp.route("/settings/delete-account", methods=["POST"])
@login_required
def delete_account():
    """Delete user account and all related records atomically."""
    confirm_username = request.form.get("confirm_username", "").strip()
    confirm_password = request.form.get("confirm_password", "").strip()

    if confirm_username != g.user["username"]:
        flash("Username confirmation does not match", "danger")
        return redirect(url_for("user.settings"))

    if not check_password_hash(g.user["password_hash"], confirm_password):
        flash("Password confirmation is incorrect", "danger")
        return redirect(url_for("user.settings"))

    db = get_db()
    user_id = g.user["id"]

    try:
        # Avoid nested transaction errors if a transaction is already active.
        if not db.in_transaction:
            db.execute("BEGIN")

        # Delete child rows before parent rows to satisfy foreign keys.
        db.execute(
            """
            DELETE FROM ad_impressions
            WHERE user_id = ?
               OR link_id IN (SELECT id FROM links WHERE user_id = ?)
               OR ad_id IN (SELECT id FROM personalized_ads WHERE user_id = ?)
            """,
            [user_id, user_id, user_id],
        )
        db.execute(
            """
            DELETE FROM ad_display_assignments
            WHERE target_user_id = ?
               OR ad_id IN (SELECT id FROM personalized_ads WHERE user_id = ?)
            """,
            [user_id, user_id],
        )
        db.execute(
            "DELETE FROM visits WHERE link_id IN (SELECT id FROM links WHERE user_id = ?)",
            [user_id],
        )
        db.execute(
            "DELETE FROM ddos_events WHERE link_id IN (SELECT id FROM links WHERE user_id = ?)",
            [user_id],
        )
        db.execute("DELETE FROM links WHERE user_id = ?", [user_id])
        db.execute("DELETE FROM personalized_ads WHERE user_id = ?", [user_id])
        db.execute("DELETE FROM behavior_rules WHERE user_id = ?", [user_id])
        db.execute("DELETE FROM security_profiles WHERE user_id = ?", [user_id])
        db.execute("DELETE FROM user_preferences WHERE user_id = ?", [user_id])
        db.execute("DELETE FROM api_keys WHERE user_id = ?", [user_id])
        db.execute("DELETE FROM user_activity WHERE user_id = ?", [user_id])
        db.execute("DELETE FROM notification_dismissals WHERE user_id = ?", [user_id])
        db.execute("DELETE FROM users WHERE id = ?", [user_id])

        db.commit()
    except Exception:
        if db.in_transaction:
            db.rollback()
        raise

    session.clear()
    flash("Your account has been deleted successfully", "info")
    return redirect(url_for("auth.login"))


@user_bp.route("/notifications")
@login_required
def notifications():
    """Site notifications for the logged-in user"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    user_dict = dict(g.user) if g.user else {}
    user_tier = get_effective_tier(user_dict)
    if not user_tier: 
        user_tier = "free"
    
    per_page = 15
    page = max(1, request.args.get("page", 1, type=int))

    from_where = """
        FROM notifications n
        LEFT JOIN notification_dismissals d ON n.id = d.notification_id AND d.user_id = ?
        WHERE (n.target_user_id = ?
           OR n.target_group = 'all'
           OR (n.target_group = ? AND n.target_user_id IS NULL))
           AND d.id IS NULL
    """
    params = [g.user["id"], g.user["id"], user_tier]

    total = query_db("SELECT COUNT(*) AS count " + from_where, params, one=True)["count"]
    total_pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, total_pages)

    user_notifications = query_db(
        "SELECT n.* " + from_where + " ORDER BY n.created_at DESC, n.id DESC LIMIT ? OFFSET ?",
        params + [per_page, (page - 1) * per_page],
    )
    
    # Track notifications view
    track_user_activity(g.user["id"], "view_notifications", "Viewed notification center")
    
    return render_template(
        "notifications.html",
        notifications=user_notifications,
        total=total,
        page=page,
        total_pages=total_pages,
    )


@user_bp.route("/delete-notification/<int:notification_id>", methods=["POST"])
@login_required
def delete_notification(notification_id):
    """Dismiss a notification for the current user"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Ensure the notification exists and is meant for this user (security check)
    user_dict = dict(g.user) if g.user else {}
    user_tier = get_effective_tier(user_dict)
    if not user_tier: 
        user_tier = "free"

    notification = query_db("""
        SELECT * FROM notifications 
        WHERE id = ? AND (
            target_user_id = ? OR 
            target_group = 'all' OR 
            (target_group = ? AND target_user_id IS NULL)
        )
    """, [notification_id, g.user["id"], user_tier], one=True)

    if notification:
        # Check if already dismissed to avoid duplicates
        exists = query_db("SELECT id FROM notification_dismissals WHERE user_id = ? AND notification_id = ?", 
                        [g.user["id"], notification_id], one=True)
        if not exists:
            execute_db("INSERT INTO notification_dismissals (user_id, notification_id) VALUES (?, ?)", 
                     [g.user["id"], notification_id])
            track_user_activity(g.user["id"], "delete_notification", "Dismissed a notification")
            flash("Notification removed", "success")
    else:
        flash("Notification not found", "danger")

    return redirect(url_for("user.notifications"))


@user_bp.route("/upgrade")
@login_required
def upgrade():
    """Upgrade plans page"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    track_user_activity(g.user["id"], "view_upgrade", "Viewed upgrade plans")
    return render_template("upgrade.html")


@user_bp.route("/upgrade/process", methods=["POST"])
@login_required
def process_upgrade():
    """Process subscription upgrade (demo implementation)."""
    from admin_panel import track_user_activity

    target_tier = request.form.get("plan", "elite")

    # Reject invalid subscription plans.
    if target_tier not in ("elite", "elite_pro"):
        flash("Invalid subscription plan selected. Please try again.", "error")
        return redirect(url_for("user.upgrade"))

    # Set timezone-aware UTC expiry (30 days).
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=30)
    ).isoformat()

    execute_db(
        """
        UPDATE users
        SET is_premium = 1,
            membership_tier = ?,
            premium_expires_at = ?
        WHERE id = ?
        """,
        [target_tier, expires_at, g.user["id"]]
    )

    track_user_activity(
        g.user["id"],
        "upgrade",
        f"Upgraded account to {target_tier}"
    )

    tier_name = MEMBERSHIP_TIERS[target_tier]["name"]

    flash(
        f"🎉 Upgraded to {tier_name}! Enjoy your new features.",
        "success"
    )

    return redirect(url_for("main.index"))
@user_bp.route("/behavior-rules")
@login_required
def behavior_rules():
    """Manage user's behavior rules"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Get user's existing behavior rules
    user_rules = query_db(
        "SELECT * FROM behavior_rules WHERE user_id = ? ORDER BY is_default DESC, rule_name ASC",
        [g.user["id"]]
    )
    
    # Get default rule if no custom rules exist
    if not user_rules:
        # Create default rule for new users
        execute_db(
            """
            INSERT INTO behavior_rules (user_id, rule_name, returning_window_hours, interested_threshold, engaged_threshold, 
                                        requests_per_ip_per_minute, requests_per_ip_per_hour, requests_per_link_per_minute,
                                        burst_threshold, suspicious_threshold, ddos_threshold, is_default)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [g.user["id"], "Default Rule", 48, 2, 3, 60, 1000, 500, 100, 10, 50, 1]
        )
        user_rules = query_db(
            "SELECT * FROM behavior_rules WHERE user_id = ? ORDER BY is_default DESC, rule_name ASC",
            [g.user["id"]]
        )
    
    # Track behavior rules view
    track_user_activity(g.user["id"], "view_rules", "Viewed behavior rules")
    
    return render_template("behavior_rules.html", user_rules=user_rules)


def _parse_behavior_rule_form():
    """Parse and validate behavior rule form inputs; flash and return None on error."""
    rule_name = request.form.get("rule_name", "").strip()
    if not rule_name:
        flash("Rule name is required", "danger")
        return None

    if len(rule_name) > 100:
        flash("Rule name cannot exceed 100 characters", "danger")
        return None

    try:
        returning_window_hours = int(request.form.get("returning_window_hours", 48))
        interested_threshold = int(request.form.get("interested_threshold", 2))
        engaged_threshold = int(request.form.get("engaged_threshold", 3))
    except (TypeError, ValueError):
        flash("Window hours and thresholds must be valid integers", "danger")
        return None

    if returning_window_hours < 1 or interested_threshold < 1 or engaged_threshold < 1:
        flash("Window hours and thresholds must be at least 1", "danger")
        return None

    if returning_window_hours > 168:
        flash("Returning window cannot exceed 168 hours", "danger")
        return None
    if interested_threshold > 100:
        flash("Interested threshold cannot exceed 100", "danger")
        return None
    if engaged_threshold > 500:
        flash("Engaged threshold cannot exceed 500", "danger")
        return None

    if engaged_threshold <= interested_threshold:
        flash("Engaged threshold must be higher than interested threshold", "danger")
        return None

    return rule_name, returning_window_hours, interested_threshold, engaged_threshold


@user_bp.route("/behavior-rules/create", methods=["POST"])
@login_required
def create_behavior_rule():
    """Create a new behavior rule"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity

    parsed = _parse_behavior_rule_form()
    if parsed is None:
        return redirect(url_for("user.behavior_rules"))
    rule_name, returning_window_hours, interested_threshold, engaged_threshold = parsed
        
    # Check if user already has 5 rules (limit)
    existing_count = query_db("SELECT COUNT(*) as count FROM behavior_rules WHERE user_id = ?", [g.user["id"]], one=True)["count"]
    if existing_count >= 5:
        flash("You can only have up to 5 behavior rules", "warning")
        return redirect(url_for("user.behavior_rules"))
    
    # Create the rule
    execute_db(
        """
        INSERT INTO behavior_rules (user_id, rule_name, returning_window_hours, interested_threshold, engaged_threshold, is_default)
        VALUES (?, ?, ?, ?, ?, 0)
        """,
        [g.user["id"], rule_name, returning_window_hours, interested_threshold, engaged_threshold]
    )
    
    track_user_activity(g.user["id"], "create_rule", f"Created behavior rule: {rule_name}")
    flash(f"Behavior rule '{rule_name}' created successfully", "success")
    return redirect(url_for("user.behavior_rules"))


@user_bp.route("/behavior-rules/update/<int:rule_id>", methods=["POST"])
@login_required
def update_behavior_rule(rule_id):
    """Update an existing behavior rule"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Check if rule belongs to current user
    rule = query_db(
        "SELECT * FROM behavior_rules WHERE id = ? AND user_id = ?",
        [rule_id, g.user["id"]], one=True
    )
    
    if not rule:
        flash("Rule not found", "danger")
        return redirect(url_for("user.behavior_rules"))
        
    parsed = _parse_behavior_rule_form()
    if parsed is None:
        return redirect(url_for("user.behavior_rules"))
    rule_name, returning_window_hours, interested_threshold, engaged_threshold = parsed
        
    # Update the rule
    execute_db(
        """
        UPDATE behavior_rules 
        SET rule_name = ?, returning_window_hours = ?, interested_threshold = ?, engaged_threshold = ?
        WHERE id = ?
        """,
        [rule_name, returning_window_hours, interested_threshold, engaged_threshold, rule_id]
    )
    
    track_user_activity(g.user["id"], "update_rule", f"Updated behavior rule: {rule_name}")
    flash(f"Behavior rule '{rule_name}' updated successfully", "success")
    return redirect(url_for("user.behavior_rules"))


@user_bp.route("/behavior-rules/delete/<int:rule_id>", methods=["POST"])
@login_required

def delete_behavior_rule(rule_id):
    """Delete a behavior rule and promote a replacement if needed."""
    from admin_panel import track_user_activity

    db = get_db()
    user_id = g.user["id"]

    # Verify that the rule belongs to the current user.
    rule = query_db(
        """
        SELECT * FROM behavior_rules
        WHERE id = ? AND user_id = ?
        """,
        [rule_id, user_id],
        one=True
    )

    if not rule:
        flash("Rule not found", "danger")
        return redirect(url_for("user.behavior_rules"))

    try:
        # Keep promotion, reference cleanup, and deletion atomic.
        db.execute("BEGIN")

        if rule["is_default"]:
            # Find the oldest remaining rule belonging to this user.
            replacement = db.execute(
                """
                SELECT id
                FROM behavior_rules
                WHERE user_id = ? AND id != ?
                ORDER BY id ASC
                LIMIT 1
                """,
                [user_id, rule_id]
            ).fetchone()

            # A default rule cannot be deleted if it is the only rule.
            if replacement is None:
                db.rollback()
                flash(
                    "Cannot delete the only remaining rule",
                    "danger"
                )
                return redirect(url_for("user.behavior_rules"))

            # Clear the old default before promoting its replacement.
            db.execute(
                """
                UPDATE behavior_rules
                SET is_default = 0
                WHERE user_id = ?
                """,
                [user_id]
            )

            db.execute(
                """
                UPDATE behavior_rules
                SET is_default = 1
                WHERE id = ? AND user_id = ?
                """,
                [replacement["id"], user_id]
            )

        # Remove references to the deleted rule.
        db.execute(
            """
            UPDATE links
            SET behavior_rule_id = NULL
            WHERE behavior_rule_id = ?
            """,
            [rule_id]
        )

        # Delete only the current user's rule.
        db.execute(
            """
            DELETE FROM behavior_rules
            WHERE id = ? AND user_id = ?
            """,
            [rule_id, user_id]
        )

        db.commit()

    except Exception:
        db.rollback()
        raise

    track_user_activity(
        user_id,
        "delete_rule",
        f"Deleted behavior rule: {rule['rule_name']}"
    )

    flash("Behavior rule deleted successfully", "success")
    return redirect(url_for("user.behavior_rules"))

@user_bp.route("/behavior-rules/set-default/<int:rule_id>", methods=["POST"])
@login_required
def set_default_behavior_rule(rule_id):
    """Set a behavior rule as default"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Check if rule belongs to current user
    rule = query_db(
        "SELECT * FROM behavior_rules WHERE id = ? AND user_id = ?",
        [rule_id, g.user["id"]], one=True
    )
    
    if not rule:
        flash("Rule not found", "danger")
        return redirect(url_for("user.behavior_rules"))
    
    # Unset all other default rules for this user
    execute_db("UPDATE behavior_rules SET is_default = 0 WHERE user_id = ?", [g.user["id"]])
    
    # Set this rule as default
    execute_db("UPDATE behavior_rules SET is_default = 1 WHERE id = ?", [rule_id])
    
    track_user_activity(g.user["id"], "set_default_rule", f"Set default behavior rule: {rule['rule_name']}")
    flash(f"'{rule['rule_name']}' is now your default behavior rule", "success")
    return redirect(url_for("user.behavior_rules"))