"""
Smart Link Intelligence - User Management Routes
User settings, notifications, upgrade, and account management
"""

from datetime import datetime, timedelta, timezone
import secrets
from flask import Blueprint, render_template, request, redirect, url_for, flash, g, jsonify
from werkzeug.security import check_password_hash, generate_password_hash
from decorators import login_required
from database import query_db, execute_db,get_db, get_user_preferences, save_user_preferences
from config import MEMBERSHIP_TIERS
from utils import validate_password_strength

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
    
    return render_template("settings.html", total_links=total_links, total_clicks=total_clicks,
                           preferences=get_user_preferences(g.user["id"]),
                           webhook_config=get_user_webhook_config(g.user["id"]))


def _require_elite_pro_json():
    if not g.get("user"):
        return jsonify({"success": False, "error": "Authentication required."}), 401
    user_dict = dict(g.user)
    tier = user_dict.get("membership_tier") or "free"
    if tier != "elite_pro":
        return jsonify({"success": False, "error": "DDoS webhook alerts require an Elite Pro subscription."}), 403
    return None


@user_bp.route("/settings/webhook", methods=["GET"])
def get_webhook_settings():
    """Return non-sensitive webhook configuration status for Elite Pro users."""
    denied = _require_elite_pro_json()
    if denied:
        return denied
    return jsonify({"success": True, "webhook": get_user_webhook_config(g.user["id"])})


@user_bp.route("/settings/webhook", methods=["POST"])
def save_webhook_settings():
    """Validate and save DDoS webhook URL and enabled flag for Elite Pro users."""
    denied = _require_elite_pro_json()
    if denied:
        return denied

    from webhook_alerts import validate_webhook_url

    if request.is_json:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"success": False, "error": "Invalid JSON payload."}), 400
    else:
        payload = request.form

    raw_url = payload.get("url", "")
    if not isinstance(raw_url, str):
        return jsonify({"success": False, "error": "Webhook URL must be a string."}), 400
    url = raw_url.strip()

    raw_enabled = payload.get("enabled", False)
    if isinstance(raw_enabled, str):
        enabled = raw_enabled.strip().lower() in ("1", "true", "yes", "on")
    elif isinstance(raw_enabled, bool):
        enabled = raw_enabled
    else:
        return jsonify({"success": False, "error": "Invalid enabled value."}), 400

    if url:
        ok, err, _ = validate_webhook_url(url)
        if not ok:
            return jsonify({"success": False, "error": err}), 400
    elif enabled:
        return jsonify({"success": False, "error": "A valid webhook URL is required when enabling alerts."}), 400

    if enabled:
        current_cfg = get_user_webhook_config(g.user["id"])
        if not current_cfg.get("has_secret"):
            return jsonify({"success": False, "error": "Generate a signing secret before enabling webhook alerts."}), 400

    save_user_webhook_config(g.user["id"], url=url, enabled=enabled)
    return jsonify({"success": True, "webhook": get_user_webhook_config(g.user["id"])})


@user_bp.route("/settings/webhook/secret", methods=["POST"])
def generate_webhook_secret():
    """Generate and persist a new webhook signing secret, returning it once."""
    denied = _require_elite_pro_json()
    if denied:
        return denied

    new_secret = secrets.token_urlsafe(32)
    try:
        save_user_webhook_config(g.user["id"], secret=new_secret)
    except RuntimeError as exc:
        return jsonify({"success": False, "error": str(exc)}), 503
    return jsonify({
        "success": True,
        "secret": new_secret,
        "webhook": get_user_webhook_config(g.user["id"]),
    })


@user_bp.route("/settings/webhook", methods=["DELETE"])
@user_bp.route("/settings/webhook/remove", methods=["POST"])
def remove_webhook_settings():
    """Remove DDoS webhook configuration for Elite Pro users."""
    denied = _require_elite_pro_json()
    if denied:
        return denied

    delete_user_webhook_config(g.user["id"])
    return jsonify({"success": True, "webhook": get_user_webhook_config(g.user["id"])})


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
    """Delete user account"""
    confirm_username = request.form.get("confirm_username", "").strip()
    confirm_password = request.form.get("confirm_password", "").strip()
    
    if confirm_username != g.user["username"]:
        flash("Username confirmation does not match", "danger")
        return redirect(url_for("user.settings"))
    
    if not check_password_hash(g.user["password_hash"], confirm_password):
        flash("Password confirmation is incorrect", "danger")
        return redirect(url_for("user.settings"))
    
    # Delete user data
    execute_db("DELETE FROM visits WHERE link_id IN (SELECT id FROM links WHERE user_id = ?)", [g.user["id"]])
    execute_db("DELETE FROM links WHERE user_id = ?", [g.user["id"]])
    execute_db("DELETE FROM personalized_ads WHERE user_id = ?", [g.user["id"]])
    execute_db("DELETE FROM user_preferences WHERE user_id = ?", [g.user["id"]])
    execute_db("DELETE FROM users WHERE id = ?", [g.user["id"]])
    
    from flask import session
    from config import USER_SESSION_KEY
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
    user_tier = user_dict.get("membership_tier", "free")
    if not user_tier: 
        user_tier = "free"
    
    user_notifications = query_db("""
        SELECT n.* FROM notifications n
        LEFT JOIN notification_dismissals d ON n.id = d.notification_id AND d.user_id = ?
        WHERE (n.target_user_id = ? 
           OR n.target_group = 'all' 
           OR (n.target_group = ? AND n.target_user_id IS NULL))
           AND d.id IS NULL
        ORDER BY n.created_at DESC
    """, [g.user["id"], g.user["id"], user_tier])
    
    # Track notifications view
    track_user_activity(g.user["id"], "view_notifications", "Viewed notification center")
    
    return render_template("notifications.html", notifications=user_notifications)


@user_bp.route("/delete-notification/<int:notification_id>", methods=["POST"])
@login_required
def delete_notification(notification_id):
    """Dismiss a notification for the current user"""
    # Import here to avoid circular imports
    from admin_panel import track_user_activity
    
    # Ensure the notification exists and is meant for this user (security check)
    user_dict = dict(g.user) if g.user else {}
    user_tier = user_dict.get("membership_tier", "free")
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