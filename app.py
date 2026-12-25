"""
Smart Link Intelligence - Main Application
Refactored Flask application with modular structure
"""

import click
import hmac
import os
import secrets
import sys
from flask import Flask, abort, current_app, g, jsonify, render_template, request, session
from config import ADMIN_SESSION_KEY, DATABASE, FLASK_CONFIG, USER_SESSION_KEY, validate_secret_key
from database import ensure_db, close_db, prune_expired_visits, query_db
from ddos_protection import DDoSProtection
from rate_limiter import AuthRateLimiter

# Import blueprints
from admin_panel import admin_bp, ensure_admin_tables
from ddos_protection import ddos_bp
from routes.main import main_bp
from routes.auth import auth_bp
from routes.links import links_bp
from routes.user import user_bp
from routes.ads import ads_bp
# Note: Analytics routes temporarily integrated into other modules due to file system issues


def create_app() -> Flask:
    """Create and configure Flask application"""
    app = Flask(__name__)
    
    # Configure Flask app
    for key, value in FLASK_CONFIG.items():
        app.config[key] = value

    # Fail fast (strict mode) or warn loudly when sessions would be signed
    # with the public default secret. Debug/testing runs stay quiet:
    # FLASK_DEBUG / pytest mark those, since app.debug is only switched on
    # later by app.run(debug=True).
    validate_secret_key(
        app.config.get("SECRET_KEY"),
        debug=app.debug or os.environ.get("FLASK_DEBUG", "").strip().lower()
        in {"1", "true", "yes", "on"},
        testing=bool(app.config.get("TESTING"))
        or "PYTEST_CURRENT_TEST" in os.environ
        or "pytest" in sys.modules,
    )
    
    # Set up request handlers
    app.jinja_env.globals["csrf_token"] = get_csrf_token
    app.before_request(_before_request)
    app.before_request(_verify_csrf)
    app.after_request(_add_security_headers)
    app.teardown_appcontext(close_db)

    @app.cli.command("prune-visits")
    @click.option(
        "--user-id",
        type=click.IntRange(min=1),
        default=None,
        help="Only prune expired visits for this user.",
    )
    def prune_visits_command(user_id):
        """Delete visits older than each owner's retention preference."""
        if user_id is not None and query_db(
            "SELECT id FROM users WHERE id = ?", [user_id], one=True
        ) is None:
            raise click.ClickException(f"User {user_id} not found.")
        deleted_count = prune_expired_visits(user_id)
        click.echo(f"Deleted {deleted_count} expired visit(s).")
    
    # Ensure upload directory exists
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    
    # Initialize database
    ensure_db()
    ensure_admin_tables()
    
    # Initialize shared per-process DDoS Protection and auth rate limiter instances
    app.extensions["ddos"] = DDoSProtection(DATABASE)
    app.extensions["auth_limiter"] = AuthRateLimiter()
    
    # Register blueprints
    app.register_blueprint(admin_bp)
    app.register_blueprint(ddos_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(links_bp)
    app.register_blueprint(user_bp)
    app.register_blueprint(ads_bp)

        # Register custom error handlers
    @app.errorhandler(404)
    def not_found_error(error):
        return render_template("404.html"), 404

    @app.errorhandler(500)
    def internal_error(error):
        return render_template("500.html"), 500

   
    # Note: Analytics routes temporarily integrated into other modules
    
    @app.context_processor
    def inject_global_data():
        if g.user:
            rules = query_db("SELECT * FROM behavior_rules WHERE user_id = ? ORDER BY is_default DESC, rule_name ASC", [g.user["id"]])
            
            # Security profiles are for elite_pro only
            profiles = []
            user_data = dict(g.user)
            if user_data.get("membership_tier") == "elite_pro":
                profiles = query_db("SELECT * FROM security_profiles WHERE user_id = ? ORDER BY is_default DESC, profile_name ASC", [g.user["id"]])
                
            return dict(behavior_rules=rules, security_profiles=profiles)
        return dict(behavior_rules=[], security_profiles=[])
        
    return app


def _add_security_headers(response):
    """Apply response hardening defaults without replacing route-specific headers."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    if current_app.config.get("SESSION_COOKIE_SECURE"):
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


def get_csrf_token() -> str:
    """Return the per-session CSRF token, creating one if absent."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _verify_csrf():
    """Enforce CSRF token on state-changing requests."""
    if request.method in ("GET", "HEAD", "OPTIONS", "TRACE"):
        return None
    csrf_enabled = current_app.config.get(
        "CSRF_ENABLED", not current_app.config.get("TESTING", False)
    )
    if not csrf_enabled:
        return None

    expected = session.get("_csrf_token")
    provided = (
        request.form.get("csrf_token")
        or request.headers.get("X-CSRFToken")
        or request.headers.get("X-CSRF-Token")
    )
    if not expected or not provided or not hmac.compare_digest(expected, provided):
        if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
            return jsonify({"success": False, "error": "Invalid or missing CSRF token"}), 403
        abort(403)
    return None


def _before_request():
    """Handle before request processing"""
    from utils import ensure_session
    
    ensure_session()
    g.user = None
    uid = session.get(USER_SESSION_KEY)
    if uid:
        user = query_db("SELECT * FROM users WHERE id = ?", [uid], one=True)
        g.user = user

    # Maintenance Mode Check
    try:
        maintenance_setting = query_db("SELECT setting_value FROM system_settings WHERE setting_key = 'maintenance_mode'", one=True)
        if maintenance_setting and maintenance_setting['setting_value'] == '1':
            # Direct check for admin session
            is_admin = bool(session.get(ADMIN_SESSION_KEY))
            
            # Exemptions:
            # 1. Static files (css, js, images)
            # 2. Admin routes (so admins can login and manage)
            # 3. The maintenance page itself
            # 4. Admin login page specifically
            # 5. Health check (uptime probes must work during maintenance)
            from flask import request
            
            is_exempt = (
                (request.endpoint and 'static' in request.endpoint) or
                request.path.startswith('/admin') or
                request.endpoint in ('main.maintenance', 'main.health')
            )
            
            if not (is_admin or is_exempt):
                # Clear user session to force re-login after maintenance
                session.pop(USER_SESSION_KEY, None)
                g.user = None
                from flask import redirect, url_for
                return redirect(url_for('main.maintenance'))
    except Exception:
        # Fail gracefully if DB table doesn't exist or query fails
        pass


# Create the application
appl = create_app()

if __name__ == "__main__":
    appl.run(debug=True, port=5000, host="0.0.0.0")
