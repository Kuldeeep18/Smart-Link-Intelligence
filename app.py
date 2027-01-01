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
from werkzeug.exceptions import HTTPException
from config import ADMIN_SESSION_KEY, DATABASE, FLASK_CONFIG, USER_SESSION_KEY, validate_secret_key
from database import ensure_db, close_db, prune_expired_visits, query_db
from utils import problem_response
from ddos_protection import DDoSProtection
from rate_limiter import ApiKeyRateLimiter, AuthRateLimiter

# Import blueprints
from admin_panel import admin_bp, ensure_admin_tables
from ddos_protection import ddos_bp
from routes.main import main_bp
from routes.auth import auth_bp
from routes.links import links_bp
from routes.user import user_bp
from routes.ads import ads_bp
from utils import check_links_health, get_effective_tier
from routes.api import api_bp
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

    @app.cli.command("check-links")
    @click.option(
        "--user-id",
        type=click.IntRange(min=1),
        default=None,
        help="Only check links owned by this user.",
    )
    @click.option(
        "--link-id",
        type=click.IntRange(min=1),
        default=None,
        help="Only check a single link by ID.",
    )
    @click.option(
        "--timeout",
        type=click.FloatRange(min=0.5, max=30.0),
        default=5.0,
        show_default=True,
        help="Per-request HTTP timeout in seconds.",
    )
    def check_links_command(user_id, link_id, timeout):
        """Probe destination URLs with SSRF safeguards and update link health status."""
        if user_id is not None and query_db(
            "SELECT id FROM users WHERE id = ?", [user_id], one=True
        ) is None:
            raise click.ClickException(f"User {user_id} not found.")
        if link_id is not None and query_db(
            "SELECT id FROM links WHERE id = ?", [link_id], one=True
        ) is None:
            raise click.ClickException(f"Link {link_id} not found.")
        summary = check_links_health(
            user_id=user_id,
            link_id=link_id,
            timeout=timeout,
        )
        click.echo(
            f"Checked {summary['checked']} link(s): "
            f"{summary['healthy']} healthy, "
            f"{summary['broken']} broken, "
            f"{summary['unreachable']} unreachable."
        )
    
    # Ensure upload directory exists
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    
    # Initialize database
    ensure_db()
    ensure_admin_tables()
    
    # Initialize shared DDoS Protection and rate limiter instances
    app.extensions["ddos"] = DDoSProtection(DATABASE)
    app.extensions["auth_limiter"] = AuthRateLimiter(db_path=DATABASE)
    app.extensions["api_limiter"] = ApiKeyRateLimiter()
    
    # Register blueprints
    app.register_blueprint(admin_bp)
    app.register_blueprint(ddos_bp)
    app.register_blueprint(main_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(links_bp)
    app.register_blueprint(user_bp)
    app.register_blueprint(ads_bp)
    app.register_blueprint(api_bp)

    # Register custom error handlers
    _api_error_defaults = {
        400: "Bad request",
        401: "Authentication required",
        403: "You do not have permission to access this resource",
        429: "Too many requests",
    }
    for _status_code, _default_detail in _api_error_defaults.items():
        def _make_handler(code=_status_code, default_msg=_default_detail):
            def _handler(error):
                detail = getattr(error, "description", None)
                if not isinstance(detail, str) or not detail:
                    detail = default_msg
                if request.path.startswith("/api/v1/"):
                    return problem_response(code, detail)
                return detail, code
            return _handler
        app.register_error_handler(_status_code, _make_handler())

    @app.errorhandler(404)
    def not_found_error(error):
        if request.path.startswith("/api/v1/"):
            return problem_response(404, "Endpoint not found")
        return render_template("404.html"), 404

    @app.errorhandler(500)
    def internal_error(error):
        if request.path.startswith("/api/v1/"):
            return problem_response(500, "Internal server error")
        return render_template("500.html"), 500

    @app.errorhandler(HTTPException)
    def handle_http_exception(error):
        """Return RFC 7807 problem+json for unhandled HTTP errors under /api/v1/*."""
        if not request.path.startswith("/api/v1/"):
            return error
        status_code = error.code or 500
        title = error.name or None
        detail = (
            error.description
            if isinstance(error.description, str) and error.description
            else (error.name or "HTTP error")
        )
        headers = {
            key: value
            for key, value in error.get_headers(environ=request.environ)
            if key.lower() not in {"content-type", "content-length"}
        }
        return problem_response(
            status_code,
            detail,
            title=title,
            headers=headers or None,
        )

   
    # Note: Analytics routes temporarily integrated into other modules
    
    @app.context_processor
    def inject_global_data():
        if g.user:
            rules = query_db(
                "SELECT * FROM behavior_rules WHERE user_id = ? ORDER BY is_default DESC, rule_name ASC",
                [g.user["id"]]
            )

            profiles = []
            user_data = dict(g.user)
            effective_tier = get_effective_tier(user_data)

            # Security profiles are for active Elite Pro only
            if effective_tier == "elite_pro":
                profiles = query_db(
                    "SELECT * FROM security_profiles WHERE user_id = ? ORDER BY is_default DESC, profile_name ASC",
                    [g.user["id"]]
                )

            return dict(
                behavior_rules=rules,
                security_profiles=profiles,
                effective_tier=effective_tier
            )

        return dict(
            behavior_rules=[],
            security_profiles=[],
            effective_tier="free"
        )
        
    return app


DEFAULT_CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://unpkg.com",
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://unpkg.com https://fonts.googleapis.com",
    "font-src 'self' data: https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://fonts.gstatic.com",
    "img-src 'self' data: blob: https:",
    "connect-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com https://unpkg.com",
    "frame-src 'self' https://www.youtube.com",
    "frame-ancestors 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
])


def _add_security_headers(response):
    """Apply response hardening defaults without replacing route-specific headers."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    csp = current_app.config.get(
        "CONTENT_SECURITY_POLICY", DEFAULT_CONTENT_SECURITY_POLICY
    )
    if csp:
        response.headers.setdefault("Content-Security-Policy", csp)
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
    # Bearer-authenticated REST API v1 requests are stateless and exempt from CSRF;
    # cookie-authenticated routes remain strictly protected.
    auth_header = request.headers.get("Authorization", "")
    if request.path.startswith("/api/v1/") and auth_header.startswith("Bearer "):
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
        if request.path.startswith("/api/v1/"):
            return problem_response(403, "Invalid or missing CSRF token")
        if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
            return jsonify({"success": False, "error": "Invalid or missing CSRF token"}), 403
        abort(403)
    return None


def _before_request():
    """Handle before request processing"""
    from utils import ensure_session

    is_api_v1 = request.path.startswith("/api/v1/")
    g.user = None
    if not is_api_v1:
        ensure_session()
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
            from flask import request as _req
            
            is_exempt = (
                (_req.endpoint and 'static' in _req.endpoint) or
                _req.path.startswith('/admin') or
                _req.endpoint in ('main.maintenance', 'main.health')
            )
            
            if not (is_admin or is_exempt):
                if is_api_v1:
                    return problem_response(503, "Service temporarily unavailable for maintenance")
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
