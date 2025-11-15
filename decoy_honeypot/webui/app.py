"""Flask web application for honeypot dashboard."""

from flask import Flask, render_template, jsonify, request
from functools import wraps
from typing import Optional

from decoy_honeypot.config import Config
from decoy_honeypot.storage import EncryptedStorage


def create_app(config: Config, storage: EncryptedStorage) -> Flask:
    """Create Flask application.
    
    Args:
        config: Config instance
        storage: EncryptedStorage instance
        
    Returns:
        Flask application instance
    """
    app = Flask(__name__)
    app.config["STORAGE"] = storage
    app.config["CONFIG"] = config
    
    def require_auth(f):
        """Decorator to require authentication token."""
        @wraps(f)
        def decorated_function(*args, **kwargs):
            auth_token = request.headers.get("Authorization")
            expected_token = config.webui.auth_token
            
            if not expected_token:
                return jsonify({"error": "Authentication not configured"}), 500
            
            if not auth_token or auth_token != f"Bearer {expected_token}":
                return jsonify({"error": "Unauthorized"}), 401
            
            return f(*args, **kwargs)
        return decorated_function
    
    @app.route("/")
    def index():
        """Serve dashboard HTML."""
        return render_template("dashboard.html")
    
    @app.route("/api/events")
    @require_auth
    def api_events():
        """Get recent events."""
        limit = request.args.get("limit", 100, type=int)
        offset = request.args.get("offset", 0, type=int)
        
        events = storage.get_recent_events(limit=limit, offset=offset)
        return jsonify({"events": events})
    
    @app.route("/api/statistics")
    @require_auth
    def api_statistics():
        """Get statistics."""
        stats = storage.get_statistics()
        return jsonify(stats)
    
    return app

