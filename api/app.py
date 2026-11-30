"""PhishCheck API.

POST /api/check  {"url": "..."}  ->  verdict, risk, red flags
GET  /api/health                 ->  {"status": "ok"}

The API never fetches or opens the submitted link: it only reads the text.
"""
import os
import sys
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from flask import Flask, jsonify, request
from werkzeug.middleware.proxy_fix import ProxyFix

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from phishcheck.engine import InvalidURL, check_url, get_model  # noqa: E402

RATE_LIMIT = int(os.environ.get("RATE_LIMIT", 30))          # requests
RATE_WINDOW = int(os.environ.get("RATE_WINDOW", 60))        # seconds
ALLOWED_ORIGINS = [o for o in os.environ.get(
    "ALLOWED_ORIGINS", "https://naname3108.github.io,http://localhost:8000").split(",") if o]


class RateLimiter:
    """Sliding-window limit per client IP, kept in memory."""

    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self.hits = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key):
        now = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False, int(self.window - (now - q[0])) + 1
            q.append(now)
            return True, 0


def create_app(limit=RATE_LIMIT, window=RATE_WINDOW):
    app = Flask(__name__)
    if os.environ.get("TRUST_PROXY") == "1":       # set on hosts like Render that sit behind a proxy
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
    app.config["MAX_CONTENT_LENGTH"] = 8 * 1024    # reject bodies over 8 KB
    limiter = RateLimiter(limit, window)
    get_model()                                     # load once at start-up

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Cache-Control"] = "no-store"
        origin = request.headers.get("Origin")
        if origin in ALLOWED_ORIGINS:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
            resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
            resp.headers["Vary"] = "Origin"
        return resp

    @app.errorhandler(413)
    def too_large(_):
        return jsonify(error="Request is too large."), 413

    @app.errorhandler(404)
    def not_found(_):
        return jsonify(error="Not found."), 404

    @app.errorhandler(405)
    def wrong_method(_):
        return jsonify(error="Method not allowed."), 405

    @app.get("/api/health")
    def health():
        return jsonify(status="ok")

    @app.route("/api/check", methods=["POST", "OPTIONS"])
    def check():
        if request.method == "OPTIONS":
            return "", 204
        ok, retry = limiter.allow(request.remote_addr or "unknown")
        if not ok:
            resp = jsonify(error="Too many checks. Please wait a minute.")
            resp.headers["Retry-After"] = str(retry)
            return resp, 429
        data = request.get_json(silent=True)
        if not isinstance(data, dict) or "url" not in data:
            return jsonify(error='Send JSON like {"url": "https://example.com"}.'), 400
        try:
            return jsonify(check_url(data["url"]))
        except InvalidURL as e:
            return jsonify(error=str(e)), 400

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
