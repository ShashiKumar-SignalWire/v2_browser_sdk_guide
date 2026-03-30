"""
SignalWire V2 SDK — Inbound & Outbound Calls
Flask backend: JWT creation, refresh, and static serving
"""

import os
import requests
from flask import Flask, jsonify, request, render_template, abort
from flask_cors import CORS
from dotenv import load_dotenv

load_dotenv()

app = Flask(__name__)
CORS(app)

# ── SignalWire credentials (set these in your .env file) ──────────────────────
SW_SPACE     = os.getenv("SW_SPACE")        # e.g. "yourspace.signalwire.com"
SW_PROJECT   = os.getenv("SW_PROJECT_ID")   # Project UUID
SW_TOKEN     = os.getenv("SW_AUTH_TOKEN")   # Project auth token
SW_RESOURCE  = os.getenv("SW_RESOURCE", "browser-client")  # Verto resource name

JWT_ENDPOINT = f"https://{SW_SPACE}/api/relay/rest/jwt"


def _sw_auth():
    """Return HTTPBasicAuth tuple for SignalWire REST calls."""
    return (SW_PROJECT, SW_TOKEN)


# ── JWT Routes ─────────────────────────────────────────────────────────────────

@app.route("/api/jwt", methods=["POST"])
def create_jwt():
    """
    Create a new JWT + refresh token for the browser SDK.

    Body (JSON, all optional):
      resource   – Verto resource / caller-ID name (default: SW_RESOURCE)
      expires_in – token lifetime in minutes (default: 60)
    """
    body       = request.get_json(silent=True) or {}
    resource   = body.get("resource",   SW_RESOURCE)
    expires_in = body.get("expires_in", 60)

    resp = requests.post(
        JWT_ENDPOINT,
        auth=_sw_auth(),
        json={"resource": resource, "expires_in": expires_in},
        timeout=10,
    )

    if resp.status_code not in (200, 201):
        return jsonify({"error": "Failed to create JWT", "detail": resp.text}), 502

    data = resp.json()
    return jsonify({
        "jwt_token":     data["jwt_token"],
        "refresh_token": data["refresh_token"],
        "project_id":    SW_PROJECT,
        "resource":      resource,
    }), 201


@app.route("/api/jwt/refresh", methods=["PUT"])
def refresh_jwt():
    """
    Refresh an existing JWT using its refresh token.

    Body (JSON):
      refresh_token – the refresh token received during creation
    """
    body          = request.get_json(silent=True) or {}
    refresh_token = body.get("refresh_token")

    if not refresh_token:
        return jsonify({"error": "refresh_token is required"}), 400

    resp = requests.put(
        JWT_ENDPOINT,
        auth=_sw_auth(),
        json={"refresh_token": refresh_token},
        timeout=10,
    )

    if resp.status_code != 200:
        return jsonify({"error": "Failed to refresh JWT", "detail": resp.text}), 502

    data = resp.json()
    return jsonify({
        "jwt_token":     data["jwt_token"],
        "refresh_token": data["refresh_token"],
    }), 200


# ── Frontend ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


# ── Health check ───────────────────────────────────────────────────────────────

@app.route("/health")
def health():
    missing = [v for v in ("SW_SPACE", "SW_PROJECT_ID", "SW_AUTH_TOKEN") if not os.getenv(v)]
    if missing:
        return jsonify({"status": "error", "missing_env": missing}), 500
    return jsonify({"status": "ok", "space": SW_SPACE, "resource": SW_RESOURCE})


if __name__ == "__main__":
    app.run(debug=True, port=5000)
