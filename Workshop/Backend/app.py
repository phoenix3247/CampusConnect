"""Public event and registration API backed by Supabase."""

import os
from uuid import UUID

from dotenv import load_dotenv
from flask import Flask, jsonify, request
from postgrest import APIError
from supabase import Client, create_client

load_dotenv()

app = Flask(__name__)

# Configure CORS for browser clients hosted at any origin. Credentials are not
# enabled because this API has no authentication/session-based access control.
@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    return response


def get_supabase() -> Client | None:
    url = os.environ.get("SUPABASE_URL")
    key = os.environ.get("SUPABASE_PUBLISHABLE_KEY") or os.environ.get("SUPABASE_KEY")
    if not url or not key:
        return None
    return create_client(url, key)


def database_unavailable():
    return jsonify({"error": "Database is not configured. Set SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY."}), 503


def valid_uuid(value):
    try:
        return str(UUID(str(value)))
    except (ValueError, TypeError, AttributeError):
        return None


def database_error(error):
    return jsonify({"error": "Database request failed", "details": getattr(error, "message", str(error))}), 500


@app.get("/")
def index():
    return jsonify({"service": "events-api", "endpoints": [
        "GET /api/events", "GET /api/events/<id>", "POST /api/registrations",
        "GET /api/me/registrations?user_id=<uuid>",
        "GET /api/events/<id>/registrations",
    ]})


@app.get("/api/events")
def list_events():
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        response = supabase.table("events").select("*").execute()
        return jsonify(response.data)
    except APIError as error:
        return database_error(error)


@app.get("/api/events/<event_id>")
def get_event(event_id):
    event_id = valid_uuid(event_id)
    if not event_id:
        return jsonify({"error": "event id must be a UUID"}), 400
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        response = supabase.table("events").select("*").eq("id", event_id).maybe_single().execute()
        if not response.data:
            return jsonify({"error": "Event not found"}), 404
        return jsonify(response.data)
    except APIError as error:
        return database_error(error)


@app.post("/api/registrations")
def create_registration():
    """Register a supplied user for an event (identity is caller-provided)."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    user_id = valid_uuid(payload.get("user_id"))
    event_id = valid_uuid(payload.get("event_id"))
    if not user_id or not event_id:
        return jsonify({"error": "user_id and event_id must be valid UUIDs"}), 400

    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        event_response = supabase.table("events").select('*').eq("id", event_id).maybe_single().execute()
        event = event_response.data
        if not event:
            return jsonify({"error": "Event not found"}), 404
        existing = supabase.table("registrations").select("id").eq("user_id", user_id).eq("event_id", event_id).limit(1).execute()
        if existing.data:
            return jsonify({"error": "User is already registered for this event"}), 409

        count_response = supabase.table("registrations").select("id", count="exact").eq("event_id", event_id).execute()
        capacity = event.get("capacity")
        if capacity is not None and count_response.count is not None and count_response.count >= capacity:
            return jsonify({"error": "Event is at capacity"}), 409

        response = supabase.table("registrations").insert({"user_id": user_id, "event_id": event_id}).execute()
        registration = response.data[0] if response.data else None
        return jsonify(registration), 201
    except APIError as error:
        # A unique constraint may reject two simultaneous duplicate requests.
        message = getattr(error, "message", str(error))
        if "duplicate" in message.lower() or "unique" in message.lower():
            return jsonify({"error": "User is already registered for this event"}), 409
        return database_error(error)


@app.get("/api/me/registrations")
def list_user_registrations():
    user_id = valid_uuid(request.args.get("user_id"))
    if not user_id:
        return jsonify({"error": "Provide a valid user_id query parameter"}), 400
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        response = (supabase.table("registrations")
                    .select("id,user_id,event_id,created_at,events(*)")
                    .eq("user_id", user_id).execute())
        return jsonify(response.data)
    except APIError as error:
        return database_error(error)


@app.get("/api/events/<event_id>/registrations")
def list_event_registrations(event_id):
    event_id = valid_uuid(event_id)
    if not event_id:
        return jsonify({"error": "event id must be a UUID"}), 400
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        event = supabase.table("events").select("id").eq("id", event_id).maybe_single().execute()
        if not event.data:
            return jsonify({"error": "Event not found"}), 404
        response = (supabase.table("registrations")
                    .select("id,user_id,event_id,created_at,user(id,email,role)")
                    .eq("event_id", event_id).execute())
        return jsonify(response.data)
    except APIError as error:
        return database_error(error)


if __name__ == "__main__":
    app.run(debug=True)
