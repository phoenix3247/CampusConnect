"""Public event and registration API + Stitch UI backed by Supabase."""

import os
import re
import base64
import hashlib
from uuid import UUID, uuid4
from datetime import datetime
from urllib.parse import urlsplit
from cryptography.fernet import Fernet, InvalidToken

from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request, redirect, session, g, url_for
from postgrest import APIError
from supabase import Client, create_client

load_dotenv()

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or os.urandom(32)
secret_material = app.secret_key if isinstance(app.secret_key, bytes) else app.secret_key.encode("utf-8")
session_cipher = Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret_material).digest()))
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SESSION_COOKIE_SECURE", "false").lower() == "true",
)
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024

PROTECTED_PATHS = (
    "/student-dashboard", "/my-registrations", "/organizer-dashboard", "/create-event",
    "/edit-event", "/participant-management", "/admin-dashboard", "/event-approval",
    "/reports-analytics", "/user-management",
)


def authenticated_user():
    """Validate the access token stored in this browser's signed Flask session."""
    token = session_access_token()
    if not token:
        return None
    supabase = get_supabase()
    if not supabase:
        return None
    try:
        result = supabase.auth.get_user(token)
        return result.user if result else None
    except Exception:
        session.clear()
        return None


def session_access_token():
    encrypted = session.get("access_token_enc")
    if not encrypted:
        return None
    try:
        return session_cipher.decrypt(encrypted.encode("ascii")).decode("utf-8")
    except (InvalidToken, UnicodeError):
        session.clear()
        return None


def set_session_access_token(token):
    session["access_token_enc"] = session_cipher.encrypt(token.encode("utf-8")).decode("ascii")


@app.before_request
def require_login_for_private_pages():
    protected = request.path in PROTECTED_PATHS or request.path.startswith("/edit-event/")
    protected_api = (
        (request.path == "/api/registrations" and request.method == "POST")
        or (request.path == "/api/events" and request.method == "POST")
        or request.path == "/api/me/registrations"
        or (request.path.startswith("/api/events/") and request.path.endswith("/registrations"))
    )
    if not protected and not protected_api:
        return None
    user = authenticated_user()
    if user:
        g.auth_user = user
        return None
    if protected_api:
        return jsonify({"error": "Authentication required", "login_url": url_for("login_page", next=request.referrer or "/")}), 401
    return redirect(url_for("login_page", next=request.full_path.rstrip("?")))


def safe_next(value, fallback="/student-dashboard"):
    parsed = urlsplit(value or "")
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/") or parsed.path.startswith("//"):
        return fallback
    return parsed.path + (("?" + parsed.query) if parsed.query else "")


def current_user_id():
    user = getattr(g, "auth_user", None)
    return str(getattr(user, "id", "") or session.get("user_id") or "")


def bind_access_token(supabase, token):
    # Every request creates its own Supabase client; attach the caller JWT for RLS.
    supabase.options.headers["Authorization"] = f"Bearer {token}"


def save_profile(supabase, token, user_id, email, full_name, role):
    bind_access_token(supabase, token)
    supabase.table("users").insert({"id": user_id, "email": email, "role": role}).execute()
    save_user_data_profile(supabase, user_id, email, full_name)


def save_user_data_profile(supabase, user_id, email, full_name):
    supabase.table("user_data").upsert({"id": user_id, "email": email, "Full Name": full_name}, on_conflict="id").execute()


# The UI and API are served from the same Flask origin. CORS remains for API clients.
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



def normalize_event(ev):
    raw_date = ev.get("date") or ev.get("event_date") or ev.get("start_time") or ev.get("created_at")
    parsed = None
    if isinstance(raw_date, str):
        try:
            parsed = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
        except ValueError:
            parsed = None

    capacity = ev.get("capacity")

    return {
        **ev,
        "id": ev.get("id"),
        "title": ev.get("title") or ev.get("name") or "Untitled Event",
        "organizer": ev.get("organizer") or ev.get("organizer_name") or ev.get("host") or ev.get("organizer_id") or "Organizer unavailable",
        "category": ev.get("category") or "Category not provided",
        "month": parsed.strftime("%b").lower() if parsed else "",
        "date": parsed.strftime("%b %d, %Y") if parsed else (ev.get("date") or "Date not provided"),
        "time": ev.get("time") or (parsed.strftime("%I:%M %p").lstrip("0") if parsed else "Time not provided"),
        "venue": ev.get("venue") or ev.get("location") or "Venue not provided",
        "capacity": capacity,
        "seatsLeft": max(0, capacity - int(ev.get("registration_count", 0))) if capacity is not None else None,
        "registration_count": int(ev.get("registration_count", 0)),
        "status": str(ev.get("status") or "Unknown").title(),
        "registered": bool(ev.get("registered", False)),
        "image": ev.get("banner_url") or ev.get("image") or ev.get("image_url") or "",
    }


@app.context_processor
def inject_live_data():
    """Supply live Supabase tables to every HTML template automatically."""
    account = getattr(g, "auth_user", None) or authenticated_user()
    data = {"live_events": [], "organizer_events": [], "organizer_registrations": [], "live_registrations": [], "live_users": [], "live_user_registrations": [], "live_participants": [], "registered_event_ids": [], "current_user": None, "selected_event_id": None, "is_authenticated": bool(account)}
    if account:
        data["current_user"] = {
            "id": valid_uuid(getattr(account, "id", None)),
            "email": getattr(account, "email", None) or session.get("email"),
            "name": session.get("full_name") or getattr(account, "email", None) or "User",
            "role": session.get("role", "Student"),
        }
    supabase = get_supabase()
    if not supabase:
        return data

    try:
        events_res = supabase.table("events").select("*").execute()
        regs_res = supabase.table("registrations").select("id,user_id,event_id,created_at").execute()
        registrations = regs_res.data or []
        counts = {}
        for reg in registrations:
            counts[reg.get("event_id")] = counts.get(reg.get("event_id"), 0) + 1
        data["live_registrations"] = registrations
        data["live_events"] = [normalize_event({**ev, "registration_count": counts.get(ev.get("id"), 0)}) for ev in (events_res.data or [])]
    except APIError:
        pass

    try:
        users_res = supabase.table("users").select("id,email,role").execute()
        data["live_users"] = [
            {**user, "role": str(user.get("role") or "Unknown").title(), "name": user.get("email", "User"), "org": str(user.get("role") or "Unknown").title(), "status": "Unknown"}
            for user in (users_res.data or [])
        ]
        try:
            profiles = supabase.table("user_data").select('id,"Full Name",email').execute().data or []
            profiles_by_id = {profile.get("id"): profile for profile in profiles}
            for user in data["live_users"]:
                profile = profiles_by_id.get(user.get("id"), {})
                user["name"] = profile.get("Full Name") or user.get("email")
        except APIError:
            pass
        users_by_id = {user.get("id"): user for user in data["live_users"]}
        event_by_id = {event.get("id"): event for event in data["live_events"]}
        data["live_registrations"] = [
            {**reg, "user": users_by_id.get(reg.get("user_id"), {}), "event": event_by_id.get(reg.get("event_id"), {})}
            for reg in data["live_registrations"]
        ]
        selected_user = valid_uuid(getattr(account, "id", None))
        selected_event = valid_uuid(request.args.get("event_id"))
        if not selected_event and data["live_events"]:
            selected_event = data["live_events"][0].get("id")
        data["selected_event_id"] = selected_event
        data["live_user_registrations"] = [reg for reg in data["live_registrations"] if selected_user and reg.get("user_id") == selected_user]
        data["live_participants"] = [reg for reg in data["live_registrations"] if selected_event and reg.get("event_id") == selected_event]
        data["registered_event_ids"] = [reg.get("event_id") for reg in data["live_user_registrations"]]
        if selected_user and selected_user in users_by_id:
            data["current_user"].update(users_by_id[selected_user])
            saved_name = session.get("full_name")
            data["current_user"]["name"] = saved_name if saved_name and saved_name != session.get("email") else data["current_user"].get("name")
        data["organizer_events"] = [event for event in data["live_events"] if data["current_user"] and event.get("organizer_id") == data["current_user"].get("id")]
        organizer_event_ids = {event.get("id") for event in data["organizer_events"]}
        data["organizer_registrations"] = [reg for reg in data["live_registrations"] if reg.get("event_id") in organizer_event_ids]
    except APIError:
        pass

    return data


# ---------------------------------------------------------------------------
# UI Page Routes
# ---------------------------------------------------------------------------

@app.get("/login")
def login_page():
    if authenticated_user():
        fallback = "/organizer-dashboard" if session.get("role", "").title() == "Organizer" else "/student-dashboard"
        return redirect(safe_next(request.args.get("next"), fallback))
    fallback = "/organizer-dashboard" if session.get("role", "").title() == "Organizer" else "/student-dashboard"
    return render_template("login.html", next_url=safe_next(request.args.get("next"), fallback))


@app.get("/sign-up")
def signup_page():
    return render_template("sign_up.html")


@app.post("/auth/login")
def login():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    password = payload.get("password")
    if not email or not isinstance(password, str) or not password:
        return jsonify({"error": "Enter your email and password."}), 400
    supabase = get_supabase()
    if not supabase:
        return jsonify({"error": "Authentication is not configured on the server."}), 503
    try:
        result = supabase.auth.sign_in_with_password({"email": email, "password": password})
        if not result.user or not result.session:
            return jsonify({"error": "This account is not confirmed. Turn off Confirm email in Supabase Auth. Accounts created before that setting changed may need to be confirmed or recreated by the project owner."}), 401
        user = result.user
        token = result.session.access_token
        metadata = user.user_metadata or {}
        role = str(metadata.get("role", "Student")).title()
        full_name = metadata.get("full_name") or email
        bind_access_token(supabase, token)
        # Auth is the source of truth for credentials. A read failure on the
        # optional public profile table must not reject valid credentials.
        try:
            existing = supabase.table("users").select("id,email,role").eq("id", str(user.id)).maybe_single().execute().data
        except APIError:
            existing = None
        if not existing:
            safe_role = role if role in {"Student", "Organizer"} else "Student"
            try:
                save_profile(supabase, token, str(user.id), email, full_name, safe_role)
            except APIError:
                # Keep the authenticated session; profile/dashboard data can
                # be repaired after its table grants or RLS policies are fixed.
                pass
            role = safe_role
        else:
            # A previous signup can have an Auth user and users row even if
            # writing user_data failed. Repair that profile during login.
            try:
                save_user_data_profile(supabase, str(user.id), email, full_name)
            except APIError:
                pass
        session.clear()
        set_session_access_token(token)
        session.update(user_id=str(user.id), email=email, full_name=full_name, role=(existing or {}).get("role", role))
        dashboard = "/organizer-dashboard" if session.get("role", "").title() == "Organizer" else "/student-dashboard"
        return jsonify({"next": safe_next(payload.get("next"), dashboard)})
    except Exception as error:
        return jsonify({"error": getattr(error, "message", "Invalid email or password.")}), 401


@app.post("/auth/signup")
def signup():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    full_name = str(payload.get("full_name", "")).strip()
    role = str(payload.get("role", "")).title()
    password = payload.get("password")
    if not email or not full_name or role not in {"Student", "Organizer"} or not isinstance(password, str) or len(password) < 8:
        return jsonify({"error": "Enter your name and email, choose Student or Organizer, and use a password with at least 8 characters."}), 400
    supabase = get_supabase()
    if not supabase:
        return jsonify({"error": "Authentication is not configured on the server."}), 503
    try:
        result = supabase.auth.sign_up({"email": email, "password": password, "options": {"data": {"full_name": full_name, "role": role}}})
        if result.user and result.session:
            save_profile(supabase, result.session.access_token, str(result.user.id), email, full_name, role)
            session.clear()
            set_session_access_token(result.session.access_token)
            session.update(user_id=str(result.user.id), email=email, full_name=full_name, role=role)
            return jsonify({"next": "/organizer-dashboard" if role == "Organizer" else "/student-dashboard"}), 201
        return jsonify({"error": "Supabase is still requiring email confirmation. Turn off Confirm email under Authentication > Sign In / Providers > Email in the Supabase dashboard, then try signing up again."}), 409
    except Exception as error:
        return jsonify({"error": getattr(error, "message", "Could not create account.")}), 400


@app.post("/auth/password-reset")
def password_reset():
    payload = request.get_json(silent=True) or {}
    email = str(payload.get("email", "")).strip().lower()
    if not email:
        return jsonify({"error": "Enter your email address."}), 400
    supabase = get_supabase()
    if not supabase:
        return jsonify({"error": "Authentication is not configured on the server."}), 503
    try:
        supabase.auth.reset_password_for_email(email, {"redirect_to": request.host_url.rstrip("/") + "/login"})
        return jsonify({"message": "If that account exists, a password reset email has been sent."})
    except Exception:
        return jsonify({"error": "Could not request a password reset."}), 400


@app.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("explore_events_page"))

@app.get("/")
@app.get("/explore")
def explore_events_page():
    return render_template("explore_events.html")


@app.get("/student-dashboard")
def student_dashboard_page():
    return render_template("student_dashboard.html")


@app.get("/event-details")
@app.get("/events/<event_id>")
def event_details_page(event_id=None):
    live_data = inject_live_data()
    event = next((ev for ev in live_data.get("live_events", []) if event_id and ev.get("id") == event_id), None)
    if event is None and not event_id:
        events = live_data.get("live_events", [])
        event = events[0] if events else None
    return render_template("event_details.html", event_id=event_id, page_event=event)


@app.get("/my-registrations")
def my_registrations_page():
    return render_template("my_registrations.html")


@app.get("/organizer-dashboard")
def organizer_dashboard_page():
    return render_template("organizer_dashboard.html")


@app.get("/create-event")
def create_event_page():
    if session.get("role", "").title() != "Organizer":
        return redirect("/student-dashboard")
    return render_template("create_event.html")


@app.get("/edit-event")
@app.get("/edit-event/<event_id>")
def edit_event_page(event_id=None):
    events = inject_live_data().get("live_events", [])
    event = next((ev for ev in events if event_id and ev.get("id") == event_id), None)
    return render_template("edit_event.html", event_id=event_id, page_event=event)


@app.get("/participant-management")
def participant_management_page():
    return render_template("participant_management.html")


@app.get("/admin-dashboard")
def admin_dashboard_page():
    return render_template("admin_dashboard.html")


@app.get("/event-approval")
def event_approval_page():
    return render_template("event_approval_management.html")


@app.get("/reports-analytics")
def reports_analytics_page():
    return render_template("reports_analytics.html")


@app.get("/user-management")
def user_management_page():
    return render_template("user_management.html")

STITCH_ROUTE_MAP = {
    "explore_events": "/",
    "student_dashboard": "/student-dashboard",
    "event_details": "/event-details",
    "my_registrations": "/my-registrations",
    "organizer_dashboard": "/organizer-dashboard",
    "create_event": "/create-event",
    "edit_event": "/edit-event",
    "participant_management": "/participant-management",
    "admin_dashboard": "/admin-dashboard",
    "event_approval_management": "/event-approval",
    "event_approval": "/event-approval",
    "reports_analytics": "/reports-analytics",
    "user_management": "/user-management",
    "login": "/login",
    "sign_up": "/sign-up",
    "signup": "/sign-up",
}


@app.get("/<path:page_path>.html")
def stitch_html_redirect(page_path):
    parts = [p for p in page_path.split("/") if p]
    candidates = [parts[-1]]
    if len(parts) > 1:
        candidates.append(parts[-2])

    for name in candidates:
        slug = re.sub(r"(?<!^)(?=[A-Z])", "_", name).replace("-", "_").lower()
        if slug in STITCH_ROUTE_MAP:
            target = STITCH_ROUTE_MAP[slug]
            if request.query_string:
                target = f"{target}?{request.query_string.decode()}"
            return redirect(target)

    return jsonify({"error": f"No route mapped for {page_path}.html"}), 404


# ---------------------------------------------------------------------------
# API Routes
# ---------------------------------------------------------------------------

@app.get("/api")
def api_index():
    return jsonify({"service": "events-api", "endpoints": [
        "GET /api/events", "GET /api/events/<id>", "POST /api/events", "POST /api/registrations",
        "GET /api/me/registrations",
        "GET /api/events/<id>/registrations",
    ]})


@app.get("/api/events")
def list_events():
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        response = supabase.table("events").select("*").execute()
        regs = supabase.table("registrations").select("event_id").execute().data or []
        counts = {}
        for row in regs:
            counts[row.get("event_id")] = counts.get(row.get("event_id"), 0) + 1
        return jsonify([{**ev, "registration_count": counts.get(ev.get("id"), 0)} for ev in (response.data or [])])
    except APIError as error:
        return database_error(error)


@app.post("/api/events")
def create_event():
    """Create an event and attach its uploaded banner in Supabase Storage."""
    user_id = current_user_id()
    if session.get("role", "").title() != "Organizer":
        return jsonify({"error": "Only organizer accounts can create events."}), 403
    title = str(request.form.get("title", "")).strip()
    try:
        capacity = int(request.form.get("capacity", ""))
    except (TypeError, ValueError):
        capacity = 0
    image = request.files.get("banner")
    if not title or capacity < 1 or image is None or not image.filename:
        return jsonify({"error": "Enter an event title and positive capacity, and choose a banner image."}), 400
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401

    allowed_types = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp"}
    extension = allowed_types.get(image.mimetype)
    if not extension:
        return jsonify({"error": "Banner must be a JPG, PNG, or WebP image."}), 400
    image_bytes = image.read()
    if len(image_bytes) > 5 * 1024 * 1024:
        return jsonify({"error": "Banner image must be 5 MB or smaller."}), 400
    bucket_name = os.environ.get("SUPABASE_EVENT_BUCKET", "event-banners").strip()
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()

    storage_path = f"{user_id}/{uuid4().hex}{extension}"
    try:
        bind_access_token(supabase, session_access_token())
        supabase.storage.from_(bucket_name).upload(
            storage_path,
            image_bytes,
            {"content-type": image.mimetype, "upsert": "false"},
        )
        banner_url = supabase.storage.from_(bucket_name).get_public_url(storage_path)
        response = supabase.table("events").insert({
            "organizer_id": user_id,
            "title": title,
            "capacity": capacity,
            "status": "Pending",
            "banner_url": banner_url,
        }).execute()
        event = response.data[0] if response.data else None
        if event is None:
            supabase.storage.from_(bucket_name).remove([storage_path])
            return jsonify({"error": "Event record was not created."}), 500
        return jsonify(event), 201
    except Exception as error:
        try:
            supabase.storage.from_(bucket_name).remove([storage_path])
        except Exception:
            pass
        return jsonify({"error": "Could not upload the banner or create the event.", "details": getattr(error, "message", str(error))}), 500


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
        regs = supabase.table("registrations").select("id", count="exact").eq("event_id", event_id).execute()
        return jsonify({**response.data, "registration_count": regs.count or 0})
    except APIError as error:
        return database_error(error)


@app.post("/api/registrations")
def create_registration():
    """Register the authenticated user for an event."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400
    user_id = valid_uuid(current_user_id())
    event_id = valid_uuid(payload.get("event_id"))
    if not user_id or not event_id:
        return jsonify({"error": "event_id must be a valid UUID"}), 400

    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        bind_access_token(supabase, session_access_token())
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
    user_id = valid_uuid(current_user_id())
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        bind_access_token(supabase, session_access_token())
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
        if session.get("role", "").title() != "Organizer":
            return jsonify({"error": "Organizer account required"}), 403
        bind_access_token(supabase, session_access_token())
        event = supabase.table("events").select("id,organizer_id").eq("id", event_id).maybe_single().execute()
        if not event.data:
            return jsonify({"error": "Event not found"}), 404
        if event.data.get("organizer_id") != current_user_id():
            return jsonify({"error": "You can only view attendees for your own events"}), 403
        response = (supabase.table("registrations")
                    .select("id,user_id,event_id,created_at,users(id,email,role)")
                    .eq("event_id", event_id).execute())
        return jsonify(response.data)
    except APIError as error:
        return database_error(error)


if __name__ == "__main__":
    app.run(debug=True)
