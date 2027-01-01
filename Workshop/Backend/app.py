"""Public event and registration API + Stitch UI backed by Supabase."""

import os
import re
import base64
import hashlib
from uuid import UUID, uuid4
from datetime import date, datetime
from urllib.parse import urlsplit
from cryptography.fernet import Fernet, InvalidToken
from werkzeug.exceptions import HTTPException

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
    "/reports-analytics", "/user-management", "/profile",
)


@app.errorhandler(Exception)
def handle_api_exceptions(error):
    """Ensure /api/* routes always return JSON instead of HTML error pages."""
    if request.path.startswith("/api"):
        if isinstance(error, HTTPException):
            return jsonify({"error": error.description}), error.code
        app.logger.exception("Unhandled exception on API route %s", request.path)
        return jsonify({"error": "Internal server error", "details": str(error)}), 500
    if isinstance(error, HTTPException):
        return error
    raise error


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
        or request.path == "/api/me/registration-info"
        or (request.path.startswith("/api/events/") and request.path.endswith("/registrations"))
        or (request.path.startswith("/api/admin/events/") and request.path.endswith("/status") and request.method == "POST")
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
    """Attach the caller JWT to both PostgREST and Storage clients for RLS."""
    if not token:
        return
    supabase.postgrest.auth(token)
    if hasattr(supabase, "options") and hasattr(supabase.options, "headers"):
        supabase.options.headers["Authorization"] = f"Bearer {token}"
    try:
        if hasattr(supabase, "storage") and hasattr(supabase.storage, "_client"):
            supabase.storage._client.headers["Authorization"] = f"Bearer {token}"
    except Exception:
        pass


def save_profile(supabase, token, user_id, email, full_name, role):
    bind_access_token(supabase, token)
    supabase.table("users").upsert(
        {"id": user_id, "email": email, "role": role}, on_conflict="id"
    ).execute()
    save_user_data_profile(supabase, user_id, email, full_name)
    ensure_registration_info_row(supabase, user_id)


def save_user_data_profile(supabase, user_id, email, full_name):
    supabase.table("user_data").upsert(
        {"id": user_id, "email": email, "Full Name": full_name}, on_conflict="id"
    ).execute()


def parse_safe_count(value, default=0):
    """Safely convert numeric count values (ignore legacy UUID values if column wasn't migrated yet)."""
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float):
        return max(0, int(value))
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return default


def ensure_registration_info_row(supabase, user_id):
    """Initialize a registration_info row (with 0 counts) for a user if it doesn't exist yet."""
    try:
        existing_res = (
            supabase.table("registration_info")
            .select("id,events_registered,events_attended")
            .eq("id", user_id)
            .limit(1)
            .execute()
        )
        if existing_res and existing_res.data:
            return existing_res.data[0]
        inserted = (
            supabase.table("registration_info")
            .upsert({"id": user_id, "events_registered": 0, "events_attended": 0}, on_conflict="id")
            .execute()
        )
        return inserted.data[0] if (inserted and inserted.data) else {"id": user_id, "events_registered": 0, "events_attended": 0}
    except Exception:
        return {"id": user_id, "events_registered": 0, "events_attended": 0}


def sync_user_registration_info(supabase, user_id):
    """Recalculate exact events_registered count for user_id and upsert into registration_info."""
    # Ensure parent user_data row exists first (registration_info.id references user_data.id)
    auth_user = getattr(g, "auth_user", None)
    email = getattr(auth_user, "email", None) or session.get("email") or ""
    full_name = session.get("full_name") or email or "User"
    if email:
        try:
            save_user_data_profile(supabase, user_id, email, full_name)
        except Exception:
            pass

    # Count total registrations in public.registrations for this user
    user_regs_res = (
        supabase.table("registrations")
        .select("id", count="exact")
        .eq("user_id", user_id)
        .execute()
    )
    total_registered = (
        user_regs_res.count
        if (user_regs_res and user_regs_res.count is not None)
        else len((user_regs_res.data if user_regs_res else None) or [])
    )

    # Preserve existing events_attended value if a row already exists
    attended_count = 0
    try:
        info_res = (
            supabase.table("registration_info")
            .select("id,events_registered,events_attended")
            .eq("id", user_id)
            .limit(1)
            .execute()
        )
        if info_res and info_res.data:
            attended_count = parse_safe_count(info_res.data[0].get("events_attended"), 0)
    except Exception:
        attended_count = 0

    payload = {
        "id": user_id,
        "events_registered": total_registered,
        "events_attended": attended_count,
    }
    upserted = supabase.table("registration_info").upsert(payload, on_conflict="id").execute()
    if upserted and upserted.data:
        row = upserted.data[0]
        return {
            "id": user_id,
            "events_registered": parse_safe_count(row.get("events_registered"), total_registered),
            "events_attended": parse_safe_count(row.get("events_attended"), attended_count),
        }
    return payload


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
    raw_start = ev.get("start_date") or ev.get("date") or ev.get("event_date") or ev.get("start_time")
    raw_end = ev.get("end_date") or ev.get("end_time") or raw_start

    def date_label(value):
        if not value:
            return ""
        try:
            parsed_date = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            return parsed_date.strftime("%b %d, %Y")
        except ValueError:
            try:
                return date.fromisoformat(str(value)[:10]).strftime("%b %d, %Y")
            except ValueError:
                return ""

    start_label = date_label(raw_start)
    end_label = date_label(raw_end)
    date_range = (
        f"{start_label} \u2013 {end_label}"
        if start_label and end_label and start_label != end_label
        else start_label or "Dates not set"
    )
    parsed = None
    if raw_start:
        try:
            parsed = datetime.fromisoformat(str(raw_start).replace("Z", "+00:00"))
        except ValueError:
            pass

    capacity = ev.get("capacity")

    return {
        **ev,
        "id": ev.get("id"),
        "title": ev.get("title") or ev.get("name") or "N/A",
        "organizer": ev.get("organizer") or ev.get("organizer_name") or ev.get("host") or "N/A",
        "category": ev.get("category") or "N/A",
        "month": parsed.strftime("%b").lower() if parsed else "",
        "date": start_label or "Dates not set",
        "date_range": date_range,
        "time": ev.get("time") or (parsed.strftime("%I:%M %p").lstrip("0") if parsed else "N/A"),
        "venue": ev.get("venue") or ev.get("location") or "N/A",
        "capacity": capacity,
        "seatsLeft": max(0, capacity - int(ev["registration_count"])) if capacity is not None and ev.get("registration_count") is not None else None,
        "registration_count": int(ev["registration_count"]) if ev.get("registration_count") is not None else None,
        "status": str(ev.get("status") or "N/A").title() if ev.get("status") else "N/A",
        "registered": bool(ev.get("registered", False)),
        "image": ev.get("banner_url") or ev.get("image") or ev.get("image_url") or "",
    }


@app.context_processor
def inject_live_data():
    """Supply live Supabase tables to every HTML template automatically."""
    cached_data = getattr(g, "live_template_data", None)
    if cached_data is not None:
        return cached_data
    account = getattr(g, "auth_user", None) or authenticated_user()
    data = {
        "live_events": [],
        "category_stats": [],
        "category_registration_totals_available": False,
        "organizer_events": [],
        "organizer_registrations": [],
        "live_registrations": [],
        "live_users": [],
        "live_user_registrations": [],
        "live_participants": [],
        "registered_event_ids": [],
        "registration_info": {"id": None, "events_registered": None, "events_attended": None},
        "events_registered_count": None,
        "events_attended_count": None,
        "events_loaded": False,
        "registrations_loaded": False,
        "registration_info_loaded": False,
        "current_user": None,
        "selected_event_id": None,
        "is_authenticated": bool(account),
    }
    if account:
        uid = valid_uuid(getattr(account, "id", None))
        data["current_user"] = {
            "id": uid,
            "email": getattr(account, "email", None) or session.get("email"),
            "name": session.get("full_name") or getattr(account, "email", None) or "User",
            "role": session.get("role", "Student"),
            "events_registered": None,
            "events_attended": None,
        }
        data["registration_info"]["id"] = uid
    supabase = get_supabase()
    if not supabase:
        g.live_template_data = data
        return data

    # Bind the authenticated user's token before any protected table reads.
    # This lets Supabase RLS apply the user's role policies to the event queue.
    token = session_access_token() if account else None
    if token:
        bind_access_token(supabase, token)

    # Load events and registrations independently so one unavailable table does not hide the other.
    try:
        events_res = supabase.table("events").select("*").execute()
        events_list = (events_res.data if events_res else None) or []
        data["events_loaded"] = True
    except Exception:
        events_list = []

    try:
        regs_res = supabase.table("registrations").select("id,user_id,event_id,created_at").execute()
        registrations = (regs_res.data if regs_res else None) or []
        data["registrations_loaded"] = True
        data["live_registrations"] = registrations
    except Exception:
        registrations = []

    counts = {}
    for reg in registrations:
        counts[reg.get("event_id")] = counts.get(reg.get("event_id"), 0) + 1
    data["live_events"] = [
        normalize_event({**ev, "registration_count": counts.get(ev.get("id"), 0) if data["registrations_loaded"] else None})
        for ev in events_list
    ]
    category_totals = {}
    for event in data["live_events"]:
        category = str(event.get("category") or "").strip()
        if not category or category.casefold() == "n/a":
            continue
        bucket = category_totals.setdefault(category, {"name": category, "event_count": 0, "registrations": 0})
        bucket["event_count"] += 1
        if data["registrations_loaded"]:
            bucket["registrations"] += int(event.get("registration_count") or 0)
    max_category_registrations = max((item["registrations"] for item in category_totals.values()), default=0)
    data["category_stats"] = sorted(
        [
            {
                **item,
                "bar_percent": round(item["registrations"] / max_category_registrations * 100) if max_category_registrations else 0,
            }
            for item in category_totals.values()
        ],
        key=lambda item: (-item["registrations"], item["name"].casefold()),
    )
    data["category_registration_totals_available"] = data["registrations_loaded"]
    selected_user = valid_uuid(getattr(account, "id", None)) if account else None
    data["live_user_registrations"] = [
        reg for reg in data["live_registrations"] if selected_user and reg.get("user_id") == selected_user
    ]
    data["registered_event_ids"] = [reg.get("event_id") for reg in data["live_user_registrations"]]

    try:
        users_res = supabase.table("users").select("id,email,role").execute()
        users_list = (users_res.data if users_res else None) or []
        data["live_users"] = [
            {**user, "role": str(user.get("role") or "Unknown").title(), "name": user.get("email", "User"), "org": str(user.get("role") or "Unknown").title(), "status": "Unknown"}
            for user in users_list
        ]
        try:
            profiles_res = supabase.table("user_data").select('id,"Full Name",email').execute()
            profiles = (profiles_res.data if profiles_res else None) or []
            profiles_by_id = {profile.get("id"): profile for profile in profiles}
            for user in data["live_users"]:
                profile = profiles_by_id.get(user.get("id"), {})
                user["name"] = profile.get("Full Name") or user.get("email")
        except Exception:
            pass
        users_by_id = {user.get("id"): user for user in data["live_users"]}
        for event in data["live_events"]:
            organizer = users_by_id.get(event.get("organizer_id"), {})
            if event.get("organizer") == "N/A":
                event["organizer"] = organizer.get("name") or organizer.get("email") or "N/A"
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

        # Use stored attendance data when available; registrations remain the source of truth for registrations.
        if selected_user:
            reg_info_row = None
            try:
                reg_info_res = (
                    supabase.table("registration_info")
                    .select("id,events_registered,events_attended")
                    .eq("id", selected_user)
                    .limit(1)
                    .execute()
                )
                reg_info_row = reg_info_res.data[0] if (reg_info_res and reg_info_res.data) else None
                data["registration_info_loaded"] = True
            except Exception:
                reg_info_row = None

            stored_reg_count = len(data["live_user_registrations"]) if data["registrations_loaded"] else parse_safe_count(
                reg_info_row.get("events_registered") if reg_info_row else None,
                None,
            )
            stored_attended_count = parse_safe_count(
                reg_info_row.get("events_attended") if reg_info_row else None,
                None,
            )

            data["registration_info"] = {
                "id": selected_user,
                "events_registered": stored_reg_count,
                "events_attended": stored_attended_count,
            }
            data["events_registered_count"] = stored_reg_count
            data["events_attended_count"] = stored_attended_count

            if selected_user in users_by_id:
                data["current_user"].update(users_by_id[selected_user])
            data["current_user"]["events_registered"] = stored_reg_count
            data["current_user"]["events_attended"] = stored_attended_count

        data["organizer_events"] = [event for event in data["live_events"] if data["current_user"] and event.get("organizer_id") == data["current_user"].get("id")]
        organizer_event_ids = {event.get("id") for event in data["organizer_events"]}
        data["organizer_registrations"] = [reg for reg in data["live_registrations"] if reg.get("event_id") in organizer_event_ids]
    except Exception:
        pass

    if data.get("current_user"):
        profile_name = data["current_user"].get("name") or data["current_user"].get("email") or "User"
        initials = "".join(part[0] for part in str(profile_name).split()[:2]).upper() or "U"
        data["current_user"]["name"] = profile_name
        data["current_user"]["initials"] = initials

    g.live_template_data = data
    return data


# ---------------------------------------------------------------------------
# UI Page Routes
# ---------------------------------------------------------------------------

@app.get("/login")
def login_page():
    if authenticated_user():
        fallback = {"Organizer": "/organizer-dashboard", "Admin": "/admin-dashboard"}.get(session.get("role", "").title(), "/student-dashboard")
        return redirect(safe_next(request.args.get("next"), fallback))
    # Leave next empty when sign-in starts directly; /auth/login then picks the
    # correct dashboard after it has loaded the user's role.
    return render_template("login.html", next_url=safe_next(request.args.get("next"), ""))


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
        try:
            existing_res = (
                supabase.table("users")
                .select("id,email,role")
                .eq("id", str(user.id))
                .limit(1)
                .execute()
            )
            existing = existing_res.data[0] if (existing_res and existing_res.data) else None
        except Exception:
            existing = None
        allowed_roles = {"Student", "Organizer", "Admin"}
        stored_role = str((existing or {}).get("role") or "").title()
        metadata_role = role if role in allowed_roles else "Student"
        # Keep Admin selected during signup even if an older profile row still says Student.
        role = "Admin" if "Admin" in {stored_role, metadata_role} else (
            stored_role if stored_role in allowed_roles else metadata_role
        )
        try:
            save_profile(supabase, token, str(user.id), email, full_name, role)
        except Exception:
            if existing:
                try:
                    save_user_data_profile(supabase, str(user.id), email, full_name)
                    ensure_registration_info_row(supabase, str(user.id))
                except Exception:
                    pass
        session.clear()
        set_session_access_token(token)
        session.update(user_id=str(user.id), email=email, full_name=full_name, role=role)
        dashboard = {"Organizer": "/organizer-dashboard", "Admin": "/admin-dashboard"}.get(session.get("role", "").title(), "/student-dashboard")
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
    if not email or not full_name or role not in {"Student", "Organizer", "Admin"} or not isinstance(password, str) or len(password) < 8:
        return jsonify({"error": "Enter your name and email, choose a role, and use a password with at least 8 characters."}), 400
    supabase = get_supabase()
    if not supabase:
        return jsonify({"error": "Authentication is not configured on the server."}), 503
    try:
        result = supabase.auth.sign_up({"email": email, "password": password, "options": {"data": {"full_name": full_name, "role": role}}})
        if result.user and result.session:
            try:
                save_profile(supabase, result.session.access_token, str(result.user.id), email, full_name, role)
            except Exception:
                pass
            session.clear()
            set_session_access_token(result.session.access_token)
            session.update(user_id=str(result.user.id), email=email, full_name=full_name, role=role)
            return jsonify({"next": {"Student": "/student-dashboard", "Organizer": "/organizer-dashboard", "Admin": "/admin-dashboard"}[role]}), 201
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
    return redirect(url_for("login_page"))


@app.get("/")
@app.get("/explore")
def explore_events_page():
    return render_template("explore_events.html")


@app.get("/student-dashboard")
def student_dashboard_page():
    role = str(session.get("role") or "Student").title()
    if role == "Organizer":
        return redirect("/organizer-dashboard")
    if role == "Admin":
        return redirect("/admin-dashboard")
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
    if session.get("role", "").title() != "Organizer":
        return redirect("/student-dashboard")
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
    if session.get("role", "").title() != "Organizer":
        return redirect("/student-dashboard")

    live_data = inject_live_data()
    user_id = current_user_id()
    own_events = [
        event for event in live_data.get("live_events", [])
        if event.get("organizer_id") == user_id
    ]
    own_event_ids = {event.get("id") for event in own_events}
    requested_event_id = valid_uuid(request.args.get("event_id"))
    selected_event_id = requested_event_id if requested_event_id in own_event_ids else (
        own_events[0].get("id") if own_events else None
    )

    live_data["live_events"] = own_events
    live_data["selected_event_id"] = selected_event_id
    live_data["live_participants"] = [
        registration for registration in live_data.get("live_registrations", [])
        if registration.get("event_id") == selected_event_id
    ] if selected_event_id else []
    return render_template("participant_management.html", **live_data)


@app.get("/admin-dashboard")
def admin_dashboard_page():
    return render_template("admin_dashboard.html")


@app.get("/profile")
def profile_page():
    return render_template("profile.html")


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
        "GET /api/me/registrations", "GET /api/me/registration-info",
        "GET /api/events/<id>/registrations", "POST /api/admin/events/<id>/status",
    ]})


@app.get("/api/events")
def list_events():
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        # Public route: query with publishable key so expired session JWTs never block loading events
        response = supabase.table("events").select("*").execute()
        counts = {}
        try:
            regs_res = supabase.table("registrations").select("event_id").execute()
            for row in ((regs_res.data if regs_res else None) or []):
                counts[row.get("event_id")] = counts.get(row.get("event_id"), 0) + 1
        except Exception:
            pass
        events_data = (response.data if response else None) or []
        return jsonify([{**ev, "registration_count": counts.get(ev.get("id"), 0)} for ev in events_data])
    except Exception as error:
        return database_error(error)


@app.post("/api/events")
def create_event():
    """Create an event and attach its uploaded banner in Supabase Storage."""
    user_id = current_user_id()
    if session.get("role", "").title() != "Organizer":
        return jsonify({"error": "Only organizer accounts can create events."}), 403
    title = str(request.form.get("title", "")).strip()
    category = str(request.form.get("category", "")).strip()
    try:
        capacity = int(request.form.get("capacity", ""))
    except (TypeError, ValueError):
        capacity = 0
    try:
        start_date = date.fromisoformat(str(request.form.get("start_date", "")).strip())
        end_date = date.fromisoformat(str(request.form.get("end_date", "")).strip())
    except ValueError:
        return jsonify({"error": "Choose a valid event start date and end date."}), 400
    image = request.files.get("banner")
    if not title or not category or len(category) > 80 or capacity < 1 or image is None or not image.filename:
        return jsonify({"error": "Enter an event title and category, choose a positive capacity, and choose a banner image."}), 400
    if end_date < start_date:
        return jsonify({"error": "Event end date must be on or after the start date."}), 400
    if not user_id:
        return jsonify({"error": "Authentication required."}), 401

    allowed_types = {"image/jpeg": ".jpg", "image/png": ".png"}
    extension = allowed_types.get(image.mimetype)
    if not extension:
        return jsonify({"error": "Banner must be a JPG or PNG image."}), 400
    image_bytes = image.read()
    if len(image_bytes) > 2 * 1024 * 1024:
        return jsonify({"error": "Banner image must be 2 MB or smaller."}), 400
    bucket_name = "Event_img"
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
        event_payload = {
            "organizer_id": user_id,
            "title": title,
            "category": category,
            "start_date": f"{start_date.isoformat()}T00:00:00+00:00",
            "end_date": f"{end_date.isoformat()}T00:00:00+00:00",
            "capacity": capacity,
            "status": "Pending",
            "banner_url": banner_url,
        }
        try:
            response = supabase.table("events").insert(event_payload).execute()
        except APIError as insert_err:
            if "banner_url" in str(getattr(insert_err, "message", insert_err)):
                event_payload.pop("banner_url", None)
                response = supabase.table("events").insert(event_payload).execute()
            else:
                raise
        event = response.data[0] if (response and response.data) else None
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


@app.post("/api/admin/events/<event_id>/status")
def update_event_status(event_id):
    if str(session.get("role") or "").title() != "Admin":
        return jsonify({"error": "Admin account required."}), 403
    event_id = valid_uuid(event_id)
    if not event_id:
        return jsonify({"error": "event id must be a UUID"}), 400
    payload = request.get_json(silent=True) or {}
    status = str(payload.get("status") or "").title()
    if status not in {"Approved", "Rejected"}:
        return jsonify({"error": "Status must be Approved or Rejected."}), 400
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        bind_access_token(supabase, session_access_token())
        response = supabase.rpc(
            "admin_update_event_status",
            {"p_event_id": event_id, "p_status": status},
        ).execute()
        updated = response.data if response else None
        if isinstance(updated, list):
            updated = updated[0] if updated else None
        if not updated:
            return jsonify({"error": "Event not found. The Admin status update function returned no event."}), 404
        return jsonify(updated)
    except Exception as error:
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
        response = supabase.table("events").select("*").eq("id", event_id).limit(1).execute()
        event = response.data[0] if (response and response.data) else None
        if not event:
            return jsonify({"error": "Event not found"}), 404
        reg_count = 0
        try:
            regs = supabase.table("registrations").select("id", count="exact").eq("event_id", event_id).execute()
            reg_count = regs.count if (regs and regs.count is not None) else 0
        except Exception:
            pass
        return jsonify({**event, "registration_count": reg_count})
    except Exception as error:
        return database_error(error)


@app.post("/api/registrations")
def create_registration():
    """Register the authenticated user for an event and update registration_info count."""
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
        token = session_access_token()
        bind_access_token(supabase, token)

        # Ensure the authenticated user has public.users and public.user_data rows
        auth_user = getattr(g, "auth_user", None)
        email = getattr(auth_user, "email", None) or session.get("email") or ""
        full_name = session.get("full_name") or email or "User"
        role = session.get("role") or "Student"
        if email:
            try:
                supabase.table("users").upsert(
                    {"id": user_id, "email": email, "role": role}, on_conflict="id"
                ).execute()
                save_user_data_profile(supabase, user_id, email, full_name)
            except Exception:
                pass

        # Use .limit(1) instead of .maybe_single() to avoid NoneType AttributeError on 0 rows
        event_response = supabase.table("events").select("*").eq("id", event_id).limit(1).execute()
        event = event_response.data[0] if (event_response and event_response.data) else None
        if not event:
            return jsonify({"error": "Event not found. Check that the event exists in public.events and RLS allows SELECT."}), 404

        existing = (
            supabase.table("registrations")
            .select("id")
            .eq("user_id", user_id)
            .eq("event_id", event_id)
            .limit(1)
            .execute()
        )
        if existing and existing.data:
            return jsonify({"error": "User is already registered for this event"}), 409

        count_response = (
            supabase.table("registrations")
            .select("id", count="exact")
            .eq("event_id", event_id)
            .execute()
        )
        capacity = event.get("capacity")
        current_count = count_response.count if (count_response and count_response.count is not None) else 0
        if capacity is not None and current_count >= capacity:
            return jsonify({"error": "Event is at capacity"}), 409

        response = supabase.table("registrations").insert({"user_id": user_id, "event_id": event_id}).execute()
        registration = response.data[0] if (response and response.data) else {"user_id": user_id, "event_id": event_id}

        # Update the user's registration count in public.registration_info
        reg_info = None
        try:
            reg_info = sync_user_registration_info(supabase, user_id)
        except Exception as sync_err:
            app.logger.warning(
                "Registration saved, but updating registration_info failed (check column types are int8/integer and RLS): %s",
                sync_err,
            )

        if reg_info:
            registration = {
                **registration,
                "events_registered": reg_info.get("events_registered"),
                "events_attended": reg_info.get("events_attended"),
            }
        return jsonify(registration), 201
    except APIError as error:
        message = getattr(error, "message", str(error))
        if "duplicate" in message.lower() or "unique" in message.lower():
            return jsonify({"error": "User is already registered for this event"}), 409
        return database_error(error)
    except Exception as error:
        app.logger.exception("Unexpected error while creating event registration")
        return jsonify({"error": "Could not complete registration. Please try again.", "details": str(error)}), 500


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
        response = (
            supabase.table("registrations")
            .select("id,user_id,event_id,created_at,events(*)")
            .eq("user_id", user_id)
            .execute()
        )
        return jsonify((response.data if response else None) or [])
    except APIError as error:
        return database_error(error)


@app.get("/api/me/registration-info")
def get_user_registration_info():
    """Return the authenticated student's registration_info counts for dashboard updates."""
    user_id = valid_uuid(current_user_id())
    if not user_id:
        return jsonify({"error": "Authentication required"}), 401
    supabase = get_supabase()
    if not supabase:
        return database_unavailable()
    try:
        bind_access_token(supabase, session_access_token())
        info = sync_user_registration_info(supabase, user_id)
        return jsonify(info)
    except APIError as error:
        return database_error(error)
    except Exception as error:
        return jsonify({"error": "Could not fetch registration info", "details": str(error)}), 500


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
        event_res = supabase.table("events").select("id,organizer_id").eq("id", event_id).limit(1).execute()
        event = event_res.data[0] if (event_res and event_res.data) else None
        if not event:
            return jsonify({"error": "Event not found"}), 404
        if event.get("organizer_id") != current_user_id():
            return jsonify({"error": "You can only view attendees for your own events"}), 403
        response = (
            supabase.table("registrations")
            .select("id,user_id,event_id,created_at,users(id,email,role)")
            .eq("event_id", event_id)
            .execute()
        )
        return jsonify((response.data if response else None) or [])
    except APIError as error:
        return database_error(error)


if __name__ == "__main__":
    app.run(debug=True)
