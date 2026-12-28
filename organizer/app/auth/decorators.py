"""Session authentication and CSRF guards for the JSON API."""

from functools import wraps
import secrets
import uuid

from flask import g, jsonify, request, session

from app.extensions import db
from app.models import User


def require_auth(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        raw_user_id = session.get("user_id")
        try:
            user_id = uuid.UUID(str(raw_user_id)) if raw_user_id else None
            user = db.session.get(User, user_id) if user_id else None
        except (ValueError, TypeError, AttributeError):
            user = None
        if user is None or user.status != "ACTIVE":
            session.clear()
            return jsonify(error="authentication_required"), 401
        g.current_user = user
        return view(*args, **kwargs)

    return wrapped


def require_csrf(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        expected = session.get("csrf_token")
        supplied = request.headers.get("X-CSRF-Token", "")
        if not expected or not supplied or not secrets.compare_digest(expected, supplied):
            return jsonify(error="csrf_validation_failed"), 403
        return view(*args, **kwargs)

    return wrapped
