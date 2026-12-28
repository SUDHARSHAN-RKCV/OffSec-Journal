"""Registration and session authentication endpoints."""

import secrets

from flask import Blueprint, g, jsonify, request, session
from sqlalchemy import select
from werkzeug.security import check_password_hash

from app.auth.decorators import require_auth, require_csrf
from app.extensions import db
from app.models import User
from app.services.identity import ValidationError, register_user


auth_bp = Blueprint("auth", __name__)


@auth_bp.post("/register")
def register():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    try:
        user = register_user(
            username=payload.get("username"),
            email=payload.get("email"),
            password=payload.get("password"),
            requested_access=payload.get("requested_access", "viewer"),
        )
    except ValidationError as exc:
        return jsonify(error="registration_invalid", message=str(exc)), 400
    return jsonify(
        user={"id": str(user.id), "username": user.username, "status": user.status},
        message="Registration submitted. Admin authentication approval is required before access.",
    ), 201


@auth_bp.post("/login")
def login():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    identifier = payload.get("username_or_email") or ""
    if not isinstance(identifier, str):
        identifier = ""
    identifier = identifier.strip().lower()
    password = payload.get("password") or ""
    if not isinstance(password, str) or not identifier or not password:
        return jsonify(error="invalid_credentials"), 400

    user = db.session.scalar(
        select(User).where((User.username == identifier) | (User.email == identifier))
    )
    if user is None or not check_password_hash(user.password_hash, password):
        return jsonify(error="invalid_credentials"), 401
    if user.status != "ACTIVE" or not user.roles:
        return jsonify(error="account_not_active", status=user.status), 403

    session.clear()
    session["user_id"] = str(user.id)
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    from datetime import datetime, timezone
    user.last_login_at = datetime.now(timezone.utc)
    db.session.commit()
    return jsonify(
        message="Login successful.",
        csrf_token=session["csrf_token"],
        user={"id": str(user.id), "username": user.username},
    ), 200


@auth_bp.get("/me")
@require_auth
def me():
    assignments = [
        {
            "role": item.role.name,
            "scope_type": item.scope_type,
            "scope_id": str(item.scope_id) if item.scope_id else None,
        }
        for item in g.current_user.roles
    ]
    return jsonify(
        id=str(g.current_user.id),
        username=g.current_user.username,
        email=g.current_user.email,
        status=g.current_user.status,
        roles=assignments,
    ), 200


@auth_bp.get("/csrf")
@require_auth
def csrf_token():
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)
    return jsonify(csrf_token=session["csrf_token"]), 200


@auth_bp.post("/logout")
@require_auth
@require_csrf
def logout():
    session.clear()
    return jsonify(message="Logged out."), 200
