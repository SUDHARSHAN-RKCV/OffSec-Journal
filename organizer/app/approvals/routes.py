"""Two-stage registration approval endpoints."""

import uuid

from flask import Blueprint, g, jsonify, request
from sqlalchemy import select

from app.auth.decorators import require_auth, require_csrf
from app.extensions import db
from app.models import User
from app.services.identity import (
    IdentityError,
    InvalidTransition,
    NotFoundError,
    PermissionDenied,
    ValidationError,
    has_role,
    decide_admin_authentication,
    decide_editor_authorization,
)


approvals_bp = Blueprint("approvals", __name__)


def _service_error(exc):
    if isinstance(exc, ValidationError):
        status_code = 400
    elif isinstance(exc, NotFoundError):
        status_code = 404
    elif isinstance(exc, InvalidTransition):
        status_code = 409
    elif isinstance(exc, PermissionDenied):
        status_code = 403
    else:
        status_code = 400
    return jsonify(error="approval_rejected", message=str(exc)), status_code


def _parse_user_id(raw_id):
    try:
        return uuid.UUID(str(raw_id))
    except (ValueError, TypeError, AttributeError):
        return None


@approvals_bp.get("/pending")
@require_auth
def pending_approvals():
    user = g.current_user
    if has_role(user, "admin"):
        pending = db.session.scalars(
            select(User).where(User.status == "PENDING_ADMIN_APPROVAL").order_by(User.created_at)
        ).all()
        stage = "ADMIN_AUTHENTICATION"
    elif any(assignment.role.name == "editor" for assignment in user.roles):
        pending = db.session.scalars(
            select(User).where(User.status == "PENDING_EDITOR_APPROVAL").order_by(User.created_at)
        ).all()
        stage = "EDITOR_AUTHORIZATION"
    else:
        return jsonify(error="forbidden"), 403

    return jsonify(
        stage=stage,
        users=[
            {
                "id": str(item.id),
                "username": item.username,
                "email": item.email,
                "requested_access": item.requested_access,
                "status": item.status,
                "created_at": item.created_at.isoformat(),
            }
            for item in pending
        ],
    ), 200


@approvals_bp.post("/<user_id>/admin-decision")
@require_auth
@require_csrf
def admin_decision(user_id):
    parsed_id = _parse_user_id(user_id)
    if parsed_id is None:
        return jsonify(error="invalid_user_id"), 400
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    if not isinstance(payload.get("approve"), bool):
        return jsonify(error="approve_must_be_boolean"), 400
    try:
        subject = decide_admin_authentication(
            parsed_id,
            g.current_user,
            payload["approve"],
            payload.get("remarks", ""),
        )
    except IdentityError as exc:
        return _service_error(exc)
    return jsonify(user_id=str(subject.id), status=subject.status), 200


@approvals_bp.post("/<user_id>/editor-decision")
@require_auth
@require_csrf
def editor_decision(user_id):
    parsed_id = _parse_user_id(user_id)
    if parsed_id is None:
        return jsonify(error="invalid_user_id"), 400
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    if not isinstance(payload.get("approve"), bool):
        return jsonify(error="approve_must_be_boolean"), 400
    section_ids = payload.get("section_ids", [])
    if not isinstance(section_ids, list):
        return jsonify(error="section_ids_must_be_a_list"), 400
    try:
        subject = decide_editor_authorization(
            parsed_id,
            g.current_user,
            payload["approve"],
            section_ids=section_ids,
            remarks=payload.get("remarks", ""),
            workspace_id=payload.get("workspace_id"),
        )
    except IdentityError as exc:
        return _service_error(exc)
    return jsonify(user_id=str(subject.id), status=subject.status), 200
