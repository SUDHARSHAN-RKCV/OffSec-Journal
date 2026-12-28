"""Administrative user-role assignment endpoints."""

import uuid

from flask import Blueprint, g, jsonify, request

from app.auth.decorators import require_auth, require_csrf
from app.services.identity import (
    IdentityError,
    InvalidTransition,
    NotFoundError,
    PermissionDenied,
    ValidationError,
    grant_workspace_role_by_admin,
)

users_bp = Blueprint("users", __name__)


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
    return jsonify(error="role_assignment_rejected", message=str(exc)), status_code


@users_bp.post("/<user_id>/workspace-roles")
@require_auth
@require_csrf
def assign_workspace_role(user_id):
    try:
        parsed_user_id = uuid.UUID(str(user_id))
    except (ValueError, TypeError, AttributeError):
        return jsonify(error="invalid_user_id"), 400

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        payload = {}
    try:
        workspace_id = uuid.UUID(str(payload.get("workspace_id", "")))
    except (ValueError, TypeError, AttributeError):
        return jsonify(error="invalid_workspace_id"), 400

    try:
        assignment = grant_workspace_role_by_admin(
            parsed_user_id,
            payload.get("role"),
            workspace_id,
            g.current_user,
        )
    except IdentityError as exc:
        return _service_error(exc)

    return jsonify(
        user_id=str(assignment.user_id),
        role=assignment.role.name,
        scope_type=assignment.scope_type,
        scope_id=str(assignment.scope_id),
    ), 201
