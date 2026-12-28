"""Liveness and readiness endpoints for the application."""

from flask import Blueprint, jsonify
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.extensions import db

health_bp = Blueprint("health", __name__)


@health_bp.get("/live")
def live():
    """Report that the Flask process is responding."""
    return jsonify(status="ok", check="liveness"), 200


@health_bp.get("/ready")
def ready():
    """Report readiness only when the configured database is reachable."""
    try:
        db.session.execute(text("SELECT 1"))
        db.session.rollback()
    except SQLAlchemyError:
        db.session.rollback()
        return jsonify(status="unavailable", check="readiness"), 503

    return jsonify(status="ok", check="readiness", dependencies={"database": "ok"}), 200
