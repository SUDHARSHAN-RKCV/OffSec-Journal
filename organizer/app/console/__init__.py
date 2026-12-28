"""Browser-based administration and workspace console."""

from flask import Blueprint

console_bp = Blueprint(
    "console",
    __name__,
    template_folder="templates",
    static_folder="../static",
    static_url_path="/console-static",
)

from app.console import routes  # noqa: E402,F401
