"""Flask application factory for OffSec-Journal Organizer."""

from flask import Flask, jsonify

from app.extensions import db, migrate
from app.health.routes import health_bp
from config import Config


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    db.init_app(app)
    migrate.init_app(app, db)

    # Import models before migrations or db.create_all() inspect metadata.
    from app import models  # noqa: F401
    from app.auth.routes import auth_bp
    from app.approvals.routes import approvals_bp
    from app.users import users_bp
    from app.console import console_bp

    app.register_blueprint(health_bp, url_prefix="/health")
    app.register_blueprint(auth_bp, url_prefix="/api/v1/auth")
    app.register_blueprint(approvals_bp, url_prefix="/api/v1/approvals")
    app.register_blueprint(users_bp, url_prefix="/api/v1/users")
    app.register_blueprint(console_bp, url_prefix="/console")

    @app.get("/api/v1")
    def api_root():
        return jsonify(
            name="OffSec-Journal Organizer API",
            version="2.0.0-dev",
            status="foundation",
        ), 200

    @app.cli.command("seed-roles")
    def seed_roles_command():
        """Create or update built-in roles and permissions."""
        from app.services.identity import seed_rbac_catalog

        seed_rbac_catalog()
        print("Built-in roles and permissions are ready.")

    @app.cli.command("bootstrap-admin")
    def bootstrap_admin_command():
        """Interactively create the first global Admin account."""
        import click
        from app.services.identity import IdentityError, bootstrap_admin, seed_rbac_catalog

        seed_rbac_catalog()
        username = click.prompt("Admin username")
        email = click.prompt("Admin email")
        password = click.prompt("Admin password", hide_input=True, confirmation_prompt=True)
        try:
            user = bootstrap_admin(username, email, password)
        except IdentityError as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"Bootstrap Admin created: {user.username} ({user.id})")

    return app
