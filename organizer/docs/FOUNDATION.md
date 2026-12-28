# Organizer 2.0.0 Foundation

## Scope of this slice

This directory introduces the first application code without changing or moving the existing OffSec-Journal research archive at the repository root.

Included in the current development foundation:
- Flask application factory, centralized configuration, and extension initialization.
- PostgreSQL-oriented SQLAlchemy integration with Flask-Migrate.
- Liveness and database-readiness endpoints plus the versioned `/api/v1` API root.
- User registration, session login/logout, scrypt password hashing, and CSRF validation for authenticated state-changing endpoints.
- Database-backed Viewer, Contributor, Editor, and Admin roles and permissions.
- Two-stage account approval: Admin authentication approval, then Editor Contributor authorization with explicit section grants.
- Shared and team-private workspace, team membership, category, and section models.
- Workspace-scoped Editor roles and local CLI commands to seed RBAC and bootstrap the first Admin.
- Docker Compose development stack with PostgreSQL and pytest coverage for the foundation and identity workflows.

Not yet implemented:
- Browser dashboard and complete CRUD APIs for teams, workspaces, categories, and sections.
- Document metadata lifecycle, upload/download/preview, file storage adapters, and classification.
- Node registration or distributed ingestion.
- Rate limiting, MFA, email verification, password reset, external identity federation, and production hardening.

## Layout

```text
organizer/
├── app/
│   ├── approvals/
│   ├── auth/
│   ├── health/
│   ├── services/
│   ├── __init__.py
│   ├── extensions.py
│   ├── models.py
│   └── users.py
├── docs/
├── tests/
├── .env.example
├── .gitignore
├── Dockerfile
├── compose.yaml
├── config.py
├── manage.py
├── requirements.txt
└── wsgi.py
```

## Local setup

From this directory:

```bash
python -m venv .venv
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
# Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
```

For a quick local smoke test without PostgreSQL, the application defaults to SQLite. The readiness endpoint checks the configured database connection.

For the PostgreSQL Compose stack:

```bash
cp .env.example .env
# Edit .env and set strong, matching POSTGRES_PASSWORD, DATABASE_URL and SECRET_KEY values.
docker compose up --build -d
```

The API will be available at `http://localhost:8000/api/v1`, with liveness at `/health/live` and readiness at `/health/ready`.

## Database migrations

After applying the identity/RBAC model slice (first migration setup only):

```bash
flask --app manage.py db init
flask --app manage.py db migrate -m "initial schema"
flask --app manage.py db upgrade
```

Do not generate an empty initial migration before the first database models exist. Migration scripts must be reviewed before applying them to a persistent database.

## Security notes

- Replace all example secrets before deployment.
- Do not expose PostgreSQL directly to untrusted networks.
- Keep production secrets outside source control.
- The default SQLite fallback is for development and tests only; production must use PostgreSQL.
- These health endpoints disclose dependency status only, not credentials or exception details.
