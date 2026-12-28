# OffSec-Journal Organizer

The Organizer is the application component being developed alongside the existing OffSec-Journal research archive. Existing research folders remain at the repository root; application code lives in this `organizer/` directory.

## Current development status

**Version:** `2.0.0-dev`

Implemented in the current development slice:
- Flask application factory and versioned JSON API.
- PostgreSQL-ready SQLAlchemy models and Flask-Migrate integration.
- Health and readiness endpoints.
- User registration and session-based login/logout.
- Scrypt password hashing and CSRF validation for authenticated state-changing endpoints.
- Database-backed Viewer, Contributor, Editor, and Admin roles and permission catalogue.
- Two-stage approval workflow: Admin authentication approval, followed by Editor Contributor authorization.
- Shared and team-private workspace, team membership, category, and section models.
- Workspace-scoped Editor roles and explicit Contributor section grants.
- Local CLI commands to seed RBAC and bootstrap the first Admin.
- Browser-based console at `/console` for global Admins and workspace Editors.
- Admin overview, user search and account suspension/reactivation controls.
- Separate Admin authentication and Editor Contributor-authorization queues.
- Team creation and membership management, including adding Editor-pending Contributors to teams before private-workspace approval.
- Shared and team-private workspace creation, plus explicit workspace-scoped Editor assignment.
- Dynamic category and section creation, renaming, hierarchical nesting, and archival within authorized workspaces.
- CSRF-protected console forms and backend permission enforcement; archived taxonomy remains in the database and is excluded from active section access checks.

Not yet implemented: document manager, storage adapters, document processing, distributed node agent, rate limiting, MFA, external identity federation, public self-service registration UI, and production deployment hardening. Team/workspace editing and deletion workflows are also not yet exposed in the console.

## Setup

See [`docs/FOUNDATION.md`](docs/FOUNDATION.md) for application setup and Docker Compose. See [`docs/IDENTITY-RBAC.md`](docs/IDENTITY-RBAC.md) for database migration, first Admin bootstrap, approval workflow, and API usage.

## Browser console

Open `http://127.0.0.1:5000/console/login` after starting the Flask development server. Sign in using the bootstrapped global Admin account. A workspace-scoped Editor can sign in and access only the approval and taxonomy areas permitted by their assignments.

The console uses the same server-side session as the JSON API. State-changing forms require a CSRF token. The UI is an administrative interface for the current development build and is not yet hardened for public exposure.

See [`docs/ADMIN-CONSOLE.md`](docs/ADMIN-CONSOLE.md) for the page map and setup checks.

## Main API routes

- `GET /api/v1`
- `GET /health/live`
- `GET /health/ready`
- `/api/v1/auth/*`
- `/api/v1/approvals/*`
- `/api/v1/users/*`

## Security status

This is a development foundation, not yet a production-ready deployment. Before exposing it outside a trusted development network, use HTTPS, set a strong `SECRET_KEY`, set `SESSION_COOKIE_SECURE=1`, configure database backups, and complete the remaining security hardening described in the identity/RBAC documentation.
