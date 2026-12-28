# Identity, Approval, and RBAC Foundation

This implementation slice adds the first identity and access-control layer to Organizer 2.x. It is an application foundation, not yet a production-ready identity platform.

## Account lifecycle

```text
Registration
    |
    v
PENDING_ADMIN_APPROVAL
    | Admin rejects                 | Admin approves Viewer
    v                               v
REJECTED                          ACTIVE + global Viewer role

For Contributor requests:
PENDING_ADMIN_APPROVAL
    | Admin approves
    v
PENDING_EDITOR_APPROVAL
    | Editor rejects                | Editor assigns one or more sections and approves
    v                                v
REJECTED                           ACTIVE + workspace-scoped Contributor roles
```

`UserApproval` records each decision, its stage, reviewer, decision, remarks, and timestamp. A rejected or pending account cannot log in. Reviewers cannot approve their own account.

## Role boundaries

| Role | Scope | Intended authority |
|---|---|---|
| Viewer | Global for shared repository | Read, preview, download shared content |
| Contributor | Assigned workspace + explicit section grants | Viewer capabilities and scoped upload / own-submission management |
| Editor | Assigned workspace | Review content, manage taxonomy in scope, authorize Contributors in scope |
| Admin | Global | Account administration, first-stage authentication approval, teams, workspaces, storage and node administration |

The Admin role deliberately does **not** include `user.authorize_contributor`. The Editor role deliberately does **not** include `user.approve_authentication`. An Admin may grant a separate, workspace-scoped Editor assignment to an active user; this does not make that user an Admin.

Role definitions are stored in the database, while `seed_rbac_catalog()` creates or reconciles the built-in roles and permission catalogue.

## Workspace and taxonomy model

- `SHARED` workspaces have no owning team.
- `TEAM_PRIVATE` workspaces must belong to a team.
- Users must be members of the owning team before joining a private workspace or receiving a workspace-scoped role there.
- Categories belong to workspaces.
- Sections belong to categories and can form a parent/child hierarchy.
- Contributor section grants record the exact sections an Editor authorized.

The repository/document APIs must check both role scope and section grants when they are introduced. Hiding a UI control is never a substitute for backend authorization.

## First-time setup

Run from the `organizer/` directory after dependencies are installed and the database is available:

```powershell
# Create or reconcile built-in roles and permissions
python -m flask --app manage.py seed-roles

# Interactively create the first global Admin account
python -m flask --app manage.py bootstrap-admin
```

The bootstrap command is intentionally local and interactive. It refuses to create a second global Admin. It should be run by the operator on the trusted central server, not exposed as a public HTTP endpoint.

## API endpoints in this slice

Base path: `/api/v1`

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/auth/register` | Request Viewer or Contributor access |
| POST | `/auth/login` | Create an authenticated server-side Flask session cookie |
| GET | `/auth/me` | Return the current account and role assignments |
| GET | `/auth/csrf` | Return the session CSRF token |
| POST | `/auth/logout` | End the current session; requires `X-CSRF-Token` |
| GET | `/approvals/pending` | List pending approvals for an Admin or Editor |
| POST | `/approvals/<user_id>/admin-decision` | Admin authentication decision; requires CSRF token |
| POST | `/approvals/<user_id>/editor-decision` | Editor authorization with section assignment; requires CSRF token |
| POST | `/users/<user_id>/workspace-roles` | Admin grants a workspace-scoped Editor role; requires CSRF token |

Registration accepts only `viewer` or `contributor`. Admin accounts are bootstrapped locally. Editor access must be separately assigned by a global Admin to an active account and a workspace.

### Registration example

```json
{
  "username": "analyst01",
  "email": "analyst01@example.test",
  "password": "use-a-long-unique-passphrase",
  "requested_access": "contributor"
}
```

### Admin approval example

After login, include the returned CSRF token in `X-CSRF-Token`:

```json
{
  "approve": true,
  "remarks": "Account identity reviewed"
}
```

### Editor authorization example

After Admin approval, the Editor assigns one or more section UUIDs as part of the second-stage approval:

```json
{
  "approve": true,
  "section_ids": ["00000000-0000-0000-0000-000000000000"],
  "remarks": "Access limited to the assigned lab sections"
}
```

The UUID above is illustrative; use actual section IDs from the database. For rejection, include a `workspace_id` so the API can verify that the Editor is assigned to the relevant workspace.

## Security notes and current limitations

- Passwords are stored using Werkzeug's scrypt password hash, never in plaintext.
- Session cookies are HttpOnly and SameSite=Lax. Set `SESSION_COOKIE_SECURE=1` when serving over HTTPS.
- Authenticated state-changing endpoints require a session CSRF token in `X-CSRF-Token`.
- Password length is limited to 12-128 characters for normal registration and 14-128 for bootstrap Admin creation.
- There is not yet rate limiting, MFA, email verification, password reset, external identity federation, or account recovery.
- Team/workspace/category/section database models and service functions exist; dedicated CRUD API endpoints and the browser management UI are not part of this slice yet.
- Fine-grained authorization checks for document list, preview, download, update, and delete must be applied to those endpoints when the document manager is implemented.
- The database migration must be generated after these models are added, and reviewed before applying to a persistent database.
