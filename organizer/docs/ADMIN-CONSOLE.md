# Organizer Admin Console

The Admin Console is a server-rendered Flask interface for the 2.0.0 development build. It uses the existing identity database, session authentication, role assignments, approval services, and workspace-scoped permission checks.

## Start and sign in

From the `organizer/` directory, run:

```powershell
.venv\Scripts\python.exe -m flask --app manage.py run --debug
```

Open `http://127.0.0.1:5000/console/login` and sign in with the first Admin account created by `bootstrap-admin`.

## Pages

| Page | Route | Access | Capabilities |
|---|---|---|---|
| Sign in | `/console/login` | Anonymous | Session login with login-form CSRF token |
| Overview | `/console/` | Global Admin | User, approval, team, workspace, category and section counts; recent users |
| Users | `/console/users` | Global Admin | Search accounts; suspend and reactivate eligible accounts |
| Approvals | `/console/approvals` | Global Admin or assigned Editor | Admin authentication approval, or Editor Contributor authorization |
| Teams | `/console/teams` | Global Admin | Create teams; add active or Editor-pending users as members |
| Workspaces | `/console/workspaces` | Global Admin | Create shared/private workspaces with descriptions; assign scoped Editor role |
| Categories & sections | `/console/taxonomy` | Global Admin or scoped Editor | Create, rename, nest, and archive taxonomy entries |

## Approval workflow

1. A new account enters `PENDING_ADMIN_APPROVAL`. Only a global Admin can approve or reject this stage.
2. An approved Viewer becomes `ACTIVE` with the global Viewer role.
3. An approved Contributor enters `PENDING_EDITOR_APPROVAL`. Admin approval alone does not activate Contributor access.
4. An Editor can authorize one or more sections only in workspaces where that Editor has an assignment. The service verifies this again on submission.
5. For a private team workspace, the Admin must first add the Editor-pending Contributor to the workspace's owning team. The Editor approval page only offers private-workspace sections after that membership exists.
6. Successful Editor authorization activates the Contributor with workspace-scoped Contributor roles and explicit section grants.

## Taxonomy lifecycle

- Categories belong to workspaces. Sections belong to categories and may be nested.
- Editors only see and manage taxonomy in their assigned workspaces. Admins have global taxonomy authority.
- Categories and sections are archived rather than hard-deleted. Archiving a category also archives its sections; archiving a section also archives its descendants.
- Archived categories and sections remain in the database. The section-access helper denies active access to archived entries.
- When document records are introduced, deletion/archive behavior must be extended to check document references before destructive operations are offered.

## Security boundaries and current limitations

- The console shares the authenticated Flask session with the API and uses CSRF validation for authenticated POST forms.
- Role and workspace checks are enforced on the server; hiding a navigation link is not the access-control boundary.
- The final active global Admin cannot be suspended, and an Admin cannot suspend their own session account.
- This console does not yet provide MFA, login rate limiting, password reset, email verification, comprehensive audit logging, or production security headers.
- Team/workspace deletion and full rename/edit interfaces are not included in this slice.
- The UI has not been runtime-tested in the authoring environment because Flask dependencies could not be installed there. Run the test suite in the project's local virtual environment before relying on it.
