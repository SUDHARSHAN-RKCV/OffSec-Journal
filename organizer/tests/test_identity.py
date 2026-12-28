from sqlalchemy import select

from app.extensions import db
from app.models import (
    Category,
    ContributorSectionGrant,
    Role,
    Section,
    Team,
    TeamMember,
    User,
    UserApproval,
    Workspace,
    WorkspaceMember,
)
from app.services.identity import (
    InvalidTransition,
    PermissionDenied,
    ValidationError,
    add_team_member,
    bootstrap_admin,
    create_team,
    create_workspace,
    decide_admin_authentication,
    decide_editor_authorization,
    grant_workspace_role_by_admin,
    has_permission,
    has_role,
    register_user,
    seed_rbac_catalog,
    user_has_section_access,
)


def setup_catalog():
    seed_rbac_catalog()


def make_admin():
    setup_catalog()
    return bootstrap_admin("root-admin", "root@example.test", "a-very-long-admin-password")


def make_section(workspace, name="Web Application"):
    category = Category(workspace=workspace, name="Security", slug=f"security-{name.lower().replace(' ', '-')}")
    section = Section(category=category, name=name, slug=name.lower().replace(" ", "-"))
    db.session.add_all([category, section])
    db.session.commit()
    return section


def test_rbac_catalog_is_idempotent(app):
    setup_catalog()
    first_count = db.session.scalar(select(db.func.count(Role.id)))
    setup_catalog()
    second_count = db.session.scalar(select(db.func.count(Role.id)))

    assert first_count == 4
    assert second_count == first_count


def test_viewer_requires_admin_approval_before_access(app):
    admin = make_admin()
    viewer = register_user("blue-team", "viewer@example.test", "viewer-password-123", "viewer")

    assert viewer.status == "PENDING_ADMIN_APPROVAL"
    assert not has_role(viewer, "viewer")

    decide_admin_authentication(viewer.id, admin, True, "Identity checked")

    assert viewer.status == "ACTIVE"
    assert has_role(viewer, "viewer")
    assert has_permission(viewer, "repository.read")
    decision = db.session.scalar(select(UserApproval).where(UserApproval.subject_user_id == viewer.id))
    assert decision.stage == "ADMIN_AUTHENTICATION"
    assert decision.decision == "APPROVED"


def test_contributor_requires_both_approval_stages_and_section_grant(app):
    admin = make_admin()
    contributor = register_user("new-contributor", "contributor@example.test", "contributor-pass-123", "contributor")

    decide_admin_authentication(contributor.id, admin, True)
    assert contributor.status == "PENDING_EDITOR_APPROVAL"
    assert not has_role(contributor, "contributor")

    workspace = create_workspace("Shared Repository", "shared-repository", "SHARED")
    section = make_section(workspace)
    editor = register_user("workspace-editor", "editor@example.test", "editor-password-123", "viewer")
    decide_admin_authentication(editor.id, admin, True)
    grant_workspace_role_by_admin(editor.id, "editor", workspace.id, admin)

    decide_editor_authorization(contributor.id, editor, True, [section.id], "Scope limited to web app labs")

    assert contributor.status == "ACTIVE"
    assert has_role(contributor, "contributor", workspace.id)
    assert has_permission(contributor, "document.upload", workspace.id)
    assert not has_permission(contributor, "document.upload")
    assert user_has_section_access(contributor, section.id)
    assert db.session.scalar(
        select(db.func.count(ContributorSectionGrant.id)).where(
            ContributorSectionGrant.user_id == contributor.id,
            ContributorSectionGrant.section_id == section.id,
        )
    ) == 1
    assert db.session.scalar(
        select(db.func.count(UserApproval.id)).where(UserApproval.subject_user_id == contributor.id)
    ) == 2


def test_editor_cannot_approve_admin_authentication(app):
    admin = make_admin()
    workspace = create_workspace("Shared Repository", "shared", "SHARED")
    editor_user = register_user("editor-user", "editor-user@example.test", "editor-password-123", "viewer")
    decide_admin_authentication(editor_user.id, admin, True)
    grant_workspace_role_by_admin(editor_user.id, "editor", workspace.id, admin)
    pending = register_user("pending-user", "pending@example.test", "pending-password-123", "viewer")

    try:
        decide_admin_authentication(pending.id, editor_user, True)
        assert False, "Editor must not approve the Admin authentication stage"
    except PermissionDenied:
        pass


def test_admin_cannot_skip_editor_stage_for_contributor(app):
    admin = make_admin()
    contributor = register_user("pending-contrib", "pending-contrib@example.test", "contributor-pass-123", "contributor")
    decide_admin_authentication(contributor.id, admin, True)

    try:
        decide_editor_authorization(contributor.id, admin, True, [])
        assert False, "Admin cannot replace the Editor authorization stage"
    except PermissionDenied:
        pass


def test_editor_is_limited_to_assigned_workspace(app):
    admin = make_admin()
    workspace_one = create_workspace("Workspace One", "workspace-one", "SHARED")
    workspace_two = create_workspace("Workspace Two", "workspace-two", "SHARED")
    section_one = make_section(workspace_one, "Network Pentesting")
    section_two = make_section(workspace_two, "DFIR")

    editor = register_user("editor-scope", "editor-scope@example.test", "editor-password-123", "viewer")
    decide_admin_authentication(editor.id, admin, True)
    grant_workspace_role_by_admin(editor.id, "editor", workspace_one.id, admin)
    contributor = register_user("scope-contrib", "scope-contrib@example.test", "contributor-pass-123", "contributor")
    decide_admin_authentication(contributor.id, admin, True)

    try:
        decide_editor_authorization(contributor.id, editor, True, [section_one.id, section_two.id])
        assert False, "Editor must not assign sections outside their workspace"
    except PermissionDenied:
        db.session.rollback()

    assert contributor.status == "PENDING_EDITOR_APPROVAL"
    assert not user_has_section_access(contributor, section_one.id)


def test_private_workspace_requires_team_membership(app):
    admin = make_admin()
    team = create_team("Blue Team", "blue-team")
    private_workspace = create_workspace("Blue Team Workspace", "blue-team-private", "TEAM_PRIVATE", team.id)
    private_section = make_section(private_workspace, "Threat Hunting")
    user = register_user("team-user", "team-user@example.test", "team-user-password-123", "viewer")
    decide_admin_authentication(user.id, admin, True)
    assert not user_has_section_access(user, private_section.id)

    try:
        grant_workspace_role_by_admin(user.id, "editor", private_workspace.id, admin)
        assert False, "A user must join the owning team first"
    except PermissionDenied:
        db.session.rollback()

    add_team_member(team.id, user.id, admin)
    assert not user_has_section_access(user, private_section.id)
    grant_workspace_role_by_admin(user.id, "editor", private_workspace.id, admin)
    assert db.session.scalar(
        select(WorkspaceMember.id).where(
            WorkspaceMember.workspace_id == private_workspace.id,
            WorkspaceMember.user_id == user.id,
        )
    ) is not None
    assert user_has_section_access(user, private_section.id)


def test_registered_pending_user_cannot_login(client):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "username": "waiting-user",
            "email": "waiting@example.test",
            "password": "waiting-password-123",
            "requested_access": "viewer",
        },
    )
    assert response.status_code == 201

    login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "waiting-user", "password": "waiting-password-123"},
    )
    assert login.status_code == 403
    assert login.get_json()["error"] == "account_not_active"


def test_login_returns_csrf_token_for_active_admin(client, app):
    with app.app_context():
        make_admin()

    login = client.post(
        "/api/v1/auth/login",
        json={"username_or_email": "root-admin", "password": "a-very-long-admin-password"},
    )
    assert login.status_code == 200
    csrf = login.get_json()["csrf_token"]

    me = client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert any(item["role"] == "admin" for item in me.get_json()["roles"])

    logout = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert logout.status_code == 200
    assert client.get("/api/v1/auth/me").status_code == 401


def test_admin_does_not_implicitly_receive_editor_authorization_permission(app):
    admin = make_admin()
    assert has_role(admin, "admin")
    assert not has_role(admin, "editor")
    assert not has_permission(admin, "user.authorize_contributor")
    assert has_permission(admin, "user.approve_authentication")


def test_editor_can_reject_only_within_assigned_workspace(app):
    admin = make_admin()
    workspace = create_workspace("Review Workspace", "review-workspace", "SHARED")
    editor = register_user("reject-editor", "reject-editor@example.test", "editor-password-123", "viewer")
    decide_admin_authentication(editor.id, admin, True)
    grant_workspace_role_by_admin(editor.id, "editor", workspace.id, admin)
    contributor = register_user("reject-target", "reject-target@example.test", "contributor-pass-123", "contributor")
    decide_admin_authentication(contributor.id, admin, True)

    try:
        decide_editor_authorization(contributor.id, editor, False)
        assert False, "A workspace must be supplied for a scoped rejection"
    except ValidationError:
        db.session.rollback()

    decide_editor_authorization(contributor.id, editor, False, workspace_id=workspace.id, remarks="Request declined")
    assert contributor.status == "REJECTED"


def test_private_workspace_contributor_requires_team_membership_before_editor_approval(app):
    admin = make_admin()
    team = create_team("Incident Response", "incident-response")
    workspace = create_workspace("IR Workspace", "ir-workspace", "TEAM_PRIVATE", team.id)
    section = make_section(workspace, "IR Reports")
    editor = register_user("ir-editor", "ir-editor@example.test", "editor-password-123", "viewer")
    decide_admin_authentication(editor.id, admin, True)
    add_team_member(team.id, editor.id, admin)
    grant_workspace_role_by_admin(editor.id, "editor", workspace.id, admin)
    contributor = register_user("ir-contributor", "ir-contributor@example.test", "contributor-pass-123", "contributor")
    decide_admin_authentication(contributor.id, admin, True)

    try:
        decide_editor_authorization(contributor.id, editor, True, [section.id])
        assert False, "Private workspace Contributor must first be added to the owning team"
    except PermissionDenied:
        db.session.rollback()

    add_team_member(team.id, contributor.id, admin)
    decide_editor_authorization(contributor.id, editor, True, [section.id])
    assert user_has_section_access(contributor, section.id)


def test_archived_section_is_not_available_through_access_helper(app):
    admin = make_admin()
    workspace = create_workspace("Archive Workspace", "archive-workspace", "SHARED")
    section = make_section(workspace, "Archived Section")
    viewer = register_user("archive-viewer", "archive-viewer@example.test", "archive-viewer-password", "viewer")
    decide_admin_authentication(viewer.id, admin, True)

    assert user_has_section_access(viewer, section.id)
    section.status = "ARCHIVED"
    db.session.commit()
    assert not user_has_section_access(viewer, section.id)
