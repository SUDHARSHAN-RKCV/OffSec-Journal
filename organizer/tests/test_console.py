import re

import pytest
from sqlalchemy import select

from app.extensions import db
from app.models import Category, Role, Section, Team, User, Workspace
from app.services.identity import (
    add_team_member,
    bootstrap_admin,
    create_workspace,
    decide_admin_authentication,
    grant_workspace_role_by_admin,
    register_user,
    seed_rbac_catalog,
)


def _bootstrap_admin(app):
    with app.app_context():
        seed_rbac_catalog()
        return bootstrap_admin("console-admin", "console-admin@example.test", "a-long-console-admin-password")


def _login_console(client, username="console-admin", password="a-long-console-admin-password"):
    response = client.get("/console/login")
    assert response.status_code == 200
    match = re.search(rb'name="login_csrf_token" value="([^"]+)"', response.data)
    assert match, "login CSRF token missing from form"
    response = client.post(
        "/console/login",
        data={
            "login_csrf_token": match.group(1).decode(),
            "username_or_email": username,
            "password": password,
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    with client.session_transaction() as flask_session:
        return flask_session["csrf_token"]


def test_console_requires_authentication(client):
    response = client.get("/console/")
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/console/login")


def test_admin_can_login_and_view_dashboard(client, app):
    _bootstrap_admin(app)
    _login_console(client)
    response = client.get("/console/")
    assert response.status_code == 200
    assert b"Platform overview" in response.data
    assert b"User management" in response.data


def test_console_login_rejects_pending_account(client):
    with client.application.app_context():
        seed_rbac_catalog()
        register_user("waiting-console", "waiting-console@example.test", "waiting-console-password", "viewer")
    response = client.get("/console/login")
    token = re.search(rb'name="login_csrf_token" value="([^"]+)"', response.data).group(1).decode()
    rejected = client.post(
        "/console/login",
        data={
            "login_csrf_token": token,
            "username_or_email": "waiting-console",
            "password": "waiting-console-password",
        },
    )
    assert rejected.status_code == 403
    assert b"not active" in rejected.data


def test_console_write_routes_require_csrf(client, app):
    _bootstrap_admin(app)
    _login_console(client)
    response = client.post("/console/teams", data={"action": "create", "name": "Blue Team", "slug": "blue-team"})
    assert response.status_code == 403
    with app.app_context():
        assert db.session.scalar(select(Team.id)) is None


def test_admin_can_create_team_and_workspace_from_console(client, app):
    _bootstrap_admin(app)
    csrf = _login_console(client)
    response = client.post(
        "/console/teams",
        data={"csrf_token": csrf, "action": "create", "name": "Blue Team", "slug": "blue-team"},
        follow_redirects=True,
    )
    assert response.status_code == 200
    with app.app_context():
        team = db.session.scalar(select(Team).where(Team.slug == "blue-team"))
        assert team is not None
        team_id = str(team.id)
    response = client.post(
        "/console/workspaces",
        data={
            "csrf_token": csrf,
            "action": "create",
            "name": "Blue Team Workspace",
            "slug": "blue-team-workspace",
            "kind": "TEAM_PRIVATE",
            "team_id": team_id,
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    with app.app_context():
        workspace = db.session.scalar(select(Workspace).where(Workspace.slug == "blue-team-workspace"))
        assert workspace is not None
        assert workspace.kind == "TEAM_PRIVATE"



def test_workspace_description_is_saved_and_shown_in_console(client, app):
    _bootstrap_admin(app)
    csrf = _login_console(client)

    form_page = client.get("/console/workspaces")
    assert form_page.status_code == 200
    assert b'name="description"' in form_page.data

    response = client.post(
        "/console/workspaces",
        data={
            "csrf_token": csrf,
            "action": "create",
            "name": "SOC Analyst Workspace",
            "slug": "soc-analyst-workspace",
            "description": "Defensive security operations, investigations and threat hunting.",
            "kind": "TEAM_PRIVATE",
            "team_id": str(_create_team_id(app)),
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    assert b"Defensive security operations, investigations and threat hunting." in response.data

    with app.app_context():
        workspace = db.session.scalar(
            select(Workspace).where(Workspace.slug == "soc-analyst-workspace")
        )
        assert workspace is not None
        assert workspace.description == "Defensive security operations, investigations and threat hunting."


def _create_team_id(app):
    with app.app_context():
        from app.services.identity import create_team
        team = create_team("SOC Analyst", "soc-analyst", "Defensive team")
        return str(team.id)

def test_admin_can_create_and_archive_taxonomy_without_deleting(client, app):
    _bootstrap_admin(app)
    csrf = _login_console(client)
    with app.app_context():
        workspace = create_workspace("Shared Repo", "shared-repo", "SHARED")
        workspace_id = str(workspace.id)

    response = client.post(
        "/console/taxonomy",
        data={
            "csrf_token": csrf,
            "action": "create_category",
            "workspace_id": workspace_id,
            "name": "Labs",
            "slug": "labs",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    with app.app_context():
        category = db.session.scalar(select(Category).where(Category.slug == "labs"))
        assert category is not None
        category_id = str(category.id)

    response = client.post(
        "/console/taxonomy",
        data={
            "csrf_token": csrf,
            "action": "create_section",
            "category_id": category_id,
            "name": "TryHackMe",
            "slug": "tryhackme",
        },
        follow_redirects=True,
    )
    assert response.status_code == 200
    with app.app_context():
        section = db.session.scalar(select(Section).where(Section.slug == "tryhackme"))
        assert section is not None
        section_id = str(section.id)

    response = client.post(
        "/console/taxonomy",
        data={"csrf_token": csrf, "action": "archive_category", "category_id": category_id},
        follow_redirects=True,
    )
    assert response.status_code == 200
    with app.app_context():
        category = db.session.get(Category, __import__("uuid").UUID(category_id))
        section = db.session.get(Section, __import__("uuid").UUID(section_id))
        assert category.status == "ARCHIVED"
        assert section.status == "ARCHIVED"


def test_editor_can_view_approval_and_manage_only_assigned_taxonomy(client, app):
    with app.app_context():
        seed_rbac_catalog()
        admin = bootstrap_admin("console-admin", "console-admin@example.test", "a-long-console-admin-password")
        assigned_workspace = create_workspace("Assigned", "assigned-workspace", "SHARED")
        other_workspace = create_workspace("Other", "other-workspace", "SHARED")
        editor = register_user("console-editor", "console-editor@example.test", "a-long-editor-password", "viewer")
        decide_admin_authentication(editor.id, admin, True)
        grant_workspace_role_by_admin(editor.id, "editor", assigned_workspace.id, admin)
        user_id = editor.id
        assigned_id = str(assigned_workspace.id)
        other_id = str(other_workspace.id)

    _login_console(client, "console-editor", "a-long-editor-password")
    assert client.get("/console/approvals").status_code == 200
    assert client.get("/console/teams").status_code == 403
    assert client.get("/console/workspaces").status_code == 403

    csrf = None
    with client.session_transaction() as flask_session:
        csrf = flask_session["csrf_token"]
    allowed = client.post(
        "/console/taxonomy",
        data={"csrf_token": csrf, "action": "create_category", "workspace_id": assigned_id, "name": "Owned", "slug": "owned"},
        follow_redirects=True,
    )
    assert allowed.status_code == 200
    denied = client.post(
        "/console/taxonomy",
        data={"csrf_token": csrf, "action": "create_category", "workspace_id": other_id, "name": "Nope", "slug": "nope"},
    )
    assert denied.status_code == 403
    with app.app_context():
        assert db.session.scalar(select(Category).where(Category.slug == "owned")) is not None
        assert db.session.scalar(select(Category).where(Category.slug == "nope")) is None


def test_last_global_admin_cannot_be_suspended(client, app):
    _bootstrap_admin(app)
    csrf = _login_console(client)
    with app.app_context():
        admin = db.session.scalar(select(User).where(User.username == "console-admin"))
        admin_id = str(admin.id)
    # Current Admin cannot suspend their own account, even if another route bypassed the UI.
    response = client.post(
        f"/console/users/{admin_id}/status",
        data={"csrf_token": csrf, "action": "suspend"},
    )
    assert response.status_code == 302
    with app.app_context():
        admin = db.session.scalar(select(User).where(User.username == "console-admin"))
        assert admin.status == "ACTIVE"


def test_logout_requires_csrf_and_clears_console_session(client, app):
    _bootstrap_admin(app)
    csrf = _login_console(client)
    assert client.get("/console/").status_code == 200
    assert client.post("/console/logout").status_code == 403
    response = client.post("/console/logout", data={"csrf_token": csrf}, follow_redirects=True)
    assert response.status_code == 200
    assert b"Sign in to the console" in response.data


def test_private_workspace_editor_does_not_see_contributor_until_team_member(client, app):
    with app.app_context():
        seed_rbac_catalog()
        admin = bootstrap_admin("console-admin", "console-admin@example.test", "a-long-console-admin-password")
        team = Team(name="IR Team", slug="ir-team")
        db.session.add(team)
        db.session.commit()
        workspace = create_workspace("IR Private", "ir-private", "TEAM_PRIVATE", team.id)
        category = Category(workspace=workspace, name="Incidents", slug="incidents")
        section = Section(category=category, name="Reports", slug="reports")
        db.session.add_all([category, section])
        db.session.commit()
        editor = register_user("private-editor", "private-editor@example.test", "private-editor-password", "viewer")
        decide_admin_authentication(editor.id, admin, True)
        add_team_member(team.id, editor.id, admin)
        grant_workspace_role_by_admin(editor.id, "editor", workspace.id, admin)
        contributor = register_user("private-pending", "private-pending@example.test", "private-pending-password", "contributor")
        decide_admin_authentication(contributor.id, admin, True)

    _login_console(client, "private-editor", "private-editor-password")
    hidden = client.get("/console/approvals")
    assert hidden.status_code == 200
    assert b"private-pending" not in hidden.data

    with app.app_context():
        admin = db.session.scalar(select(User).where(User.username == "console-admin"))
        team = db.session.scalar(select(Team).where(Team.slug == "ir-team"))
        contributor = db.session.scalar(select(User).where(User.username == "private-pending"))
        add_team_member(team.id, contributor.id, admin)

    visible = client.get("/console/approvals")
    assert visible.status_code == 200
    assert b"private-pending" in visible.data
    assert b"IR Private / Incidents / Reports" in visible.data


def test_active_viewer_without_admin_or_editor_assignment_cannot_sign_in_to_console(client, app):
    with app.app_context():
        seed_rbac_catalog()
        admin = bootstrap_admin("console-admin", "console-admin@example.test", "a-long-console-admin-password")
        viewer = register_user("console-viewer", "console-viewer@example.test", "console-viewer-password", "viewer")
        decide_admin_authentication(viewer.id, admin, True)

    response = client.get("/console/login")
    token = re.search(rb'name="login_csrf_token" value="([^"]+)"', response.data).group(1).decode()
    denied = client.post(
        "/console/login",
        data={
            "login_csrf_token": token,
            "username_or_email": "console-viewer",
            "password": "console-viewer-password",
        },
    )
    assert denied.status_code == 403
    assert b"does not have Admin/Editor console access" in denied.data
