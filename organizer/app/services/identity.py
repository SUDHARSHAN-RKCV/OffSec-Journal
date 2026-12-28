"""Business rules for identity, role assignment, and account approvals."""

import re
import uuid

from sqlalchemy import select
from werkzeug.security import generate_password_hash

from app.extensions import db
from app.models import (
    Category,
    ContributorSectionGrant,
    Permission,
    Role,
    Section,
    Team,
    TeamMember,
    User,
    UserApproval,
    UserRole,
    Workspace,
    WorkspaceMember,
)


class IdentityError(Exception):
    """Base exception for identity and access workflows."""


class ValidationError(IdentityError):
    pass


class NotFoundError(IdentityError):
    pass


class PermissionDenied(IdentityError):
    pass


class InvalidTransition(IdentityError):
    pass


ROLE_PERMISSIONS = {
    "viewer": {
        "repository.read",
        "document.preview",
        "document.download",
    },
    "contributor": {
        "repository.read",
        "document.preview",
        "document.download",
        "document.upload",
        "document.update_own",
    },
    "editor": {
        "repository.read",
        "document.preview",
        "document.download",
        "document.review",
        "taxonomy.manage",
        "workspace.read",
        "user.authorize_contributor",
        "audit.read",
    },
    "admin": {
        "repository.read",
        "document.preview",
        "document.download",
        "user.manage",
        "user.approve_authentication",
        "team.manage",
        "workspace.manage",
        "storage.manage",
        "node.manage",
        "taxonomy.manage",
        "audit.read",
    },
}

PERMISSION_DESCRIPTIONS = {
    "repository.read": "Browse repository resources in the assigned scope.",
    "document.preview": "Preview documents in the assigned scope.",
    "document.download": "Download documents in the assigned scope.",
    "document.upload": "Submit documents in the assigned scope.",
    "document.update_own": "Update the contributor's own submissions.",
    "document.review": "Review and manage documents in the assigned scope.",
    "taxonomy.manage": "Manage categories and sections in the assigned scope.",
    "workspace.read": "View assigned workspace metadata.",
    "user.authorize_contributor": "Authorize Contributor access in assigned workspaces.",
    "user.manage": "Manage user accounts and role assignments.",
    "user.approve_authentication": "Approve or reject the authentication stage of registration.",
    "team.manage": "Manage teams and team membership.",
    "workspace.manage": "Create and manage workspaces.",
    "storage.manage": "Manage central storage backends.",
    "node.manage": "Register and manage ingestion nodes.",
    "audit.read": "Read audit records in the assigned scope.",
}

ROLE_DESCRIPTIONS = {
    "viewer": "Read-only access to content available in the shared repository.",
    "contributor": "Viewer capabilities plus scoped document submission and own-submission management.",
    "editor": "Scoped content review, taxonomy management, and Contributor authorization.",
    "admin": "Platform administration and first-stage authentication approval.",
}


def seed_rbac_catalog():
    """Create or reconcile the built-in role/permission catalogue idempotently."""
    permissions = {}
    for name, description in PERMISSION_DESCRIPTIONS.items():
        permission = db.session.scalar(select(Permission).where(Permission.name == name))
        if permission is None:
            permission = Permission(name=name, description=description)
            db.session.add(permission)
        else:
            permission.description = description
        permissions[name] = permission

    roles = {}
    for name, permission_names in ROLE_PERMISSIONS.items():
        role = db.session.scalar(select(Role).where(Role.name == name))
        if role is None:
            role = Role(name=name, description=ROLE_DESCRIPTIONS[name])
            db.session.add(role)
        else:
            role.description = ROLE_DESCRIPTIONS[name]
        role.permissions = [permissions[item] for item in sorted(permission_names)]
        roles[name] = role

    db.session.commit()
    return roles


def _role(name):
    role = db.session.scalar(select(Role).where(Role.name == name))
    if role is None:
        raise ValidationError("RBAC catalogue is not initialized. Run the seed-roles command first.")
    return role


def has_role(user, role_name, workspace_id=None):
    if user is None or user.status != "ACTIVE":
        return False
    for assignment in user.roles:
        if assignment.role.name != role_name:
            continue
        if assignment.scope_type == "GLOBAL":
            if role_name == "viewer" and workspace_id is not None:
                workspace = db.session.get(Workspace, workspace_id)
                if workspace is not None and workspace.kind == "TEAM_PRIVATE":
                    continue
            return True
        if workspace_id is not None and assignment.scope_type == "WORKSPACE" and assignment.scope_id == workspace_id:
            return True
    return False


def has_permission(user, permission_name, workspace_id=None):
    if user is None or user.status != "ACTIVE":
        return False
    if workspace_id is not None:
        workspace = db.session.get(Workspace, workspace_id)
        if workspace is None:
            return False
        if workspace.kind == "TEAM_PRIVATE" and not has_role(user, "admin"):
            membership = db.session.scalar(
                select(WorkspaceMember.id).where(
                    WorkspaceMember.workspace_id == workspace.id,
                    WorkspaceMember.user_id == user.id,
                )
            )
            scoped_membership_role = any(
                assignment.scope_type == "WORKSPACE"
                and assignment.scope_id == workspace.id
                and assignment.role.name in {"viewer", "contributor", "editor"}
                for assignment in user.roles
            )
            if not membership or not scoped_membership_role:
                return False
    for assignment in user.roles:
        scoped = assignment.scope_type == "GLOBAL" or (
            workspace_id is not None
            and assignment.scope_type == "WORKSPACE"
            and assignment.scope_id == workspace_id
        )
        if scoped and any(permission.name == permission_name for permission in assignment.role.permissions):
            return True
    return False


def _assign_role(user, role_name, scope_type="GLOBAL", scope_id=None, granted_by=None):
    role = _role(role_name)
    existing = db.session.scalar(
        select(UserRole).where(
            UserRole.user_id == user.id,
            UserRole.role_id == role.id,
            UserRole.scope_key == ("GLOBAL" if scope_type == "GLOBAL" else str(scope_id)),
        )
    )
    if existing:
        return existing
    assignment = UserRole(
        user=user,
        role=role,
        scope_type=scope_type,
        scope_id=scope_id,
        scope_key="GLOBAL" if scope_type == "GLOBAL" else str(scope_id),
        granted_by=granted_by,
    )
    db.session.add(assignment)
    return assignment


def bootstrap_admin(username, email, password):
    """Create the first global Admin from a trusted local CLI invocation."""
    if not isinstance(username, str) or not isinstance(email, str) or not isinstance(password, str):
        raise ValidationError("Username, email, and password must be text values.")
    username = username.strip().lower()
    email = email.strip().lower()
    if not re.fullmatch(r"[a-z0-9_.-]{3,64}", username):
        raise ValidationError("Username must be 3-64 characters: letters, numbers, dot, underscore or hyphen.")
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
        raise ValidationError("A valid email address is required.")
    if not password or len(password) < 14 or len(password) > 128:
        raise ValidationError("Bootstrap Admin password must contain 14-128 characters.")
    if db.session.scalar(select(UserRole.id).join(Role).where(Role.name == "admin", UserRole.scope_type == "GLOBAL")):
        raise ValidationError("A global Admin already exists. Bootstrap is a one-time operation.")
    if db.session.scalar(select(User.id).where((User.username == username) | (User.email == email))):
        raise ValidationError("Username or email is already registered.")

    user = User(
        username=username,
        email=email,
        password_hash=generate_password_hash(password, method="scrypt"),
        requested_access="admin",
        status="ACTIVE",
    )
    db.session.add(user)
    db.session.flush()
    _assign_role(user, "admin", granted_by=user)
    db.session.commit()
    return user


def register_user(username, email, password, requested_access="viewer"):
    if not isinstance(username, str) or not isinstance(email, str) or not isinstance(password, str):
        raise ValidationError("Username, email, and password must be text values.")
    if requested_access is None:
        requested_access = "viewer"
    if not isinstance(requested_access, str):
        raise ValidationError("Requested access must be a text value.")
    username = username.strip().lower()
    email = email.strip().lower()
    requested_access = requested_access.strip().lower()

    if not re.fullmatch(r"[a-z0-9_.-]{3,64}", username):
        raise ValidationError("Username must be 3-64 characters: letters, numbers, dot, underscore or hyphen.")
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) or len(email) > 254:
        raise ValidationError("A valid email address is required.")
    if requested_access not in {"viewer", "contributor"}:
        raise ValidationError("Registration supports Viewer or Contributor access only.")
    if not password or len(password) < 12:
        raise ValidationError("Password must contain at least 12 characters.")
    if len(password) > 128:
        raise ValidationError("Password must not exceed 128 characters.")
    if db.session.scalar(select(User.id).where((User.username == username) | (User.email == email))):
        raise ValidationError("Username or email is already registered.")

    user = User(
        username=username,
        email=email,
        password_hash=generate_password_hash(password, method="scrypt"),
        requested_access=requested_access,
        status="PENDING_ADMIN_APPROVAL",
    )
    db.session.add(user)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise ValidationError("Username or email is already registered.")
    return user


def assign_workspace_role(user, role_name, workspace_id, granted_by):
    """Assign a role within one workspace; callers must enforce their authority."""
    if role_name not in {"viewer", "contributor", "editor"}:
        raise ValidationError("Only Viewer, Contributor, or Editor can be workspace-scoped.")
    workspace = db.session.get(Workspace, workspace_id)
    if workspace is None:
        raise NotFoundError("Workspace was not found.")
    if workspace.kind == "TEAM_PRIVATE":
        is_team_member = db.session.scalar(
            select(TeamMember.id).where(TeamMember.team_id == workspace.team_id, TeamMember.user_id == user.id)
        )
        if not is_team_member:
            raise PermissionDenied("User must belong to the owning team before receiving a private-workspace role.")
    membership = db.session.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace.id,
            WorkspaceMember.user_id == user.id,
        )
    )
    if membership is None:
        db.session.add(WorkspaceMember(workspace=workspace, user=user, added_by=granted_by))
    return _assign_role(user, role_name, "WORKSPACE", workspace_id, granted_by)


def grant_workspace_role_by_admin(user_id, role_name, workspace_id, admin):
    """Grant a workspace-scoped Editor role through an explicit Admin action."""
    if not has_role(admin, "admin"):
        raise PermissionDenied("Only a global Admin can assign workspace roles.")
    if role_name != "editor":
        raise ValidationError("This operation is reserved for explicit Editor assignment.")
    user = db.session.get(User, user_id)
    if user is None or user.status != "ACTIVE":
        raise NotFoundError("An active user account was not found.")
    if user.id == admin.id:
        raise PermissionDenied("Use a separate account for scoped Editor duties.")
    assignment = assign_workspace_role(user, role_name, workspace_id, admin)
    db.session.commit()
    return assignment


def decide_admin_authentication(subject_user_id, reviewer, approve, remarks=""):
    if not isinstance(approve, bool):
        raise ValidationError("Approval decision must be a boolean.")
    if not isinstance(remarks, str):
        raise ValidationError("Approval remarks must be text.")
    subject = db.session.get(User, subject_user_id)
    if subject is None:
        raise NotFoundError("User was not found.")
    if subject.id == reviewer.id:
        raise PermissionDenied("Self-approval is not permitted.")
    if not has_role(reviewer, "admin"):
        raise PermissionDenied("Only a global Admin can approve the authentication stage.")
    if subject.status != "PENDING_ADMIN_APPROVAL":
        raise InvalidTransition("This account is not waiting for Admin authentication approval.")

    db.session.add(
        UserApproval(
            subject_user=subject,
            reviewer=reviewer,
            stage="ADMIN_AUTHENTICATION",
            decision="APPROVED" if approve else "REJECTED",
            remarks=(remarks or "").strip(),
        )
    )
    if not approve:
        subject.status = "REJECTED"
    elif subject.requested_access == "viewer":
        subject.status = "ACTIVE"
        _assign_role(subject, "viewer", granted_by=reviewer)
    elif subject.requested_access == "contributor":
        subject.status = "PENDING_EDITOR_APPROVAL"
    else:
        raise InvalidTransition("Unsupported requested access level.")

    db.session.commit()
    return subject


def decide_editor_authorization(subject_user_id, reviewer, approve, section_ids=None, remarks="", workspace_id=None):
    if not isinstance(approve, bool):
        raise ValidationError("Approval decision must be a boolean.")
    if not isinstance(remarks, str):
        raise ValidationError("Approval remarks must be text.")
    subject = db.session.get(User, subject_user_id)
    if subject is None:
        raise NotFoundError("User was not found.")
    if subject.id == reviewer.id:
        raise PermissionDenied("Self-approval is not permitted.")
    if subject.status != "PENDING_EDITOR_APPROVAL" or subject.requested_access != "contributor":
        raise InvalidTransition("This account is not waiting for Editor Contributor authorization.")
    if not any(assignment.role.name == "editor" for assignment in reviewer.roles):
        raise PermissionDenied("Only an assigned Editor can perform Contributor authorization.")

    if section_ids is None:
        section_ids = []
    if not isinstance(section_ids, (list, tuple, set)):
        raise ValidationError("Section IDs must be supplied as a list.")
    selected_sections = []
    if not approve:
        if workspace_id is None:
            raise ValidationError("A workspace ID is required when rejecting a Contributor request.")
        try:
            workspace_id = workspace_id if isinstance(workspace_id, uuid.UUID) else uuid.UUID(str(workspace_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValidationError("Workspace ID is invalid.") from exc
        if not has_role(reviewer, "editor", workspace_id=workspace_id):
            raise PermissionDenied("Editor can reject Contributor requests only within an assigned workspace.")
    if approve:
        if not section_ids:
            raise ValidationError("At least one section must be assigned before Contributor access is approved.")
        try:
            parsed_ids = list(dict.fromkeys(
                item if isinstance(item, uuid.UUID) else uuid.UUID(str(item)) for item in section_ids
            ))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValidationError("One or more section IDs are invalid.") from exc
        selected_sections = list(db.session.scalars(select(Section).where(Section.id.in_(parsed_ids))).all())
        if len(selected_sections) != len(parsed_ids):
            raise NotFoundError("One or more selected sections were not found.")
        workspace_ids = {section.category.workspace_id for section in selected_sections}
        for workspace_id in workspace_ids:
            if not has_role(reviewer, "editor", workspace_id=workspace_id):
                raise PermissionDenied("Editor can authorize Contributor access only in assigned workspaces.")
            workspace = db.session.get(Workspace, workspace_id)
            if workspace.kind == "TEAM_PRIVATE":
                contributor_is_team_member = db.session.scalar(
                    select(TeamMember.id).where(
                        TeamMember.team_id == workspace.team_id,
                        TeamMember.user_id == subject.id,
                    )
                )
                if not contributor_is_team_member:
                    raise PermissionDenied(
                        "The Contributor must be added to the owning team before private-workspace authorization."
                    )

    db.session.add(
        UserApproval(
            subject_user=subject,
            reviewer=reviewer,
            stage="EDITOR_AUTHORIZATION",
            decision="APPROVED" if approve else "REJECTED",
            remarks=(remarks or "").strip(),
        )
    )
    if not approve:
        subject.status = "REJECTED"
    else:
        for section in selected_sections:
            db.session.add(
                ContributorSectionGrant(
                    user=subject,
                    section=section,
                    granted_by=reviewer,
                )
            )
            assign_workspace_role(subject, "contributor", section.category.workspace_id, reviewer)
        subject.status = "ACTIVE"

    db.session.commit()
    return subject


def create_team(name, slug, description=""):
    if not isinstance(name, str) or not isinstance(slug, str) or not isinstance(description, str):
        raise ValidationError("Team name, slug, and description must be text values.")
    name = name.strip()
    slug = slug.strip().lower()
    if not name or not re.fullmatch(r"[a-z0-9-]{2,140}", slug):
        raise ValidationError("Team name and a valid lowercase slug are required.")
    team = Team(name=name, slug=slug, description=(description or "").strip())
    db.session.add(team)
    db.session.commit()
    return team


def create_workspace(name, slug, kind="SHARED", team_id=None, description=""):
    if (
        not isinstance(name, str)
        or not isinstance(slug, str)
        or not isinstance(kind, str)
        or not isinstance(description, str)
    ):
        raise ValidationError("Workspace name, slug, kind, and description must be text values.")
    name = name.strip()
    slug = slug.strip().lower()
    kind = kind.upper()
    if not name or not re.fullmatch(r"[a-z0-9-]{2,140}", slug):
        raise ValidationError("Workspace name and a valid lowercase slug are required.")
    if kind not in {"SHARED", "TEAM_PRIVATE"}:
        raise ValidationError("Workspace kind must be SHARED or TEAM_PRIVATE.")
    team = db.session.get(Team, team_id) if team_id else None
    if kind == "TEAM_PRIVATE" and team is None:
        raise ValidationError("A TEAM_PRIVATE workspace must belong to an existing team.")
    if kind == "SHARED" and team_id is not None:
        raise ValidationError("A SHARED workspace cannot be linked to a team.")
    workspace = Workspace(
        name=name,
        slug=slug,
        description=description.strip(),
        kind=kind,
        team=team,
    )
    db.session.add(workspace)
    db.session.commit()
    return workspace


def add_team_member(team_id, user_id, added_by):
    if not has_role(added_by, "admin"):
        raise PermissionDenied("Only a global Admin can manage team membership.")
    team = db.session.get(Team, team_id)
    user = db.session.get(User, user_id)
    if team is None or user is None or user.status not in {"ACTIVE", "PENDING_EDITOR_APPROVAL"}:
        raise NotFoundError("An active or Editor-pending user and existing team are required.")
    membership = db.session.scalar(
        select(TeamMember).where(TeamMember.team_id == team.id, TeamMember.user_id == user.id)
    )
    if membership is None:
        membership = TeamMember(team=team, user=user, membership_role="MEMBER")
        db.session.add(membership)
    db.session.commit()
    return membership


def add_workspace_member(workspace_id, user_id, added_by):
    if not has_role(added_by, "admin"):
        raise PermissionDenied("Only a global Admin can manage workspace membership.")
    workspace = db.session.get(Workspace, workspace_id)
    user = db.session.get(User, user_id)
    if workspace is None or user is None or user.status != "ACTIVE":
        raise NotFoundError("An active user and existing workspace are required.")
    if workspace.kind == "TEAM_PRIVATE":
        is_team_member = db.session.scalar(
            select(TeamMember.id).where(TeamMember.team_id == workspace.team_id, TeamMember.user_id == user.id)
        )
        if not is_team_member:
            raise PermissionDenied("User must belong to the owning team before joining its private workspace.")
    membership = db.session.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == workspace.id,
            WorkspaceMember.user_id == user.id,
        )
    )
    if membership is None:
        membership = WorkspaceMember(workspace=workspace, user=user, added_by=added_by)
        db.session.add(membership)
        db.session.commit()
    return membership


def user_has_section_access(user, section_id):
    section = db.session.get(Section, section_id)
    if section is None or user.status != "ACTIVE":
        return False
    if section.status != "ACTIVE" or section.category.status != "ACTIVE":
        return False
    if has_role(user, "admin"):
        return True
    workspace = section.category.workspace
    if workspace.kind == "SHARED" and has_role(user, "viewer"):
        return True
    if workspace.kind == "TEAM_PRIVATE":
        member = db.session.scalar(
            select(WorkspaceMember.id).where(
                WorkspaceMember.workspace_id == workspace.id,
                WorkspaceMember.user_id == user.id,
            )
        )
        if not member:
            return False
        if has_role(user, "viewer", workspace_id=workspace.id):
            return True
    return db.session.scalar(
        select(ContributorSectionGrant.id).where(
            ContributorSectionGrant.user_id == user.id,
            ContributorSectionGrant.section_id == section.id,
        )
    ) is not None or has_role(user, "editor", workspace_id=workspace.id) or has_role(user, "admin")
