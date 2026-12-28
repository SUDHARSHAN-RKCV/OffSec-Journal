"""Server-rendered management console.

All write operations use the same domain services and authorization model as
API operations. The console is intentionally thin: it does not grant access
merely because a user can see a form.
"""

from datetime import datetime, timezone
from functools import wraps
import re
import secrets
import uuid

from flask import (
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from werkzeug.security import check_password_hash

from app.console import console_bp
from app.extensions import db
from app.models import Category, Role, Section, Team, TeamMember, User, UserRole, Workspace
from app.services.identity import (
    IdentityError,
    add_team_member,
    create_team,
    create_workspace,
    decide_admin_authentication,
    decide_editor_authorization,
    grant_workspace_role_by_admin,
    has_permission,
    has_role,
)


def _current_console_user():
    raw_user_id = session.get("user_id")
    if not raw_user_id:
        # Do not clear an anonymous session: the login form stores its own
        # one-time CSRF token there before the user is authenticated.
        return None
    try:
        user_id = uuid.UUID(str(raw_user_id))
    except (ValueError, TypeError, AttributeError):
        session.clear()
        return None
    user = db.session.get(User, user_id)
    if user is None or user.status != "ACTIVE":
        session.clear()
        return None
    return user


def console_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = _current_console_user()
        if user is None:
            return redirect(url_for("console.login"))
        g.console_user = user
        return view(*args, **kwargs)
    return wrapped


def _require_admin():
    if not has_role(g.console_user, "admin"):
        abort(403)


def _require_csrf():
    expected = session.get("csrf_token")
    supplied = request.form.get("csrf_token", "")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        abort(403, description="CSRF validation failed.")


def _parse_uuid(raw_value, field_name="identifier"):
    try:
        return uuid.UUID(str(raw_value))
    except (ValueError, TypeError, AttributeError):
        raise ValueError(f"{field_name} is invalid.") from None


def _slugify(value):
    value = (value or "").strip().lower()
    value = re.sub(r"[^a-z0-9]+", "-", value).strip("-")
    return value[:140]


def _editor_workspaces(user):
    workspace_ids = [
        assignment.scope_id
        for assignment in user.roles
        if assignment.role.name == "editor" and assignment.scope_type == "WORKSPACE"
    ]
    if not workspace_ids:
        return []
    return db.session.scalars(
        select(Workspace).where(Workspace.id.in_(workspace_ids)).order_by(Workspace.name)
    ).all()


def _workspaces_for_taxonomy(user):
    if has_role(user, "admin"):
        return db.session.scalars(select(Workspace).order_by(Workspace.name)).all()
    visible = []
    for workspace in _editor_workspaces(user):
        if workspace.kind == "TEAM_PRIVATE":
            membership = db.session.scalar(
                select(TeamMember.id).where(
                    TeamMember.team_id == workspace.team_id,
                    TeamMember.user_id == user.id,
                )
            )
            if not membership:
                continue
        visible.append(workspace)
    return visible


def _can_manage_taxonomy(user, workspace_id):
    return has_permission(user, "taxonomy.manage", workspace_id=workspace_id)


@console_bp.route("/login", methods=["GET", "POST"])
def login():
    if _current_console_user() is not None:
        return redirect(url_for("console.home"))

    if request.method == "GET":
        session["login_csrf_token"] = secrets.token_urlsafe(32)
        return render_template("console/login.html", login_csrf_token=session["login_csrf_token"])

    expected = session.get("login_csrf_token")
    supplied = request.form.get("login_csrf_token", "")
    if not expected or not supplied or not secrets.compare_digest(expected, supplied):
        abort(403, description="Login form validation failed. Reload the page and try again.")

    identifier = (request.form.get("username_or_email") or "").strip().lower()
    password = request.form.get("password") or ""
    user = db.session.scalar(
        select(User).where((User.username == identifier) | (User.email == identifier))
    ) if identifier else None
    if user is None or not check_password_hash(user.password_hash, password):
        flash("The username/email or password was not accepted.", "error")
        return render_template("console/login.html", login_csrf_token=expected), 401
    console_eligible = has_role(user, "admin") or any(
        assignment.role.name == "editor" for assignment in user.roles
    )
    if user.status != "ACTIVE" or not console_eligible:
        flash("This account is not active or does not have Admin/Editor console access.", "error")
        return render_template("console/login.html", login_csrf_token=expected), 403

    session.clear()
    session["user_id"] = str(user.id)
    session["csrf_token"] = secrets.token_urlsafe(32)
    session.permanent = True
    user.last_login_at = datetime.now(timezone.utc)
    db.session.commit()
    return redirect(url_for("console.home"))


@console_bp.post("/logout")
@console_login_required
def logout():
    _require_csrf()
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("console.login"))


@console_bp.get("/")
@console_login_required
def home():
    if not has_role(g.console_user, "admin"):
        if any(item.role.name == "editor" for item in g.console_user.roles):
            return redirect(url_for("console.approvals"))
        abort(403)

    counts = {
        "users": db.session.scalar(select(func.count(User.id))) or 0,
        "active": db.session.scalar(select(func.count(User.id)).where(User.status == "ACTIVE")) or 0,
        "pending_admin": db.session.scalar(select(func.count(User.id)).where(User.status == "PENDING_ADMIN_APPROVAL")) or 0,
        "pending_editor": db.session.scalar(select(func.count(User.id)).where(User.status == "PENDING_EDITOR_APPROVAL")) or 0,
        "teams": db.session.scalar(select(func.count(Team.id))) or 0,
        "workspaces": db.session.scalar(select(func.count(Workspace.id))) or 0,
        "categories": db.session.scalar(select(func.count(Category.id))) or 0,
        "sections": db.session.scalar(select(func.count(Section.id))) or 0,
    }
    recent_users = db.session.scalars(select(User).order_by(User.created_at.desc()).limit(8)).all()
    return render_template("console/dashboard.html", counts=counts, recent_users=recent_users)


@console_bp.get("/approvals")
@console_login_required
def approvals():
    user = g.console_user
    is_admin = has_role(user, "admin")
    is_editor = any(item.role.name == "editor" for item in user.roles)
    if is_admin:
        stage = "ADMIN_AUTHENTICATION"
        pending_users = db.session.scalars(
            select(User).where(User.status == "PENDING_ADMIN_APPROVAL").order_by(User.created_at)
        ).all()
        editor_workspaces = []
    elif is_editor:
        stage = "EDITOR_AUTHORIZATION"
        editor_workspaces = _editor_workspaces(user)
        pending_users = db.session.scalars(
            select(User).where(
                User.status == "PENDING_EDITOR_APPROVAL",
                User.requested_access == "contributor",
            ).order_by(User.created_at)
        ).all()
    else:
        abort(403)

    pending_section_options = {str(item.id): [] for item in pending_users} if is_editor else {}
    visible_pending_user_ids = set()
    if is_editor:
        for workspace in editor_workspaces:
            if workspace.kind == "TEAM_PRIVATE":
                is_member = db.session.scalar(
                    select(TeamMember.id).where(
                        TeamMember.team_id == workspace.team_id,
                        TeamMember.user_id == user.id,
                    )
                )
                if not is_member:
                    continue
            for pending_user in pending_users:
                if workspace.kind == "SHARED":
                    visible_pending_user_ids.add(pending_user.id)
                else:
                    contributor_is_member = db.session.scalar(
                        select(TeamMember.id).where(
                            TeamMember.team_id == workspace.team_id,
                            TeamMember.user_id == pending_user.id,
                        )
                    )
                    if contributor_is_member:
                        visible_pending_user_ids.add(pending_user.id)
            for category in workspace.categories:
                if category.status != "ACTIVE":
                    continue
                for section in category.sections:
                    if section.status != "ACTIVE":
                        continue
                    for pending_user in pending_users:
                        if workspace.kind == "TEAM_PRIVATE":
                            contributor_is_member = db.session.scalar(
                                select(TeamMember.id).where(
                                    TeamMember.team_id == workspace.team_id,
                                    TeamMember.user_id == pending_user.id,
                                )
                            )
                            if not contributor_is_member:
                                continue
                        pending_section_options[str(pending_user.id)].append((workspace, category, section))

        pending_users = [item for item in pending_users if item.id in visible_pending_user_ids]

    return render_template(
        "console/approvals.html",
        stage=stage,
        pending_users=pending_users,
        pending_section_options=pending_section_options,
        editor_workspaces=editor_workspaces if is_editor else [],
    )


@console_bp.post("/approvals/<user_id>/admin-decision")
@console_login_required
def console_admin_decision(user_id):
    _require_csrf()
    try:
        subject_id = _parse_uuid(user_id, "User ID")
        approve = request.form.get("approve") == "yes"
        subject = decide_admin_authentication(
            subject_id,
            g.console_user,
            approve,
            request.form.get("remarks", ""),
        )
        flash(f"{subject.username}: Admin authentication {'approved' if approve else 'rejected'}.", "success")
    except (ValueError, IdentityError) as exc:
        db.session.rollback()
        flash(str(exc), "error")
    return redirect(url_for("console.approvals"))


@console_bp.post("/approvals/<user_id>/editor-decision")
@console_login_required
def console_editor_decision(user_id):
    _require_csrf()
    try:
        subject_id = _parse_uuid(user_id, "User ID")
        approve = request.form.get("approve") == "yes"
        section_ids = request.form.getlist("section_ids") if approve else []
        workspace_id = request.form.get("workspace_id") or None
        subject = decide_editor_authorization(
            subject_id,
            g.console_user,
            approve,
            section_ids=section_ids,
            remarks=request.form.get("remarks", ""),
            workspace_id=workspace_id,
        )
        flash(f"{subject.username}: Contributor request {'approved' if approve else 'rejected'}.", "success")
    except (ValueError, IdentityError) as exc:
        db.session.rollback()
        flash(str(exc), "error")
    return redirect(url_for("console.approvals"))


@console_bp.get("/users")
@console_login_required
def users():
    _require_admin()
    search = (request.args.get("q") or "").strip()
    query = select(User).order_by(User.created_at.desc())
    if search:
        pattern = f"%{search}%"
        query = query.where((User.username.ilike(pattern)) | (User.email.ilike(pattern)))
    page_users = db.session.scalars(query.limit(200)).all()
    return render_template("console/users.html", users=page_users, search=search)


@console_bp.post("/users/<user_id>/status")
@console_login_required
def update_user_status(user_id):
    _require_admin()
    _require_csrf()
    try:
        subject_id = _parse_uuid(user_id, "User ID")
        subject = db.session.get(User, subject_id)
        if subject is None:
            raise ValueError("User was not found.")
        action = request.form.get("action")
        if subject.id == g.console_user.id:
            raise ValueError("You cannot suspend your own Admin account.")
        if action == "suspend":
            if subject.status != "ACTIVE":
                raise ValueError("Only active accounts can be suspended.")
            target_is_admin = any(
                assignment.role.name == "admin" and assignment.scope_type == "GLOBAL"
                for assignment in subject.roles
            )
            if target_is_admin:
                active_admins = db.session.scalar(
                    select(func.count(User.id))
                    .join(UserRole, UserRole.user_id == User.id)
                    .join(Role, Role.id == UserRole.role_id)
                    .where(User.status == "ACTIVE", Role.name == "admin", UserRole.scope_type == "GLOBAL")
                ) or 0
                if active_admins <= 1:
                    raise ValueError("The last active global Admin cannot be suspended.")
            subject.status = "SUSPENDED"
        elif action == "activate":
            if subject.status != "SUSPENDED" or not subject.roles:
                raise ValueError("Only previously active accounts with role assignments can be reactivated.")
            subject.status = "ACTIVE"
        else:
            raise ValueError("Unsupported account status action.")
        db.session.commit()
        flash(f"{subject.username} is now {subject.status.lower()}.", "success")
    except (ValueError, IdentityError) as exc:
        db.session.rollback()
        flash(str(exc), "error")
    return redirect(url_for("console.users"))


@console_bp.route("/teams", methods=["GET", "POST"])
@console_login_required
def teams():
    _require_admin()
    if request.method == "POST":
        _require_csrf()
        action = request.form.get("action")
        try:
            if action == "create":
                team = create_team(request.form.get("name", ""), request.form.get("slug") or _slugify(request.form.get("name", "")), request.form.get("description", ""))
                flash(f"Team '{team.name}' created.", "success")
            elif action == "add_member":
                team_id = _parse_uuid(request.form.get("team_id"), "Team ID")
                user_id = _parse_uuid(request.form.get("user_id"), "User ID")
                add_team_member(team_id, user_id, g.console_user)
                flash("Team membership added.", "success")
            else:
                raise ValueError("Unsupported team action.")
        except (ValueError, IdentityError, IntegrityError) as exc:
            db.session.rollback()
            flash(str(exc) or "The team operation could not be completed.", "error")
        return redirect(url_for("console.teams"))

    all_teams = db.session.scalars(select(Team).order_by(Team.name)).all()
    eligible_users = db.session.scalars(select(User).where(User.status.in_(["ACTIVE", "PENDING_EDITOR_APPROVAL"])).order_by(User.username)).all()
    return render_template("console/teams.html", teams=all_teams, active_users=eligible_users)


@console_bp.route("/workspaces", methods=["GET", "POST"])
@console_login_required
def workspaces():
    _require_admin()
    if request.method == "POST":
        _require_csrf()
        action = request.form.get("action")
        try:
            if action == "create":
                kind = request.form.get("kind", "SHARED")
                raw_team_id = request.form.get("team_id") or None
                team_id = _parse_uuid(raw_team_id, "Team ID") if raw_team_id else None
                workspace = create_workspace(
                    request.form.get("name", ""),
                    request.form.get("slug") or _slugify(request.form.get("name", "")),
                    kind,
                    team_id,
                    description=request.form.get("description", ""),
                )
                flash(f"Workspace '{workspace.name}' created.", "success")
            elif action == "grant_editor":
                user_id = _parse_uuid(request.form.get("user_id"), "User ID")
                workspace_id = _parse_uuid(request.form.get("workspace_id"), "Workspace ID")
                grant_workspace_role_by_admin(user_id, "editor", workspace_id, g.console_user)
                flash("Workspace-scoped Editor role assigned.", "success")
            else:
                raise ValueError("Unsupported workspace action.")
        except (ValueError, IdentityError, IntegrityError) as exc:
            db.session.rollback()
            flash(str(exc) or "The workspace operation could not be completed.", "error")
        return redirect(url_for("console.workspaces"))

    all_workspaces = db.session.scalars(select(Workspace).order_by(Workspace.name)).all()
    all_teams = db.session.scalars(select(Team).order_by(Team.name)).all()
    active_users = db.session.scalars(select(User).where(User.status == "ACTIVE").order_by(User.username)).all()
    return render_template(
        "console/workspaces.html",
        workspaces=all_workspaces,
        teams=all_teams,
        active_users=active_users,
    )


@console_bp.route("/taxonomy", methods=["GET", "POST"])
@console_login_required
def taxonomy():
    user = g.console_user
    if not has_role(user, "admin") and not any(item.role.name == "editor" for item in user.roles):
        abort(403)

    if request.method == "POST":
        _require_csrf()
        action = request.form.get("action")
        try:
            if action == "create_category":
                workspace_id = _parse_uuid(request.form.get("workspace_id"), "Workspace ID")
                if not _can_manage_taxonomy(user, workspace_id):
                    abort(403)
                name = (request.form.get("name") or "").strip()
                slug = (request.form.get("slug") or _slugify(name)).strip().lower()
                if not name or len(name) > 120 or not re.fullmatch(r"[a-z0-9-]{2,140}", slug):
                    raise ValueError("Category name and a valid slug are required.")
                category = Category(
                    workspace_id=workspace_id,
                    name=name,
                    slug=slug,
                    description=(request.form.get("description") or "").strip(),
                )
                db.session.add(category)
                db.session.commit()
                flash(f"Category '{category.name}' created.", "success")
            elif action == "create_section":
                category_id = _parse_uuid(request.form.get("category_id"), "Category ID")
                category = db.session.get(Category, category_id)
                if category is None or not _can_manage_taxonomy(user, category.workspace_id):
                    abort(403)
                if category.status != "ACTIVE":
                    raise ValueError("Sections cannot be added to an archived category.")
                name = (request.form.get("name") or "").strip()
                slug = (request.form.get("slug") or _slugify(name)).strip().lower()
                if not name or len(name) > 120 or not re.fullmatch(r"[a-z0-9-]{2,140}", slug):
                    raise ValueError("Section name and a valid slug are required.")
                raw_parent_id = request.form.get("parent_id") or None
                parent = db.session.get(Section, _parse_uuid(raw_parent_id, "Parent section ID")) if raw_parent_id else None
                if parent and (parent.category_id != category.id or parent.status != "ACTIVE"):
                    raise ValueError("Parent section must be active and belong to the selected category.")
                section = Section(
                    category=category,
                    parent=parent,
                    name=name,
                    slug=slug,
                    description=(request.form.get("description") or "").strip(),
                )
                db.session.add(section)
                db.session.commit()
                flash(f"Section '{section.name}' created.", "success")
            elif action == "rename_category":
                category_id = _parse_uuid(request.form.get("category_id"), "Category ID")
                category = db.session.get(Category, category_id)
                if category is None or not _can_manage_taxonomy(user, category.workspace_id):
                    abort(403)
                name = (request.form.get("name") or "").strip()
                slug = (request.form.get("slug") or _slugify(name)).strip().lower()
                if not name or len(name) > 120 or not re.fullmatch(r"[a-z0-9-]{2,140}", slug):
                    raise ValueError("Category name and a valid slug are required.")
                category.name, category.slug = name, slug
                category.description = (request.form.get("description") or "").strip()
                db.session.commit()
                flash("Category updated.", "success")
            elif action == "rename_section":
                section_id = _parse_uuid(request.form.get("section_id"), "Section ID")
                section = db.session.get(Section, section_id)
                if section is None or not _can_manage_taxonomy(user, section.category.workspace_id):
                    abort(403)
                name = (request.form.get("name") or "").strip()
                slug = (request.form.get("slug") or _slugify(name)).strip().lower()
                if not name or len(name) > 120 or not re.fullmatch(r"[a-z0-9-]{2,140}", slug):
                    raise ValueError("Section name and a valid slug are required.")
                raw_parent_id = request.form.get("parent_id") or None
                parent = db.session.get(Section, _parse_uuid(raw_parent_id, "Parent section ID")) if raw_parent_id else None
                if parent and (parent.category_id != section.category_id or parent.id == section.id or parent.status != "ACTIVE"):
                    raise ValueError("Parent section must be a different active section in the same category.")
                cursor = parent
                while cursor is not None:
                    if cursor.id == section.id:
                        raise ValueError("A section cannot be nested beneath one of its descendants.")
                    cursor = cursor.parent
                section.name, section.slug, section.parent = name, slug, parent
                section.description = (request.form.get("description") or "").strip()
                db.session.commit()
                flash("Section updated.", "success")
            elif action == "archive_category":
                category_id = _parse_uuid(request.form.get("category_id"), "Category ID")
                category = db.session.get(Category, category_id)
                if category is None or not _can_manage_taxonomy(user, category.workspace_id):
                    abort(403)
                category.status = "ARCHIVED"
                for section in category.sections:
                    section.status = "ARCHIVED"
                db.session.commit()
                flash("Category and its sections archived. No records were deleted.", "success")
            elif action == "archive_section":
                section_id = _parse_uuid(request.form.get("section_id"), "Section ID")
                section = db.session.get(Section, section_id)
                if section is None or not _can_manage_taxonomy(user, section.category.workspace_id):
                    abort(403)
                descendants = [section]
                for candidate in section.children:
                    descendants.extend(_section_descendants(candidate))
                for item in descendants:
                    item.status = "ARCHIVED"
                db.session.commit()
                flash("Section and its descendants archived. No records were deleted.", "success")
            else:
                raise ValueError("Unsupported taxonomy operation.")
        except (ValueError, IdentityError, IntegrityError) as exc:
            db.session.rollback()
            flash(str(exc) or "The taxonomy operation could not be completed.", "error")
        return redirect(url_for("console.taxonomy"))

    workspace_list = _workspaces_for_taxonomy(user)
    workspace_ids = [item.id for item in workspace_list]
    categories = db.session.scalars(
        select(Category).where(Category.workspace_id.in_(workspace_ids)).order_by(Category.name)
    ).all() if workspace_ids else []
    section_rows = []
    for category in categories:
        for section in category.sections:
            section_rows.append((category, section))
    parent_options = [
        (category, section)
        for category, section in section_rows
        if category.status == "ACTIVE" and section.status == "ACTIVE"
    ]
    return render_template(
        "console/taxonomy.html",
        workspaces=workspace_list,
        categories=categories,
        section_rows=section_rows,
        parent_options=parent_options,
    )


def _section_descendants(section):
    descendants = []
    for child in section.children:
        descendants.append(child)
        descendants.extend(_section_descendants(child))
    return descendants
