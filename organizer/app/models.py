"""Identity, authorization, team, workspace, and taxonomy models.

The models intentionally store metadata only. Document bytes are handled by the
storage layer introduced in a later implementation slice.
"""

from datetime import datetime, timezone
import uuid

from sqlalchemy import CheckConstraint, Index, UniqueConstraint, Uuid

from app.extensions import db


def utcnow():
    return datetime.now(timezone.utc)


role_permissions = db.Table(
    "role_permissions",
    db.Column("role_id", Uuid(as_uuid=True), db.ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
    db.Column("permission_id", Uuid(as_uuid=True), db.ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True),
)


class User(db.Model):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("requested_access IN ('viewer', 'contributor', 'admin')", name="ck_user_requested_access"),
        CheckConstraint(
            "status IN ('PENDING_ADMIN_APPROVAL', 'PENDING_EDITOR_APPROVAL', 'ACTIVE', 'REJECTED', 'SUSPENDED')",
            name="ck_user_status",
        ),
    )

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = db.Column(db.String(64), nullable=False, unique=True, index=True)
    email = db.Column(db.String(254), nullable=False, unique=True, index=True)
    password_hash = db.Column(db.String(512), nullable=False)
    requested_access = db.Column(db.String(20), nullable=False, default="viewer")
    status = db.Column(db.String(32), nullable=False, default="PENDING_ADMIN_APPROVAL", index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)
    last_login_at = db.Column(db.DateTime(timezone=True))

    roles = db.relationship(
        "UserRole",
        foreign_keys="UserRole.user_id",
        back_populates="user",
        cascade="all, delete-orphan",
    )
    approvals_received = db.relationship(
        "UserApproval", foreign_keys="UserApproval.subject_user_id", back_populates="subject_user"
    )

    def role_names(self, workspace_id=None):
        names = set()
        for assignment in self.roles:
            if assignment.scope_type == "GLOBAL":
                names.add(assignment.role.name)
            elif workspace_id is not None and assignment.scope_type == "WORKSPACE" and assignment.scope_id == workspace_id:
                names.add(assignment.role.name)
        return names

    def __repr__(self):
        return f"<User {self.username!r} status={self.status!r}>"


class Role(db.Model):
    __tablename__ = "roles"

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = db.Column(db.String(40), nullable=False, unique=True)
    description = db.Column(db.String(255), nullable=False, default="")
    permissions = db.relationship("Permission", secondary=role_permissions, back_populates="roles")
    assignments = db.relationship("UserRole", back_populates="role")


class Permission(db.Model):
    __tablename__ = "permissions"

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = db.Column(db.String(100), nullable=False, unique=True)
    description = db.Column(db.String(255), nullable=False, default="")
    roles = db.relationship("Role", secondary=role_permissions, back_populates="permissions")


class UserRole(db.Model):
    __tablename__ = "user_roles"
    __table_args__ = (
        UniqueConstraint("user_id", "role_id", "scope_key", name="uq_user_role_scope"),
        CheckConstraint("scope_type IN ('GLOBAL', 'WORKSPACE')", name="ck_user_role_scope_type"),
        CheckConstraint(
            "(scope_type = 'GLOBAL' AND scope_id IS NULL) OR "
            "(scope_type = 'WORKSPACE' AND scope_id IS NOT NULL)",
            name="ck_user_role_scope_id",
        ),
        Index("ix_user_roles_scope", "scope_type", "scope_id"),
    )

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False)
    scope_type = db.Column(db.String(16), nullable=False, default="GLOBAL")
    scope_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("workspaces.id", ondelete="CASCADE"))
    scope_key = db.Column(db.String(36), nullable=False, default="GLOBAL")
    granted_by_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("users.id", ondelete="SET NULL"))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    user = db.relationship("User", foreign_keys=[user_id], back_populates="roles")
    role = db.relationship("Role", back_populates="assignments")
    granted_by = db.relationship("User", foreign_keys=[granted_by_id])


class Team(db.Model):
    __tablename__ = "teams"

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = db.Column(db.String(120), nullable=False)
    slug = db.Column(db.String(140), nullable=False, unique=True)
    description = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    members = db.relationship("TeamMember", back_populates="team", cascade="all, delete-orphan")
    workspaces = db.relationship("Workspace", back_populates="team")


class TeamMember(db.Model):
    __tablename__ = "team_members"
    __table_args__ = (UniqueConstraint("team_id", "user_id", name="uq_team_member"),)

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    team_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("teams.id", ondelete="CASCADE"), nullable=False)
    user_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    membership_role = db.Column(db.String(24), nullable=False, default="MEMBER")
    joined_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    team = db.relationship("Team", back_populates="members")
    user = db.relationship("User")


class Workspace(db.Model):
    __tablename__ = "workspaces"
    __table_args__ = (
        UniqueConstraint("slug", name="uq_workspace_slug"),
        CheckConstraint("kind IN ('SHARED', 'TEAM_PRIVATE')", name="ck_workspace_kind"),
        CheckConstraint(
            "(kind = 'SHARED' AND team_id IS NULL) OR "
            "(kind = 'TEAM_PRIVATE' AND team_id IS NOT NULL)",
            name="ck_workspace_team_scope",
        ),
    )

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = db.Column(db.String(120), nullable=False)
    slug = db.Column(db.String(140), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    kind = db.Column(db.String(20), nullable=False, default="SHARED")
    team_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("teams.id", ondelete="RESTRICT"))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    team = db.relationship("Team", back_populates="workspaces")
    members = db.relationship("WorkspaceMember", back_populates="workspace", cascade="all, delete-orphan")
    categories = db.relationship("Category", back_populates="workspace", cascade="all, delete-orphan")


class WorkspaceMember(db.Model):
    __tablename__ = "workspace_members"
    __table_args__ = (UniqueConstraint("workspace_id", "user_id", name="uq_workspace_member"),)

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False)
    user_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    added_by_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("users.id", ondelete="SET NULL"))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    workspace = db.relationship("Workspace", back_populates="members")
    user = db.relationship("User", foreign_keys=[user_id])
    added_by = db.relationship("User", foreign_keys=[added_by_id])


class Category(db.Model):
    __tablename__ = "categories"
    __table_args__ = (
        UniqueConstraint("workspace_id", "slug", name="uq_category_workspace_slug"),
        CheckConstraint("status IN ('ACTIVE', 'ARCHIVED')", name="ck_category_status"),
    )

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    workspace_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False)
    name = db.Column(db.String(120), nullable=False)
    slug = db.Column(db.String(140), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    status = db.Column(db.String(16), nullable=False, default="ACTIVE")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    workspace = db.relationship("Workspace", back_populates="categories")
    sections = db.relationship("Section", back_populates="category", cascade="all, delete-orphan")


class Section(db.Model):
    __tablename__ = "sections"
    __table_args__ = (
        UniqueConstraint("category_id", "slug", name="uq_section_category_slug"),
        CheckConstraint("status IN ('ACTIVE', 'ARCHIVED')", name="ck_section_status"),
    )

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    category_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("categories.id", ondelete="CASCADE"), nullable=False)
    parent_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("sections.id", ondelete="RESTRICT"))
    name = db.Column(db.String(120), nullable=False)
    slug = db.Column(db.String(140), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    status = db.Column(db.String(16), nullable=False, default="ACTIVE")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    category = db.relationship("Category", back_populates="sections")
    parent = db.relationship("Section", remote_side=[id], back_populates="children")
    children = db.relationship("Section", back_populates="parent")
    contributor_grants = db.relationship("ContributorSectionGrant", back_populates="section")


class ContributorSectionGrant(db.Model):
    __tablename__ = "contributor_section_grants"
    __table_args__ = (UniqueConstraint("user_id", "section_id", name="uq_contributor_section_grant"),)

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    section_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("sections.id", ondelete="RESTRICT"), nullable=False)
    granted_by_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    user = db.relationship("User", foreign_keys=[user_id])
    section = db.relationship("Section", back_populates="contributor_grants")
    granted_by = db.relationship("User", foreign_keys=[granted_by_id])


class UserApproval(db.Model):
    __tablename__ = "user_approvals"
    __table_args__ = (
        Index("ix_user_approvals_subject_stage", "subject_user_id", "stage", "created_at"),
        CheckConstraint("stage IN ('ADMIN_AUTHENTICATION', 'EDITOR_AUTHORIZATION')", name="ck_user_approval_stage"),
        CheckConstraint("decision IN ('APPROVED', 'REJECTED')", name="ck_user_approval_decision"),
    )

    id = db.Column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    subject_user_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    reviewer_id = db.Column(Uuid(as_uuid=True), db.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False)
    stage = db.Column(db.String(40), nullable=False)
    decision = db.Column(db.String(16), nullable=False)
    remarks = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    subject_user = db.relationship("User", foreign_keys=[subject_user_id], back_populates="approvals_received")
    reviewer = db.relationship("User", foreign_keys=[reviewer_id])
