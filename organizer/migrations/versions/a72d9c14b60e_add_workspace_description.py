"""add workspace description

Revision ID: a72d9c14b60e
Revises: 28ed63b464ed
Create Date: 2026-12-28

"""
from alembic import op
import sqlalchemy as sa


revision = "a72d9c14b60e"
down_revision = "28ed63b464ed"
branch_labels = None
depends_on = None


def upgrade():
    # Add nullable first so existing workspaces remain valid, backfill them,
    # then enforce the same non-null contract as the ORM model.
    op.add_column("workspaces", sa.Column("description", sa.Text(), nullable=True))
    op.execute(sa.text("UPDATE workspaces SET description = '' WHERE description IS NULL"))
    with op.batch_alter_table("workspaces") as batch_op:
        batch_op.alter_column(
            "description",
            existing_type=sa.Text(),
            nullable=False,
        )


def downgrade():
    with op.batch_alter_table("workspaces") as batch_op:
        batch_op.drop_column("description")
