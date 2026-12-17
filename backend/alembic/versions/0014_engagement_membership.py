"""engagement membership

Adds per-engagement membership (entitlement layer closing the cross-engagement IDOR).

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-15 07:00:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel

revision: str = "0014"
down_revision: Union[str, None] = "0013"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "engagementmembership",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("engagement_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("created_at", sqlmodel.sql.sqltypes.UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagement.id"],
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["user.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("engagement_id", "user_id", name="uq_membership"),
    )
    with op.batch_alter_table("engagementmembership", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_engagementmembership_engagement_id"), ["engagement_id"], unique=False
        )
        batch_op.create_index(
            batch_op.f("ix_engagementmembership_user_id"), ["user_id"], unique=False
        )


def downgrade() -> None:
    with op.batch_alter_table("engagementmembership", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_engagementmembership_user_id"))
        batch_op.drop_index(batch_op.f("ix_engagementmembership_engagement_id"))
    op.drop_table("engagementmembership")
