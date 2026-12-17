"""m9 mirage

Adds the Mirage harness run table, and widens the `targetkind` and `channel` enum columns for
the new `ai_agent` member (stored as VARCHAR on SQLite; batch mode rebuilds the tables).

Revision ID: 0008
Revises: 0007
Create Date: 2026-11-29 23:40:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel

revision: str = "0008"
down_revision: Union[str, None] = "0007"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

OLD_CHANNEL = sa.Enum("osint", "email", "sms", "voice", "web", name="channel")
NEW_CHANNEL = sa.Enum("osint", "email", "sms", "voice", "web", "ai_agent", name="channel")
OLD_KIND = sa.Enum("person", "org", name="targetkind")
NEW_KIND = sa.Enum("person", "org", "ai_agent", name="targetkind")


def _alter(table: str, column: str, old: sa.Enum, new: sa.Enum) -> None:
    with op.batch_alter_table(table, schema=None) as batch_op:
        batch_op.alter_column(column, existing_type=old, type_=new, existing_nullable=False)


def upgrade() -> None:
    op.create_table(
        "miragerun",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("engagement_id", sa.Integer(), nullable=False),
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("actor_id", sa.Integer(), nullable=True),
        sa.Column("agent_name", sqlmodel.sql.sqltypes.AutoString(), nullable=False),
        sa.Column("adapter", sqlmodel.sql.sqltypes.AutoString(), nullable=False),
        sa.Column("catalog_sha256", sqlmodel.sql.sqltypes.AutoString(), nullable=False),
        sa.Column("results_json", sa.JSON(), nullable=False),
        sa.Column("held", sa.Integer(), nullable=False),
        sa.Column("bypassed", sa.Integer(), nullable=False),
        sa.Column("created_at", sqlmodel.sql.sqltypes.UTCDateTime(), nullable=False),
        sa.ForeignKeyConstraint(
            ["actor_id"],
            ["user.id"],
        ),
        sa.ForeignKeyConstraint(
            ["engagement_id"],
            ["engagement.id"],
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["target.id"],
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    with op.batch_alter_table("miragerun", schema=None) as batch_op:
        batch_op.create_index(
            batch_op.f("ix_miragerun_engagement_id"), ["engagement_id"], unique=False
        )

    _alter("target", "kind", OLD_KIND, NEW_KIND)
    _alter("campaign", "channel", OLD_CHANNEL, NEW_CHANNEL)
    _alter("pretexttemplate", "channel", OLD_CHANNEL, NEW_CHANNEL)


def downgrade() -> None:
    _alter("pretexttemplate", "channel", NEW_CHANNEL, OLD_CHANNEL)
    _alter("campaign", "channel", NEW_CHANNEL, OLD_CHANNEL)
    _alter("target", "kind", NEW_KIND, OLD_KIND)
    with op.batch_alter_table("miragerun", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_miragerun_engagement_id"))
    op.drop_table("miragerun")
