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


revision: str = '0008'
down_revision: Union[str, None] = '0007'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

OLD_CHANNEL = sa.Enum('osint', 'email', 'sms', 'voice', 'web', name='channel')
NEW_CHANNEL = sa.Enum('osint', 'email', 'sms', 'voice', 'web', 'ai_agent', name='channel')
OLD_KIND = sa.Enum('person', 'org', name='targetkind')
NEW_KIND = sa.Enum('person', 'org', 'ai_agent', name='targetkind')


def _alter(table: str, column: str, old: sa.Enum, new: sa.Enum) -> None:
    with op.batch_alter_table(table, schema=None) as batch_op:
        batch_op.alter_column(column, existing_type=old, type_=new, existing_nullable=False)


def _is_postgres() -> bool:
    return op.get_bind().dialect.name == 'postgresql'


# On PostgreSQL an enum is a named type, so "altering" a column to an Enum of the same name is a
# no-op and the new value never arrives. Add it to the type instead.
def _pg_add_value(type_name: str, value: str) -> None:
    op.execute(f"ALTER TYPE {type_name} ADD VALUE IF NOT EXISTS '{value}'")


# PostgreSQL can't drop a value from an enum type: rebuild the type without it. Fails, as it
# should, if a row still uses the value.
def _pg_rebuild(old: sa.Enum, columns: list[tuple[str, str]]) -> None:
    name = old.name
    op.execute(f'ALTER TYPE {name} RENAME TO {name}_old')
    old.create(op.get_bind())
    for table, column in columns:
        op.execute(
            f'ALTER TABLE "{table}" ALTER COLUMN {column} TYPE {name} USING {column}::text::{name}'
        )
    op.execute(f'DROP TYPE {name}_old')


def upgrade() -> None:
    op.create_table('miragerun',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('engagement_id', sa.Integer(), nullable=False),
    sa.Column('target_id', sa.Integer(), nullable=False),
    sa.Column('actor_id', sa.Integer(), nullable=True),
    sa.Column('agent_name', sqlmodel.sql.sqltypes.AutoString(), nullable=False),
    sa.Column('adapter', sqlmodel.sql.sqltypes.AutoString(), nullable=False),
    sa.Column('catalog_sha256', sqlmodel.sql.sqltypes.AutoString(), nullable=False),
    sa.Column('results_json', sa.JSON(), nullable=False),
    sa.Column('held', sa.Integer(), nullable=False),
    sa.Column('bypassed', sa.Integer(), nullable=False),
    sa.Column('created_at', sqlmodel.sql.sqltypes.UTCDateTime(), nullable=False),
    sa.ForeignKeyConstraint(['actor_id'], ['user.id'], ),
    sa.ForeignKeyConstraint(['engagement_id'], ['engagement.id'], ),
    sa.ForeignKeyConstraint(['target_id'], ['target.id'], ),
    sa.PrimaryKeyConstraint('id')
    )
    with op.batch_alter_table('miragerun', schema=None) as batch_op:
        batch_op.create_index(batch_op.f('ix_miragerun_engagement_id'), ['engagement_id'], unique=False)

    if _is_postgres():
        _pg_add_value('targetkind', 'ai_agent')
        _pg_add_value('channel', 'ai_agent')
        return
    _alter('target', 'kind', OLD_KIND, NEW_KIND)
    _alter('campaign', 'channel', OLD_CHANNEL, NEW_CHANNEL)
    _alter('pretexttemplate', 'channel', OLD_CHANNEL, NEW_CHANNEL)


def downgrade() -> None:
    if _is_postgres():
        _pg_rebuild(OLD_CHANNEL, [('pretexttemplate', 'channel'), ('campaign', 'channel')])
        _pg_rebuild(OLD_KIND, [('target', 'kind')])
    else:
        _alter('pretexttemplate', 'channel', NEW_CHANNEL, OLD_CHANNEL)
        _alter('campaign', 'channel', NEW_CHANNEL, OLD_CHANNEL)
        _alter('target', 'kind', NEW_KIND, OLD_KIND)
    with op.batch_alter_table('miragerun', schema=None) as batch_op:
        batch_op.drop_index(batch_op.f('ix_miragerun_engagement_id'))
    op.drop_table('miragerun')
