"""shared sign-in state and a fork-proof audit chain

The login throttle and the SSO replay cache move from process memory into the database, and each
audit event's prev_hash becomes unique per engagement, so more than one API replica can run safely.

Revision ID: 0021
Revises: 0020
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


revision: str = '0021'
down_revision: Union[str, None] = '0020'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table('loginthrottle',
    sa.Column('key', sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
    sa.Column('failures', sa.Integer(), nullable=False),
    sa.Column('window_started', sa.Float(), nullable=False),
    sa.Column('locked_until', sa.Float(), nullable=False),
    sa.PrimaryKeyConstraint('key')
    )
    op.create_table('ssoreplay',
    sa.Column('key', sqlmodel.sql.sqltypes.AutoString(length=64), nullable=False),
    sa.Column('expires', sa.Float(), nullable=False),
    sa.PrimaryKeyConstraint('key')
    )
    op.create_index(op.f('ix_ssoreplay_expires'), 'ssoreplay', ['expires'], unique=False)
    op.create_index('ux_auditevent_engagement_prev', 'auditevent', ['engagement_id', 'prev_hash'], unique=True)


def downgrade() -> None:
    op.drop_index('ux_auditevent_engagement_prev', table_name='auditevent')
    op.drop_index(op.f('ix_ssoreplay_expires'), table_name='ssoreplay')
    op.drop_table('ssoreplay')
    op.drop_table('loginthrottle')
