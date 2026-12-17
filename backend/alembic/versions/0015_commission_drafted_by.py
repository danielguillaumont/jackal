"""Four-eyes commission signing: record the drafter so the signer must differ.

Revision ID: 0015
Revises: 0014
"""

from typing import Union

import sqlalchemy as sa
from alembic import op

revision: str = "0015"
down_revision: Union[str, None] = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("commission") as batch:
        batch.add_column(sa.Column("drafted_by", sa.Integer(), nullable=True))
        batch.create_foreign_key(
            "fk_commission_drafted_by_user", "user", ["drafted_by"], ["id"]
        )


def downgrade() -> None:
    with op.batch_alter_table("commission") as batch:
        batch.drop_constraint("fk_commission_drafted_by_user", type_="foreignkey")
        batch.drop_column("drafted_by")
