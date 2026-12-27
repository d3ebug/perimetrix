"""perimetrix: the default instance name

The instance name defaults to the product name. An instance that still carries the
reNgine default takes the PERIMETRIX one; a name an administrator chose is kept.
No table, column or index changes.

Revision ID: 9a4d7e2b6c31
Revises: 7c3e91ab5d20
Create Date: 2026-12-27
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "9a4d7e2b6c31"
down_revision: str | None = "7c3e91ab5d20"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_RENAME = sa.text(
    "UPDATE instance_settings SET instance_name = :new WHERE instance_name = :old"
)


def upgrade() -> None:
    op.get_bind().execute(_RENAME, {"old": "reNgine", "new": "PERIMETRIX"})


def downgrade() -> None:
    op.get_bind().execute(_RENAME, {"old": "PERIMETRIX", "new": "reNgine"})
