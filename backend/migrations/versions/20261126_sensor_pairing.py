"""add expiring single-use remote sensor pairing tokens"""

import sqlalchemy as sa
from alembic import op

revision = "20261126_sensor_pairing"
down_revision = "20261126_organization_profile"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "sensor_pairing_tokens",
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("sensor_id", sa.String(length=80), nullable=False),
        sa.Column("created_by", sa.String(length=36), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"]),
        sa.ForeignKeyConstraint(["sensor_id"], ["sensors.id"]),
        sa.PrimaryKeyConstraint("token_hash"),
    )
    op.create_index("ix_sensor_pairing_tokens_sensor_id", "sensor_pairing_tokens", ["sensor_id"])
    op.create_index("ix_sensor_pairing_tokens_expires_at", "sensor_pairing_tokens", ["expires_at"])


def downgrade():
    op.drop_index("ix_sensor_pairing_tokens_expires_at", table_name="sensor_pairing_tokens")
    op.drop_index("ix_sensor_pairing_tokens_sensor_id", table_name="sensor_pairing_tokens")
    op.drop_table("sensor_pairing_tokens")
