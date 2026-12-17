"""persist bounded sensor source-health reports"""

import sqlalchemy as sa
from alembic import op

revision = "20261215_sensor_source_health"
down_revision = "20261126_sensor_pairing"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("sensors") as batch_op:
        batch_op.add_column(sa.Column("source_kind", sa.String(length=24), nullable=True))
        batch_op.add_column(sa.Column("source_status", sa.String(length=20), nullable=True))
        batch_op.add_column(sa.Column("source_records", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("source_events", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("source_unsupported", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("source_rejected", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("source_rotation_gap", sa.Boolean(), nullable=True))
        batch_op.add_column(sa.Column("source_error", sa.String(length=30), nullable=True))
        batch_op.add_column(sa.Column("source_reported_at", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    with op.batch_alter_table("sensors") as batch_op:
        batch_op.drop_column("source_reported_at")
        batch_op.drop_column("source_error")
        batch_op.drop_column("source_rotation_gap")
        batch_op.drop_column("source_rejected")
        batch_op.drop_column("source_unsupported")
        batch_op.drop_column("source_events")
        batch_op.drop_column("source_records")
        batch_op.drop_column("source_status")
        batch_op.drop_column("source_kind")
