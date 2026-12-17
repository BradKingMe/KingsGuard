"""persist bounded sensor outbox health"""

import sqlalchemy as sa
from alembic import op

revision = "20261126_sensor_outbox_health"
down_revision = "01325a017c71"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("sensors") as batch_op:
        batch_op.add_column(sa.Column("outbox_events", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("outbox_bytes", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("outbox_capacity_bytes", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("outbox_batches", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("outbox_error", sa.String(length=30), nullable=True))
        batch_op.add_column(sa.Column("outbox_reported_at", sa.DateTime(timezone=True), nullable=True))


def downgrade():
    with op.batch_alter_table("sensors") as batch_op:
        batch_op.drop_column("outbox_reported_at")
        batch_op.drop_column("outbox_error")
        batch_op.drop_column("outbox_batches")
        batch_op.drop_column("outbox_capacity_bytes")
        batch_op.drop_column("outbox_bytes")
        batch_op.drop_column("outbox_events")
