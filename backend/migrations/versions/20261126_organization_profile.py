"""add the single-organization workspace profile"""

import sqlalchemy as sa
from alembic import op

revision = "20261126_organization_profile"
down_revision = "20261126_sensor_outbox_health"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(length=40), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("id = 'default'", name="ck_single_organization_per_server"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.execute(
        sa.text(
            "INSERT INTO organizations (id, name, created_at) VALUES ('default', 'My organization', CURRENT_TIMESTAMP)"
        )
    )
    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column("organization_id", sa.String(length=40), nullable=False, server_default="default")
        )
        batch_op.create_foreign_key(
            "fk_users_organization_id_organizations", "organizations", ["organization_id"], ["id"]
        )
    with op.batch_alter_table("users") as batch_op:
        batch_op.alter_column("organization_id", server_default=None)


def downgrade():
    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_constraint("fk_users_organization_id_organizations", type_="foreignkey")
        batch_op.drop_column("organization_id")
    op.drop_table("organizations")
