"""users.token_version so password changes revoke outstanding JWTs

Existing sessions keep working until the user changes or resets a password,
which increments the column. Tokens without the claim are treated as version 0.

Revision ID: 0009_token_version
Revises: 0008_password_resets
"""
from alembic import op
import sqlalchemy as sa


revision = '0009_token_version'
down_revision = '0008_password_resets'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        'users',
        sa.Column('token_version', sa.Integer(), nullable=False, server_default='0'),
    )


def downgrade():
    op.drop_column('users', 'token_version')
