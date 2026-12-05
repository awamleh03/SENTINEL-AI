"""platform API rate-limit buckets shared across gunicorn workers

Stores hashed (scope, identity) counters in the database so two workers
behind the same SQLite/Postgres file share one limit. The raw IP is never
written.

Revision ID: 0010_api_rate_buckets
Revises: 0009_token_version
"""
from alembic import op
import sqlalchemy as sa


revision = '0010_api_rate_buckets'
down_revision = '0009_token_version'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'api_rate_buckets',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('bucket_key', sa.String(length=64), nullable=False),
        sa.Column('window_start', sa.Integer(), nullable=False),
        sa.Column('count', sa.Integer(), nullable=False, server_default='0'),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('bucket_key', 'window_start', name='uq_api_rate_bucket'),
    )
    op.create_index('ix_api_rate_buckets_bucket_key', 'api_rate_buckets', ['bucket_key'])


def downgrade():
    op.drop_index('ix_api_rate_buckets_bucket_key', table_name='api_rate_buckets')
    op.drop_table('api_rate_buckets')
