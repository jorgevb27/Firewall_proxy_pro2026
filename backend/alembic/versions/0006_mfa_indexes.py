"""phase 8: MFA columns, event indexes

Revision ID: 0006
Revises: 0005
Create Date: 2026-10-31 15:00:00
"""

from alembic import op
import sqlalchemy as sa


revision = '0006'
down_revision = '0005'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column('users', sa.Column('mfa_enabled', sa.Boolean(), nullable=False, server_default=sa.false()))
    op.add_column('users', sa.Column('mfa_secret_enc', sa.Text(), nullable=True))
    op.add_column('users', sa.Column('mfa_last_step', sa.Integer(), nullable=True))
    op.add_column('users', sa.Column('mfa_recovery', sa.JSON(), nullable=False, server_default='[]'))
    op.create_index('ix_events_type_timestamp', 'events', ['type', 'timestamp'], unique=False)
    op.create_index('ix_events_ip_timestamp', 'events', ['ip', 'timestamp'], unique=False)


def downgrade() -> None:
    op.drop_index('ix_events_ip_timestamp', table_name='events')
    op.drop_index('ix_events_type_timestamp', table_name='events')
    op.drop_column('users', 'mfa_recovery')
    op.drop_column('users', 'mfa_last_step')
    op.drop_column('users', 'mfa_secret_enc')
    op.drop_column('users', 'mfa_enabled')
