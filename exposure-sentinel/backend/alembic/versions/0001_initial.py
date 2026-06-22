"""Initial schema.

Revision ID: 0001_initial
Revises:
Create Date: 2025-01-01 00:00:00
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("retention_days", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("scan_quota_per_week", sa.Integer(), nullable=False, server_default="10"),
    )

    op.create_table(
        "users",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("email", sa.String(255), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("full_name", sa.String(255), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.true()),
        sa.Column("is_superadmin", sa.Boolean(), server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
    )

    op.create_table(
        "user_organizations",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.String(64), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("org_id", sa.String(64), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("role", sa.Enum("admin", "analyst", "viewer", name="user_role"), nullable=False),
        sa.UniqueConstraint("user_id", "org_id", name="uq_user_org"),
    )

    op.create_table(
        "verified_domains",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("org_id", sa.String(64), nullable=False, index=True),
        sa.Column("domain", sa.String(255), nullable=False, index=True),
        sa.Column(
            "status",
            sa.Enum("pending", "verified", "failed", "removed", name="domain_status"),
            server_default="pending",
        ),
        sa.Column("added_by_user_id", sa.String(64), nullable=False),
        sa.Column("added_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.UniqueConstraint("org_id", "domain", name="uq_org_domain"),
    )

    op.create_table(
        "domain_verification_challenges",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("domain_id", sa.Integer(), sa.ForeignKey("verified_domains.id", ondelete="CASCADE"), nullable=False),
        sa.Column("challenge_token", sa.String(128), nullable=False),
        sa.Column("txt_record_name", sa.String(255), nullable=False),
        sa.Column("txt_record_value", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0"),
    )

    op.create_table(
        "authorized_emails",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("org_id", sa.String(64), nullable=False, index=True),
        sa.Column("email", sa.String(255), nullable=False, index=True),
        sa.Column("added_by_user_id", sa.String(64), nullable=False),
        sa.Column("added_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("investigation_reason", sa.Text(), nullable=False),
        sa.UniqueConstraint("org_id", "email", name="uq_org_email"),
    )

    op.create_table(
        "scans",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False, index=True),
        sa.Column("initiated_by_user_id", sa.String(64), nullable=False),
        sa.Column("scope", sa.Text(), nullable=False),
        sa.Column("investigation_reason", sa.Text(), nullable=False),
        sa.Column(
            "status",
            sa.Enum("queued", "running", "succeeded", "failed", "cancelled", name="scan_status"),
            server_default="queued",
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("records_found", sa.Integer(), server_default="0"),
        sa.Column("new_records", sa.Integer(), server_default="0"),
        sa.Column("error", sa.Text(), nullable=True),
    )

    op.create_table(
        "exposure_records",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False, index=True),
        sa.Column("scan_id", sa.String(64), sa.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True),
        sa.Column("email", sa.String(255), nullable=False, index=True),
        sa.Column("username", sa.String(255), nullable=True),
        sa.Column("domain", sa.String(255), nullable=True, index=True),
        sa.Column("source_name", sa.String(255), nullable=False),
        sa.Column("data_well_id", sa.String(64), nullable=True, index=True),
        sa.Column("password_masked", sa.String(255), nullable=True),
        sa.Column("has_password", sa.Boolean(), server_default=sa.false()),
        sa.Column("has_password_hash", sa.Boolean(), server_default=sa.false()),
        sa.Column("exposed_fields", sa.Text(), nullable=False),
        sa.Column("breach_date", sa.DateTime(timezone=True), nullable=True),
        sa.Column("discovered_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column(
            "severity",
            sa.Enum("critical", "high", "medium", "low", "info", name="severity"),
            nullable=False,
        ),
        sa.Column("severity_score", sa.Integer(), server_default="0"),
        sa.Column("is_new", sa.Boolean(), server_default=sa.false()),
        sa.Column("account_active", sa.Boolean(), nullable=True),
        sa.Column("mfa_enabled", sa.Boolean(), nullable=True),
        sa.Column("is_privileged", sa.Boolean(), nullable=True),
    )

    op.create_table(
        "incidents",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("org_id", sa.String(64), nullable=False, index=True),
        sa.Column("scan_id", sa.String(64), sa.ForeignKey("scans.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_by_user_id", sa.String(64), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column(
            "severity",
            sa.Enum("critical", "high", "medium", "low", "info", name="severity"),
            nullable=False,
        ),
        sa.Column("recommendations", sa.Text(), nullable=False),
        sa.Column("status", sa.String(32), server_default="open"),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )

    op.create_table(
        "dehashed_api_key_refs",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("org_id", sa.String(64), nullable=False, unique=True, index=True),
        sa.Column("masked", sa.String(64), nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("created_by_user_id", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("last_validated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_validation_status", sa.String(64), nullable=True),
        sa.Column("is_active", sa.Boolean(), server_default=sa.true()),
        sa.Column(
            "replaced_by_ref_id",
            sa.Integer(),
            sa.ForeignKey("dehashed_api_key_refs.id", ondelete="SET NULL"),
            nullable=True,
        ),
    )

    op.create_table(
        "audit_events",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("ts", sa.DateTime(timezone=True), server_default=sa.func.now(), index=True),
        sa.Column(
            "event_type",
            sa.Enum(
                "api_key.created", "api_key.validated", "api_key.replaced",
                "api_key.removed", "api_key.test_connection",
                "domain.registered", "domain.verified", "domain.removed",
                "scan.started", "scan.completed", "scan.failed",
                "incident.created", "alert.sent",
                "rbac.denied", "rate.limited",
                name="audit_event_type",
            ),
            nullable=False,
            index=True,
        ),
        sa.Column("org_id", sa.String(64), nullable=False, index=True),
        sa.Column("actor_user_id", sa.String(64), nullable=False),
        sa.Column("actor_email", sa.String(255), nullable=False),
        sa.Column("actor_roles", sa.String(255), nullable=False),
        sa.Column("api_key_masked", sa.String(64), nullable=True),
        sa.Column("api_key_fingerprint", sa.String(64), nullable=True),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("error_category", sa.String(64), nullable=True),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("request_id", sa.String(64), nullable=True),
        sa.Column("ip_address", sa.String(64), nullable=True),
        sa.Column("user_agent", sa.String(255), nullable=True),
    )


def downgrade() -> None:
    for t in (
        "audit_events",
        "dehashed_api_key_refs",
        "incidents",
        "exposure_records",
        "scans",
        "authorized_emails",
        "domain_verification_challenges",
        "verified_domains",
        "user_organizations",
        "users",
        "organizations",
    ):
        op.drop_table(t)
    for enum_name in (
        "audit_event_type",
        "severity",
        "scan_status",
        "domain_status",
        "user_role",
    ):
        op.execute(f"DROP TYPE IF EXISTS {enum_name}")
