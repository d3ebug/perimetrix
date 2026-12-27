"""dns intelligence, tls analysis, cloud assets, third parties, bimi and dane

Revision ID: 7c3e91ab5d20
Revises: c1d2e3f4a5b6
Create Date: 2026-12-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "7c3e91ab5d20"
down_revision: str | None = "c1d2e3f4a5b6"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "domain_posture", sa.Column("bimi", sa.VARCHAR(length=500), nullable=True)
    )
    op.add_column(
        "domain_posture", sa.Column("bimi_logo", sa.VARCHAR(length=500), nullable=True)
    )
    op.add_column(
        "domain_posture",
        sa.Column("bimi_authority", sa.VARCHAR(length=500), nullable=True),
    )
    op.add_column(
        "domain_posture",
        sa.Column(
            "dane_exchanges",
            sa.JSON(),
            server_default=sa.text("'[]'::json"),
            nullable=False,
        ),
    )
    op.alter_column("domain_posture", "dane_exchanges", server_default=None)

    op.create_table(
        "dns_intel_hosts",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("scan_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("host", sa.VARCHAR(length=500), nullable=False),
        sa.Column("zone", sa.VARCHAR(length=500), nullable=True),
        sa.Column("a", sa.JSON(), nullable=False),
        sa.Column("aaaa", sa.JSON(), nullable=False),
        sa.Column("cname_chain", sa.JSON(), nullable=False),
        sa.Column("ptr", sa.JSON(), nullable=False),
        sa.Column("tier", sa.VARCHAR(length=16), nullable=False),
        sa.Column("tier_reason", sa.VARCHAR(length=16), nullable=False),
        sa.Column("provider", sa.VARCHAR(length=120), nullable=True),
        sa.Column("asn", sa.BIGINT(), nullable=True),
        sa.Column("asn_org", sa.VARCHAR(length=255), nullable=True),
        sa.Column("dangling", sa.BOOLEAN(), nullable=False),
        sa.Column("dangling_target", sa.VARCHAR(length=500), nullable=True),
        sa.Column("discovered_at", postgresql.TIMESTAMP(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name="dns_intel_hosts_scan_id_fkey",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name="dns_intel_hosts_target_id_fkey",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"], name="dns_intel_hosts_project_id_fkey"
        ),
        sa.PrimaryKeyConstraint("id", name="dns_intel_hosts_pkey"),
    )

    op.create_index("ix_dns_intel_hosts_scan_id", "dns_intel_hosts", ["scan_id"])

    op.create_index("ix_dns_intel_hosts_target_id", "dns_intel_hosts", ["target_id"])

    op.create_index("ix_dns_intel_hosts_project_id", "dns_intel_hosts", ["project_id"])

    op.create_index("ix_dns_intel_hosts_host", "dns_intel_hosts", ["host"])

    op.create_index("ix_dns_intel_hosts_tier", "dns_intel_hosts", ["tier"])

    op.create_index("ix_dns_intel_hosts_dangling", "dns_intel_hosts", ["dangling"])

    op.create_table(
        "tls_endpoints",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("scan_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("host", sa.VARCHAR(length=500), nullable=False),
        sa.Column("port", sa.INTEGER(), nullable=False),
        sa.Column("ip", sa.VARCHAR(length=45), nullable=True),
        sa.Column("reached", sa.BOOLEAN(), nullable=False),
        sa.Column("tls_version", sa.VARCHAR(length=20), nullable=True),
        sa.Column("cipher", sa.VARCHAR(length=120), nullable=True),
        sa.Column("versions", sa.JSON(), nullable=False),
        sa.Column("weak_ciphers", sa.JSON(), nullable=False),
        sa.Column("insecure_ciphers", sa.JSON(), nullable=False),
        sa.Column("subject_cn", sa.VARCHAR(length=500), nullable=True),
        sa.Column("sans", sa.JSON(), nullable=False),
        sa.Column("issuer", sa.VARCHAR(length=500), nullable=True),
        sa.Column("signature_algorithm", sa.VARCHAR(length=60), nullable=True),
        sa.Column("fingerprint", sa.VARCHAR(length=80), nullable=True),
        sa.Column("not_before", postgresql.TIMESTAMP(timezone=True), nullable=True),
        sa.Column("not_after", postgresql.TIMESTAMP(timezone=True), nullable=True),
        sa.Column("days_left", sa.INTEGER(), nullable=True),
        sa.Column("self_signed", sa.BOOLEAN(), nullable=False),
        sa.Column("wildcard", sa.BOOLEAN(), nullable=False),
        sa.Column("grade", sa.VARCHAR(length=2), nullable=False),
        sa.Column("issues", sa.JSON(), nullable=False),
        sa.Column("source", sa.VARCHAR(length=16), nullable=False),
        sa.Column("discovered_at", postgresql.TIMESTAMP(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name="tls_endpoints_scan_id_fkey",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name="tls_endpoints_target_id_fkey",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"], name="tls_endpoints_project_id_fkey"
        ),
        sa.PrimaryKeyConstraint("id", name="tls_endpoints_pkey"),
    )

    op.create_index("ix_tls_endpoints_scan_id", "tls_endpoints", ["scan_id"])

    op.create_index("ix_tls_endpoints_target_id", "tls_endpoints", ["target_id"])

    op.create_index("ix_tls_endpoints_project_id", "tls_endpoints", ["project_id"])

    op.create_index("ix_tls_endpoints_host", "tls_endpoints", ["host"])

    op.create_index("ix_tls_endpoints_grade", "tls_endpoints", ["grade"])

    op.create_table(
        "cloud_assets",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("scan_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("host", sa.VARCHAR(length=500), nullable=False),
        sa.Column("provider", sa.VARCHAR(length=120), nullable=False),
        sa.Column("service", sa.VARCHAR(length=120), nullable=False),
        sa.Column("resource_type", sa.VARCHAR(length=32), nullable=False),
        sa.Column("shielded", sa.BOOLEAN(), nullable=False),
        sa.Column("shield", sa.VARCHAR(length=120), nullable=True),
        sa.Column("origin_exposed", sa.BOOLEAN(), nullable=False),
        sa.Column("load_balancer", sa.VARCHAR(length=120), nullable=True),
        sa.Column("storage", sa.VARCHAR(length=120), nullable=True),
        sa.Column("ips", sa.JSON(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("discovered_at", postgresql.TIMESTAMP(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name="cloud_assets_scan_id_fkey",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name="cloud_assets_target_id_fkey",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"], name="cloud_assets_project_id_fkey"
        ),
        sa.PrimaryKeyConstraint("id", name="cloud_assets_pkey"),
    )

    op.create_index("ix_cloud_assets_scan_id", "cloud_assets", ["scan_id"])

    op.create_index("ix_cloud_assets_target_id", "cloud_assets", ["target_id"])

    op.create_index("ix_cloud_assets_project_id", "cloud_assets", ["project_id"])

    op.create_index("ix_cloud_assets_host", "cloud_assets", ["host"])

    op.create_index("ix_cloud_assets_provider", "cloud_assets", ["provider"])

    op.create_index("ix_cloud_assets_resource_type", "cloud_assets", ["resource_type"])

    op.create_index(
        "ix_cloud_assets_origin_exposed", "cloud_assets", ["origin_exposed"]
    )

    op.create_table(
        "third_party_vendors",
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("scan_id", sa.UUID(), nullable=False),
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("project_id", sa.UUID(), nullable=False),
        sa.Column("service", sa.VARCHAR(length=120), nullable=False),
        sa.Column("category", sa.VARCHAR(length=32), nullable=False),
        sa.Column("risk", sa.VARCHAR(length=8), nullable=False),
        sa.Column("tenant", sa.BOOLEAN(), nullable=False),
        sa.Column("domains", sa.JSON(), nullable=False),
        sa.Column("sources", sa.JSON(), nullable=False),
        sa.Column("seen_on", sa.JSON(), nullable=False),
        sa.Column("url", sa.VARCHAR(length=500), nullable=True),
        sa.Column("status_code", sa.INTEGER(), nullable=True),
        sa.Column("discovered_at", postgresql.TIMESTAMP(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["scan_id"],
            ["scans.id"],
            name="third_party_vendors_scan_id_fkey",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["targets.id"],
            name="third_party_vendors_target_id_fkey",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["project_id"], ["projects.id"], name="third_party_vendors_project_id_fkey"
        ),
        sa.PrimaryKeyConstraint("id", name="third_party_vendors_pkey"),
    )

    op.create_index(
        "ix_third_party_vendors_scan_id", "third_party_vendors", ["scan_id"]
    )

    op.create_index(
        "ix_third_party_vendors_target_id", "third_party_vendors", ["target_id"]
    )

    op.create_index(
        "ix_third_party_vendors_project_id", "third_party_vendors", ["project_id"]
    )

    op.create_index(
        "ix_third_party_vendors_service", "third_party_vendors", ["service"]
    )

    op.create_index(
        "ix_third_party_vendors_category", "third_party_vendors", ["category"]
    )

    op.create_index("ix_third_party_vendors_risk", "third_party_vendors", ["risk"])


def downgrade() -> None:
    op.drop_table("third_party_vendors")
    op.drop_table("cloud_assets")
    op.drop_table("tls_endpoints")
    op.drop_table("dns_intel_hosts")
    op.drop_column("domain_posture", "dane_exchanges")
    op.drop_column("domain_posture", "bimi_authority")
    op.drop_column("domain_posture", "bimi_logo")
    op.drop_column("domain_posture", "bimi")
