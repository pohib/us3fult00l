"""Persist exact Finding-to-network-service correlations.

Revision ID: 0040_finding_network_service_links
Revises: 0039_network_service_assets
"""

from __future__ import annotations

from alembic import op

revision = "0040_finding_service_links"
down_revision = "0039_network_service_assets"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE finding_asset_links (
            link_id VARCHAR(36) PRIMARY KEY,
            engagement_id VARCHAR(36) NOT NULL,
            finding_id VARCHAR(24) NOT NULL,
            asset_id VARCHAR(36) NOT NULL,
            relationship_type VARCHAR(32) NOT NULL,
            source VARCHAR(128) NOT NULL,
            source_ref VARCHAR(512) NOT NULL,
            confidence VARCHAR(16) NOT NULL,
            evidence_json JSONB NOT NULL,
            observed_at TIMESTAMPTZ NOT NULL,
            created_at TIMESTAMPTZ NOT NULL,
            created_by VARCHAR(256) NOT NULL,
            CONSTRAINT uq_finding_asset_links_identity UNIQUE (
                engagement_id, finding_id, asset_id, relationship_type, source_ref
            ),
            CONSTRAINT fk_finding_asset_links_finding FOREIGN KEY (
                engagement_id, finding_id
            ) REFERENCES engagement_findings (engagement_id, finding_id)
                ON DELETE CASCADE,
            CONSTRAINT fk_finding_asset_links_asset FOREIGN KEY (
                engagement_id, asset_id
            ) REFERENCES engagement_assets (engagement_id, asset_id)
                ON DELETE CASCADE,
            CONSTRAINT ck_finding_asset_links_type CHECK (
                relationship_type IN ('observed_on_service')
            ),
            CONSTRAINT ck_finding_asset_links_confidence CHECK (
                confidence IN ('high', 'medium', 'low', 'unverified')
            )
        )
        """
    )
    op.execute(
        """
        CREATE INDEX ix_finding_asset_links_engagement_asset
        ON finding_asset_links (engagement_id, asset_id)
        """
    )
    op.execute(
        """
        CREATE FUNCTION sync_finding_network_service_links(target_engagement_id VARCHAR)
        RETURNS VOID LANGUAGE plpgsql AS $$
        BEGIN
            INSERT INTO finding_asset_links (
                link_id, engagement_id, finding_id, asset_id, relationship_type,
                source, source_ref, confidence, evidence_json, observed_at,
                created_at, created_by
            )
            SELECT
                gen_random_uuid()::text,
                finding.engagement_id,
                finding.finding_id,
                asset.asset_id,
                'observed_on_service',
                COALESCE(NULLIF(finding.finding_json->>'source', ''), 'scanner'),
                'finding:' || finding.finding_id,
                'unverified',
                jsonb_build_object(
                    'host', target.host_value,
                    'port', target.port_value,
                    'protocol', target.protocol_value,
                    'matched_at', finding.finding_json->>'matched_at',
                    'match_method', 'exact_ip_port_protocol',
                    'inference', false
                ),
                finding.last_seen,
                CURRENT_TIMESTAMP,
                'aptt'
            FROM engagement_findings AS finding
            CROSS JOIN LATERAL (
                SELECT
                    COALESCE(
                        substring(
                            finding.finding_json->>'matched_at'
                            FROM '^https?://(\\[[^]]+\\]|[^/:?#]+)'
                        ),
                        NULLIF(finding.finding_json->>'host', '')
                    ) AS raw_host,
                    COALESCE(
                        substring(
                            finding.finding_json->>'matched_at'
                            FROM '^https?://(?:\\[[^]]+\\]|[^/:?#]+):([0-9]+)'
                        )::INTEGER,
                        NULLIF(finding.finding_json->>'port', '')::INTEGER,
                        CASE
                            WHEN finding.finding_json->>'matched_at' ~* '^https://' THEN 443
                            WHEN finding.finding_json->>'matched_at' ~* '^http://' THEN 80
                            ELSE NULL
                        END
                    ) AS port_value,
                    CASE
                        WHEN lower(finding.finding_json->>'matched_at') LIKE 'http://%'
                          OR lower(finding.finding_json->>'matched_at') LIKE 'https://%'
                            THEN 'tcp'
                        WHEN lower(finding.finding_json #>> '{raw,protocol}')
                             IN ('tcp', 'udp', 'sctp')
                            THEN lower(finding.finding_json #>> '{raw,protocol}')
                        ELSE NULL
                    END AS protocol_value
            ) AS parsed
            CROSS JOIN LATERAL (
                SELECT
                    CASE
                        WHEN parsed.raw_host LIKE '[%]' THEN
                            lower(substr(parsed.raw_host, 2, length(parsed.raw_host) - 2))
                        ELSE lower(parsed.raw_host)
                    END AS host_value,
                    parsed.port_value,
                    parsed.protocol_value
            ) AS target
            JOIN assets AS asset
              ON asset.asset_type = 'network_service'
             AND asset.project_id = (
                 SELECT project_id FROM engagements
                 WHERE engagement_id = finding.engagement_id
             )
             AND split_part(asset.canonical_value, '://', 1) = target.protocol_value
             AND substring(asset.canonical_value FROM '://(.*):[0-9]+$') =
                 CASE
                     WHEN target.host_value LIKE '%:%' THEN '[' || target.host_value || ']'
                     ELSE target.host_value
                 END
             AND substring(asset.canonical_value FROM ':([0-9]+)$')::INTEGER =
                 target.port_value
            JOIN engagement_assets AS membership
              ON membership.engagement_id = finding.engagement_id
             AND membership.asset_id = asset.asset_id
            WHERE finding.engagement_id = target_engagement_id
              AND target.host_value IS NOT NULL
              AND target.port_value BETWEEN 1 AND 65535
              AND target.protocol_value IN ('tcp', 'udp', 'sctp')
              AND target.host_value ~ '^[0-9a-fA-F:.]+$'
            ON CONFLICT (
                engagement_id, finding_id, asset_id, relationship_type, source_ref
            ) DO NOTHING;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION finding_asset_links_after_finding() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            PERFORM sync_finding_network_service_links(NEW.engagement_id);
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE FUNCTION finding_asset_links_after_asset() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM assets
                WHERE asset_id = NEW.asset_id AND asset_type = 'network_service'
            ) THEN
                RETURN NEW;
            END IF;
            PERFORM sync_finding_network_service_links(NEW.engagement_id);
            RETURN NEW;
        END;
        $$;
        """
    )
    op.execute(
        """
        CREATE TRIGGER engagement_findings_sync_network_services
        AFTER INSERT OR UPDATE OF finding_json ON engagement_findings
        FOR EACH ROW EXECUTE FUNCTION finding_asset_links_after_finding()
        """
    )
    op.execute(
        """
        CREATE TRIGGER engagement_assets_sync_network_services
        AFTER INSERT ON engagement_assets
        FOR EACH ROW EXECUTE FUNCTION finding_asset_links_after_asset()
        """
    )
    op.execute(
        """
        SELECT sync_finding_network_service_links(engagement_id)
        FROM engagements
        """
    )


def downgrade() -> None:
    op.execute(
        "DROP TRIGGER IF EXISTS engagement_assets_sync_network_services ON engagement_assets"
    )
    op.execute(
        "DROP TRIGGER IF EXISTS engagement_findings_sync_network_services ON engagement_findings"
    )
    op.execute("DROP FUNCTION IF EXISTS finding_asset_links_after_asset()")
    op.execute("DROP FUNCTION IF EXISTS finding_asset_links_after_finding()")
    op.execute("DROP FUNCTION IF EXISTS sync_finding_network_service_links(VARCHAR)")
    op.execute("DROP INDEX IF EXISTS ix_finding_asset_links_engagement_asset")
    op.execute("DROP TABLE IF EXISTS finding_asset_links")
