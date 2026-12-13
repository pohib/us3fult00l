"""Match Nuclei findings to network services using the scanner-reported IP.

Revision ID: 0041_nuclei_resolved_ip_finding_links
Revises: 0040_finding_service_links
"""

from __future__ import annotations

from alembic import op

revision = "0041_nuclei_resolved_ip_links"
down_revision = "0040_finding_service_links"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Preserve exact IP + port + protocol matching while accepting Nuclei's
    # separately reported resolved IP for hostname-based web findings.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION sync_finding_network_service_links(
            target_engagement_id VARCHAR
        )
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
                    CASE
                        WHEN NULLIF(finding.finding_json #>> '{raw,ip}', '')
                             ~ '^[0-9a-fA-F:.]+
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
        $;
        """
    )
    # Re-evaluate historical findings as well as future inserts/asset additions.
    op.execute(
        """
        SELECT sync_finding_network_service_links(engagement_id)
        FROM engagements
        """
    )


def downgrade() -> None:
    # Remove only links that this revision could have added from hostname
    # findings using Nuclei's resolved IP; literal-IP correlations are retained.
    op.execute(
        """
        DELETE FROM finding_asset_links AS link
        USING engagement_findings AS finding
        WHERE link.engagement_id = finding.engagement_id
          AND link.finding_id = finding.finding_id
          AND link.relationship_type = 'observed_on_service'
          AND link.source_ref = 'finding:' || finding.finding_id
          AND finding.finding_json->>'source' LIKE 'nuclei%'
          AND finding.finding_json->>'host' !~ '^[0-9a-fA-F:.]+
        """
        CREATE OR REPLACE FUNCTION sync_finding_network_service_links(
            target_engagement_id VARCHAR
        )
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

                            THEN finding.finding_json #>> '{raw,ip}'
                        ELSE COALESCE(
                            substring(
                                finding.finding_json->>'matched_at'
                                FROM '^https?://(\\[[^]]+\\]|[^/:?#]+)'
                            ),
                            NULLIF(finding.finding_json->>'host', '')
                        )
                    END AS raw_host,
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


def downgrade() -> None:
    # Restore the previous literal-IP-only correlation behavior.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION sync_finding_network_service_links(
            target_engagement_id VARCHAR
        )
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

          AND finding.finding_json #>> '{raw,ip}' = link.evidence_json->>'host'
        """
    )
    # Restore the previous literal-IP-only correlation behavior.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION sync_finding_network_service_links(
            target_engagement_id VARCHAR
        )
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

                            THEN finding.finding_json #>> '{raw,ip}'
                        ELSE COALESCE(
                            substring(
                                finding.finding_json->>'matched_at'
                                FROM '^https?://(\\[[^]]+\\]|[^/:?#]+)'
                            ),
                            NULLIF(finding.finding_json->>'host', '')
                        )
                    END AS raw_host,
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


def downgrade() -> None:
    # Restore the previous literal-IP-only correlation behavior.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION sync_finding_network_service_links(
            target_engagement_id VARCHAR
        )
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
