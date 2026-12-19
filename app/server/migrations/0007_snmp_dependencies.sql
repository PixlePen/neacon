-- Neacon Server 0.9.1: SNMP-Prüfungen, letzte Detailwerte je Dienst, Abhängigkeiten zwischen Hosts

ALTER TABLE monitors DROP CONSTRAINT IF EXISTS monitors_kind_check;
ALTER TABLE monitors ADD CONSTRAINT monitors_kind_check CHECK (kind IN ('http', 'tls', 'dns', 'snmp'));
ALTER TABLE monitors ADD COLUMN details jsonb NOT NULL DEFAULT '{}';

-- Übergeordneter Host (z. B. Router/Switch): fällt er aus, werden Ausfälle dahinter nicht einzeln gemeldet
ALTER TABLE assets ADD COLUMN parent_asset_id bigint REFERENCES assets(id) ON DELETE SET NULL;
ALTER TABLE assets ADD CONSTRAINT assets_parent_not_self CHECK (parent_asset_id IS NULL OR parent_asset_id <> id);
CREATE INDEX assets_parent ON assets (parent_asset_id) WHERE parent_asset_id IS NOT NULL;
