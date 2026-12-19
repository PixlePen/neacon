-- 0.9.4: Software-Inventar, Update-Status, Agent-Selbstaktualisierung, SNMP-Traps
CREATE TABLE agent_software (
    agent_id   bigint NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    name       text NOT NULL,
    version    text NOT NULL DEFAULT '',
    publisher  text NOT NULL DEFAULT '',
    installed  text NOT NULL DEFAULT ''
);
CREATE INDEX agent_software_agent ON agent_software (agent_id);
CREATE INDEX agent_software_name ON agent_software (lower(name));

ALTER TABLE agents ADD COLUMN software_hash text NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN software_at timestamptz;
ALTER TABLE agents ADD COLUMN software_count integer NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN software_refresh boolean NOT NULL DEFAULT false;
ALTER TABLE agents ADD COLUMN update_status jsonb;
ALTER TABLE agents ADD COLUMN updates_at timestamptz;
ALTER TABLE agents ADD COLUMN security_since timestamptz;
ALTER TABLE agents ADD COLUMN reboot_since timestamptz;
-- Selbstaktualisierung
ALTER TABLE agents ADD COLUMN update_requested_at timestamptz;
ALTER TABLE agents ADD COLUMN update_offered_at timestamptz;
ALTER TABLE agents ADD COLUMN update_state text NOT NULL DEFAULT '';
ALTER TABLE organizations ADD COLUMN agent_auto_update boolean NOT NULL DEFAULT true;

CREATE TABLE snmp_traps (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    monitor_id       bigint REFERENCES monitors(id) ON DELETE CASCADE,
    source_ip        text NOT NULL,
    trap_oid         text NOT NULL DEFAULT '',
    summary          text NOT NULL DEFAULT '',
    received_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX snmp_traps_monitor ON snmp_traps (monitor_id, received_at DESC);
