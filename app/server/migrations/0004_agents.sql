-- Neacon Server 0.8.2: Neacon Agent (Registrierung, Identität, Heartbeat, Inventar, Standort-Probe)

CREATE TABLE agent_enrollments (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    code_hash        bytea NOT NULL UNIQUE,
    note             text NOT NULL DEFAULT '',
    probe_enabled    boolean NOT NULL DEFAULT true,
    created_by       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    used_at          timestamptz,
    used_by_agent    bigint
);

CREATE TABLE agents (
    id                bigserial PRIMARY KEY,
    organization_id   bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name              text NOT NULL,
    hostname          text NOT NULL DEFAULT '',
    platform          text NOT NULL DEFAULT '',          -- windows | linux
    os_name           text NOT NULL DEFAULT '',
    agent_version     text NOT NULL DEFAULT '',
    secret_hash       bytea NOT NULL,
    status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    online            boolean NOT NULL DEFAULT true,
    probe_enabled     boolean NOT NULL DEFAULT true,
    allowed_networks  text NOT NULL DEFAULT '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7',
    inventory         jsonb NOT NULL DEFAULT '{}',
    inventory_at      timestamptz,
    enrolled_at       timestamptz NOT NULL DEFAULT now(),
    enrolled_by       text NOT NULL DEFAULT '',
    last_seen_at      timestamptz,
    last_ip           text NOT NULL DEFAULT '',
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX agents_org ON agents (organization_id);

ALTER TABLE assets ADD COLUMN probe_agent_id bigint REFERENCES agents(id) ON DELETE SET NULL;
ALTER TABLE monitors ADD COLUMN probe_agent_id bigint REFERENCES agents(id) ON DELETE SET NULL;
CREATE INDEX assets_probe ON assets (probe_agent_id) WHERE probe_agent_id IS NOT NULL;
CREATE INDEX monitors_probe ON monitors (probe_agent_id) WHERE probe_agent_id IS NOT NULL;

ALTER TABLE events ADD COLUMN agent_id bigint REFERENCES agents(id) ON DELETE CASCADE;
