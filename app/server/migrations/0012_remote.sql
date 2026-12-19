-- 0.9.3: Fernwartung über MeshCentral
ALTER TABLE organizations ADD COLUMN mesh_group_id text NOT NULL DEFAULT '';
ALTER TABLE organizations ADD COLUMN remote_enabled boolean NOT NULL DEFAULT true;

-- Geräte in der MeshCentral-Gerätegruppe einer Organisation (Abbild, vom Worker abgeglichen)
CREATE TABLE remote_nodes (
    node_id          text PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name             text NOT NULL DEFAULT '',
    os               text NOT NULL DEFAULT '',
    ip               text NOT NULL DEFAULT '',
    online           boolean NOT NULL DEFAULT false,
    last_seen_at     timestamptz,
    agent_id         bigint REFERENCES agents(id) ON DELETE SET NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX remote_nodes_org ON remote_nodes (organization_id);
CREATE UNIQUE INDEX remote_nodes_agent ON remote_nodes (agent_id) WHERE agent_id IS NOT NULL;

CREATE TABLE remote_sessions (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    node_id          text NOT NULL,
    node_name        text NOT NULL DEFAULT '',
    agent_id         bigint REFERENCES agents(id) ON DELETE SET NULL,
    ticket_id        bigint REFERENCES tickets(id) ON DELETE SET NULL,
    user_id          bigint REFERENCES users(id) ON DELETE SET NULL,
    user_label       text NOT NULL DEFAULT '',
    public_id        text NOT NULL DEFAULT '',
    reason           text NOT NULL DEFAULT '',
    started_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    ended_at         timestamptz,
    ended_by         text NOT NULL DEFAULT ''
);
CREATE INDEX remote_sessions_org ON remote_sessions (organization_id, started_at DESC);
CREATE INDEX remote_sessions_open ON remote_sessions (expires_at) WHERE ended_at IS NULL;
