-- Neacon Server 0.9.1: Aufträge an Agenten – zunächst nur „Netzwerkscan“ (begrenzt, mit Ablaufzeit und Audit)

CREATE TABLE agent_jobs (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id         bigint NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    kind             text NOT NULL CHECK (kind IN ('scan')),
    payload          jsonb NOT NULL DEFAULT '{}',
    state            text NOT NULL DEFAULT 'queued'
                     CHECK (state IN ('queued', 'running', 'done', 'failed', 'expired', 'cancelled')),
    progress         jsonb NOT NULL DEFAULT '{}',
    result           jsonb NOT NULL DEFAULT '{}',
    error            text NOT NULL DEFAULT '',
    created_by       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    started_at       timestamptz,
    finished_at      timestamptz,
    expires_at       timestamptz NOT NULL
);
CREATE INDEX agent_jobs_agent ON agent_jobs (agent_id, state);
CREATE INDEX agent_jobs_org ON agent_jobs (organization_id, created_at DESC);
