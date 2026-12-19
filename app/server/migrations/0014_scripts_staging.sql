-- 0.9.4 (Teil 2): gestaffelte Agent-Updates, Traps über Agenten, Skriptbibliothek
ALTER TABLE agents ADD COLUMN version_changed_at timestamptz;
ALTER TABLE organizations ADD COLUMN agent_pilot_id bigint REFERENCES agents(id) ON DELETE SET NULL;
ALTER TABLE snmp_traps ADD COLUMN agent_id bigint REFERENCES agents(id) ON DELETE SET NULL;
ALTER TABLE organizations ADD COLUMN traps_enabled boolean NOT NULL DEFAULT true;

-- Skriptbibliothek
ALTER TABLE organizations ADD COLUMN scripts_enabled boolean NOT NULL DEFAULT false;
CREATE TABLE scripts (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name             text NOT NULL,
    description      text NOT NULL DEFAULT '',
    shell            text NOT NULL CHECK (shell IN ('powershell', 'cmd', 'bash', 'sh')),
    body             text NOT NULL,
    timeout_seconds  integer NOT NULL DEFAULT 300 CHECK (timeout_seconds BETWEEN 5 AND 3600),
    created_by       text NOT NULL DEFAULT '',
    updated_by       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name)
);
CREATE TABLE script_runs (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    script_id        bigint REFERENCES scripts(id) ON DELETE SET NULL,
    script_name      text NOT NULL,
    agent_id         bigint REFERENCES agents(id) ON DELETE CASCADE,
    job_id           bigint,
    ticket_id        bigint REFERENCES tickets(id) ON DELETE SET NULL,
    started_by       text NOT NULL DEFAULT '',
    body_sha256      text NOT NULL DEFAULT '',
    state            text NOT NULL DEFAULT 'wartet' CHECK (state IN ('wartet', 'läuft', 'fertig', 'fehler', 'abgelaufen', 'abgelehnt')),
    exit_code        integer,
    output           text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    finished_at      timestamptz
);
CREATE INDEX script_runs_org ON script_runs (organization_id, created_at DESC);
CREATE INDEX script_runs_agent ON script_runs (agent_id, created_at DESC);
ALTER TABLE agent_jobs DROP CONSTRAINT IF EXISTS agent_jobs_kind_check;
ALTER TABLE agent_jobs ADD CONSTRAINT agent_jobs_kind_check CHECK (kind IN ('scan', 'script'));
ALTER TABLE agents ADD COLUMN scripts_state text NOT NULL DEFAULT '';
