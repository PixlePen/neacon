-- Neacon Server 0.9.1: Vorlagen für Gerätetypen (Dienste + Schwellwerte, automatisch oder manuell zugewiesen)

CREATE TABLE agent_templates (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name             text NOT NULL,
    description      text NOT NULL DEFAULT '',
    auto_platform    text NOT NULL DEFAULT '' CHECK (auto_platform IN ('', 'windows', 'linux')),
    services         text[] NOT NULL DEFAULT '{}',
    created_by       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX agent_templates_name ON agent_templates (organization_id, lower(name));

CREATE TABLE agent_template_links (
    agent_id     bigint NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    template_id  bigint NOT NULL REFERENCES agent_templates(id) ON DELETE CASCADE,
    PRIMARY KEY (agent_id, template_id)
);

ALTER TABLE metric_triggers ADD COLUMN template_id bigint REFERENCES agent_templates(id) ON DELETE CASCADE;
ALTER TABLE metric_triggers ADD CONSTRAINT metric_triggers_one_scope CHECK (agent_id IS NULL OR template_id IS NULL);
DROP INDEX metric_triggers_scope;
CREATE UNIQUE INDEX metric_triggers_scope ON metric_triggers
    (organization_id, COALESCE(agent_id, 0), COALESCE(template_id, 0), metric, selector);
