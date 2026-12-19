-- Neacon Server 0.9.0: Agent-Metriken (Zeitreihen + Verdichtung), überwachte Dienste, Trigger

-- Rohwerte: eine Zeile pro Agent und Messzeitpunkt, Werte als {schlüssel: zahl}
CREATE TABLE metric_samples (
    agent_id  bigint NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    ts        timestamptz NOT NULL,
    data      jsonb NOT NULL,
    PRIMARY KEY (agent_id, ts)
);

-- Verdichtung: level 'h' (Stunde) und 'd' (Tag); data = {schlüssel: [mittel, min, max]}
CREATE TABLE metric_rollups (
    agent_id  bigint NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    level     char(1) NOT NULL CHECK (level IN ('h', 'd')),
    bucket    timestamptz NOT NULL,
    data      jsonb NOT NULL,
    PRIMARY KEY (agent_id, level, bucket)
);

CREATE TABLE metric_rollup_state (
    level      char(1) PRIMARY KEY,
    done_until timestamptz NOT NULL
);

ALTER TABLE agents ADD COLUMN watched_services text[] NOT NULL DEFAULT '{}';
ALTER TABLE agents ADD COLUMN last_metrics jsonb NOT NULL DEFAULT '{}';
ALTER TABLE agents ADD COLUMN metrics_at timestamptz;

-- Trigger: Schwellwert + Dauer. agent_id NULL = gilt für alle Agenten der Organisation;
-- ein agentenspezifischer Trigger mit gleicher Metrik und Auswahl ersetzt den allgemeinen.
CREATE TABLE metric_triggers (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id         bigint REFERENCES agents(id) ON DELETE CASCADE,
    metric           text NOT NULL CHECK (metric IN ('cpu', 'mem', 'disk', 'service')),
    selector         text NOT NULL DEFAULT '*',
    warn_threshold   double precision,
    crit_threshold   double precision,
    duration_seconds integer NOT NULL DEFAULT 300 CHECK (duration_seconds BETWEEN 0 AND 86400),
    enabled          boolean NOT NULL DEFAULT true,
    created_by       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX metric_triggers_scope ON metric_triggers (organization_id, COALESCE(agent_id, 0), metric, selector);

-- Bestätigter Zustand je Trigger, Agent und Subjekt (z. B. Laufwerk C:)
CREATE TABLE trigger_states (
    trigger_id  bigint NOT NULL REFERENCES metric_triggers(id) ON DELETE CASCADE,
    agent_id    bigint NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    subject     text NOT NULL,
    severity    text NOT NULL CHECK (severity IN ('warning', 'critical')),
    value       double precision,
    since       timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (trigger_id, agent_id, subject)
);
CREATE INDEX trigger_states_agent ON trigger_states (agent_id);

-- Wartungsfenster können jetzt auch einen Agenten betreffen
ALTER TABLE maintenance_windows ADD COLUMN agent_id bigint REFERENCES agents(id) ON DELETE CASCADE;
ALTER TABLE maintenance_windows DROP CONSTRAINT IF EXISTS maintenance_windows_check1;
ALTER TABLE maintenance_windows ADD CONSTRAINT maintenance_windows_one_target
    CHECK (num_nonnulls(asset_id, monitor_id, agent_id) <= 1);

-- Standard-Trigger für jede Organisation (bestehende und neue)
CREATE FUNCTION neacon_default_triggers(org bigint) RETURNS void LANGUAGE sql AS $$
    INSERT INTO metric_triggers (organization_id, metric, selector, warn_threshold, crit_threshold, duration_seconds, created_by)
    VALUES (org, 'cpu', '*', 90, 98, 600, 'Standard'),
           (org, 'mem', '*', 90, 97, 600, 'Standard'),
           (org, 'disk', '*', 85, 95, 300, 'Standard'),
           (org, 'service', '*', NULL, 1, 120, 'Standard')
    ON CONFLICT DO NOTHING;
$$;

CREATE FUNCTION neacon_org_defaults() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM neacon_default_triggers(NEW.id);
    RETURN NEW;
END;
$$;

CREATE TRIGGER organizations_default_triggers AFTER INSERT ON organizations
    FOR EACH ROW EXECUTE FUNCTION neacon_org_defaults();

SELECT neacon_default_triggers(id) FROM organizations;
