-- 1.1: SIEM – Sicherheitsereignisse der Agenten (Windows-Ereignisprotokoll, Linux-Journal, Syslog von Netzwerkgeräten)

ALTER TABLE organizations ADD COLUMN siem_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE organizations ADD COLUMN siem_settings jsonb NOT NULL DEFAULT '{}';

CREATE TABLE siem_events (
    id              bigserial PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id        bigint REFERENCES agents(id) ON DELETE CASCADE,  -- Gerät selbst bzw. Standort-Probe (Syslog)
    source_ip       text NOT NULL DEFAULT '',                       -- Syslog: absendendes Gerät
    at              timestamptz NOT NULL,                           -- Zeitpunkt laut Quelle
    received_at     timestamptz NOT NULL DEFAULT now(),
    kind            text NOT NULL,
    severity        text NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'notice', 'warning', 'critical')),
    user_name       text NOT NULL DEFAULT '',
    remote_addr     text NOT NULL DEFAULT '',                       -- Herkunft einer Anmeldung
    title           text NOT NULL,
    detail          jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX siem_events_org ON siem_events (organization_id, id DESC);
CREATE INDEX siem_events_rules ON siem_events (agent_id, kind, at);
CREATE INDEX siem_events_age ON siem_events (received_at);

-- Stand je sammelndem Agenten: wann zuletzt geliefert, Fehler beim Lesen
CREATE TABLE siem_sources (
    agent_id        bigint PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    source          text NOT NULL DEFAULT '',
    last_at         timestamptz NOT NULL DEFAULT now(),
    first_at        timestamptz NOT NULL DEFAULT now(),
    ok              boolean NOT NULL DEFAULT true,
    error           text NOT NULL DEFAULT '',
    syslog          jsonb NOT NULL DEFAULT '{}',
    total           bigint NOT NULL DEFAULT 0
);
