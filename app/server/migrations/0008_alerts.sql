-- Neacon Server 0.9.1: Alarme (offen/geschlossen), Bestätigung mit Kommentar, Eskalation pro Kanal

CREATE TABLE alerts (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    alert_key        text NOT NULL,
    kind             text NOT NULL,                 -- asset | monitor | agent | metric
    asset_id         bigint REFERENCES assets(id) ON DELETE CASCADE,
    monitor_id       bigint REFERENCES monitors(id) ON DELETE CASCADE,
    agent_id         bigint REFERENCES agents(id) ON DELETE CASCADE,
    title            text NOT NULL,
    severity         text NOT NULL CHECK (severity IN ('warning', 'critical')),
    quiet            boolean NOT NULL DEFAULT false,  -- in Wartung/abhängig/heruntergefahren: nicht melden, nicht eskalieren
    opened_event_id  bigint REFERENCES events(id) ON DELETE SET NULL,
    last_message     text NOT NULL DEFAULT '',
    opened_at        timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    closed_at        timestamptz,
    acked_at         timestamptz,
    acked_by         text NOT NULL DEFAULT '',
    ack_comment      text NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX alerts_open_key ON alerts (organization_id, alert_key) WHERE closed_at IS NULL;
CREATE INDEX alerts_org_open ON alerts (organization_id) WHERE closed_at IS NULL;
CREATE INDEX alerts_closed ON alerts (closed_at) WHERE closed_at IS NOT NULL;

CREATE TABLE alert_escalations (
    alert_id    bigint NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    channel_id  bigint NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    sent_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (alert_id, channel_id)
);

ALTER TABLE notification_channels ADD COLUMN escalate_minutes integer NOT NULL DEFAULT 0
    CHECK (escalate_minutes BETWEEN 0 AND 1440);
