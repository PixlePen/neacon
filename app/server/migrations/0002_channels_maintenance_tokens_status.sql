-- Neacon Server 0.8.0: Benachrichtigungskanäle, Wartungsfenster, API-Tokens, Statusseiten

-- Benachrichtigungskanäle pro Organisation ---------------------------------------
CREATE TABLE notification_channels (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    kind             text NOT NULL CHECK (kind IN ('webhook', 'teams', 'ntfy')),
    name             text NOT NULL,
    enabled          boolean NOT NULL DEFAULT true,
    config           jsonb NOT NULL DEFAULT '{}',   -- nicht geheime Angaben (z. B. ntfy-Server, Thema)
    secret_enc       text NOT NULL DEFAULT '',       -- verschlüsselt: Webhook-URL/-Geheimnis, ntfy-Token
    on_outage        boolean NOT NULL DEFAULT true,
    on_warning       boolean NOT NULL DEFAULT true,
    on_recovered     boolean NOT NULL DEFAULT true,
    last_sent_at     timestamptz,
    last_error       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notification_channels_org ON notification_channels (organization_id);

ALTER TABLE outbox ADD COLUMN channel_id bigint REFERENCES notification_channels(id) ON DELETE CASCADE;

-- Wartungsfenster ---------------------------------------------------------------
CREATE TABLE maintenance_windows (
    id               bigserial PRIMARY KEY,
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    title            text NOT NULL,
    starts_at        timestamptz NOT NULL,
    ends_at          timestamptz NOT NULL,
    repeat_weekly    boolean NOT NULL DEFAULT false,
    asset_id         bigint REFERENCES assets(id) ON DELETE CASCADE,
    monitor_id       bigint REFERENCES monitors(id) ON DELETE CASCADE,
    created_by       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    CHECK (ends_at > starts_at),
    CHECK (NOT (asset_id IS NOT NULL AND monitor_id IS NOT NULL))
);
CREATE INDEX maintenance_windows_org ON maintenance_windows (organization_id, ends_at);

ALTER TABLE events ADD COLUMN in_maintenance boolean NOT NULL DEFAULT false;

-- Persönliche API-Tokens --------------------------------------------------------
CREATE TABLE api_tokens (
    id               bigserial PRIMARY KEY,
    user_id          bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id  bigint REFERENCES organizations(id) ON DELETE CASCADE,  -- NULL = alle eigenen Organisationen
    name             text NOT NULL,
    token_hash       bytea NOT NULL UNIQUE,
    prefix           text NOT NULL,
    scope            text NOT NULL DEFAULT 'read' CHECK (scope IN ('read', 'check')),
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz,
    last_used_at     timestamptz,
    last_used_ip     text NOT NULL DEFAULT '',
    revoked_at       timestamptz
);
CREATE INDEX api_tokens_user ON api_tokens (user_id);

-- Öffentliche Statusseite pro Organisation ---------------------------------------
ALTER TABLE organizations ADD COLUMN status_enabled boolean NOT NULL DEFAULT false;
ALTER TABLE organizations ADD COLUMN status_token text;
ALTER TABLE organizations ADD COLUMN status_title text NOT NULL DEFAULT '';
CREATE UNIQUE INDEX organizations_status_token_uq ON organizations (status_token) WHERE status_token IS NOT NULL;

ALTER TABLE assets ADD COLUMN show_on_status boolean NOT NULL DEFAULT false;
ALTER TABLE monitors ADD COLUMN show_on_status boolean NOT NULL DEFAULT false;
