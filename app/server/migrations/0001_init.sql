-- Neacon Server 0.7.0 – Grundschema
-- Alle fachlichen Tabellen tragen organization_id; Zugriffe werden in der
-- Anwendung immer über Benutzer + erlaubte Organisation aufgelöst.

CREATE TABLE organizations (
    id            bigserial PRIMARY KEY,
    name          text NOT NULL,
    status        text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    notify_emails text NOT NULL DEFAULT '',
    notes         text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX organizations_name_uq ON organizations (lower(name));

CREATE TABLE sites (
    id              bigserial PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name            text NOT NULL,
    notes           text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, name)
);

CREATE TABLE users (
    id                  bigserial PRIMARY KEY,
    email               text NOT NULL,
    display_name        text NOT NULL DEFAULT '',
    password_hash       text,
    is_platform_admin   boolean NOT NULL DEFAULT false,
    status              text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    mfa_enabled         boolean NOT NULL DEFAULT false,
    mfa_secret_enc      text,
    mfa_last_step       bigint NOT NULL DEFAULT 0,
    failed_logins       integer NOT NULL DEFAULT 0,
    locked_until        timestamptz,
    password_changed_at timestamptz,
    last_login_at       timestamptz,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_uq ON users (lower(email));

CREATE TABLE recovery_codes (
    id        bigserial PRIMARY KEY,
    user_id   bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash bytea NOT NULL,
    used_at   timestamptz
);
CREATE INDEX recovery_codes_user ON recovery_codes (user_id);

CREATE TABLE memberships (
    id              bigserial PRIMARY KEY,
    user_id         bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role            text NOT NULL CHECK (role IN ('org_admin', 'technician', 'member', 'readonly')),
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (user_id, organization_id)
);
CREATE INDEX memberships_org ON memberships (organization_id);

CREATE TABLE sessions (
    id          bigserial PRIMARY KEY,
    token_hash  bytea NOT NULL UNIQUE,
    user_id     bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token  text NOT NULL,
    mfa_passed  boolean NOT NULL DEFAULT false,
    ip          text NOT NULL DEFAULT '',
    user_agent  text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);

-- Einmalige Links: Einladung / Passwort neu setzen
CREATE TABLE user_tokens (
    id         bigserial PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose    text NOT NULL CHECK (purpose IN ('invite', 'reset')),
    token_hash bytea NOT NULL UNIQUE,
    created_by bigint REFERENCES users(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL,
    used_at    timestamptz
);

CREATE TABLE auth_throttle (
    key      text PRIMARY KEY,
    count    integer NOT NULL,
    reset_at timestamptz NOT NULL
);

-- Inventar --------------------------------------------------------------------
CREATE TABLE assets (
    id                 bigserial PRIMARY KEY,
    organization_id    bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    site_id            bigint REFERENCES sites(id) ON DELETE SET NULL,
    ip                 text NOT NULL,
    label              text NOT NULL DEFAULT '',
    role               text NOT NULL DEFAULT '',
    notes              text NOT NULL DEFAULT '',
    ports              text NOT NULL DEFAULT '',
    interval_seconds   integer NOT NULL DEFAULT 300 CHECK (interval_seconds BETWEEN 60 AND 86400),
    enabled            boolean NOT NULL DEFAULT true,
    status             text NOT NULL DEFAULT 'unknown',
    last_raw_status    text NOT NULL DEFAULT 'unknown',
    fail_streak        integer NOT NULL DEFAULT 0,
    ok_streak          integer NOT NULL DEFAULT 0,
    latency_ms         double precision,
    open_ports         jsonb NOT NULL DEFAULT '[]',
    hostname           text NOT NULL DEFAULT '',
    last_check_at      timestamptz,
    last_seen_at       timestamptz,
    check_requested_at timestamptz,
    lease_owner        text,
    lease_until        timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (organization_id, ip)  -- gleiche private IPs bei verschiedenen Kunden sind erlaubt
);
CREATE INDEX assets_org ON assets (organization_id);

CREATE TABLE asset_checks (
    id              bigserial PRIMARY KEY,
    asset_id        bigint NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    created_at      timestamptz NOT NULL DEFAULT now(),
    status          text NOT NULL,
    latency_ms      double precision,
    open_ports      jsonb NOT NULL DEFAULT '[]',
    error           text NOT NULL DEFAULT ''
);
CREATE INDEX asset_checks_asset ON asset_checks (asset_id, id DESC);
CREATE INDEX asset_checks_time ON asset_checks (created_at);

CREATE TABLE monitors (
    id                 bigserial PRIMARY KEY,
    organization_id    bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    asset_id           bigint REFERENCES assets(id) ON DELETE SET NULL,
    name               text NOT NULL,
    kind               text NOT NULL CHECK (kind IN ('http', 'tls', 'dns')),
    target             text NOT NULL,
    config             jsonb NOT NULL,
    interval_seconds   integer NOT NULL DEFAULT 300 CHECK (interval_seconds BETWEEN 60 AND 86400),
    enabled            boolean NOT NULL DEFAULT true,
    status             text NOT NULL DEFAULT 'unknown',
    last_raw_status    text NOT NULL DEFAULT 'unknown',
    fail_streak        integer NOT NULL DEFAULT 0,
    ok_streak          integer NOT NULL DEFAULT 0,
    summary            text NOT NULL DEFAULT '',
    latency_ms         double precision,
    last_check_at      timestamptz,
    last_ok_at         timestamptz,
    check_requested_at timestamptz,
    lease_owner        text,
    lease_until        timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX monitors_org ON monitors (organization_id);

CREATE TABLE monitor_results (
    id              bigserial PRIMARY KEY,
    monitor_id      bigint NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    created_at      timestamptz NOT NULL DEFAULT now(),
    status          text NOT NULL,
    latency_ms      double precision,
    summary         text NOT NULL DEFAULT '',
    details         jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX monitor_results_monitor ON monitor_results (monitor_id, id DESC);
CREATE INDEX monitor_results_time ON monitor_results (created_at);

-- Ereignisse & Zustellung ------------------------------------------------------
CREATE TABLE events (
    id              bigserial PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    asset_id        bigint REFERENCES assets(id) ON DELETE CASCADE,
    monitor_id      bigint REFERENCES monitors(id) ON DELETE CASCADE,
    created_at      timestamptz NOT NULL DEFAULT now(),
    event_type      text NOT NULL,
    severity        text NOT NULL DEFAULT 'info',
    message         text NOT NULL,
    old_status      text,
    new_status      text
);
CREATE INDEX events_org ON events (organization_id, id DESC);

CREATE TABLE outbox (
    id              bigserial PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    event_id        bigint NOT NULL REFERENCES events(id) ON DELETE CASCADE,
    channel         text NOT NULL DEFAULT 'email',
    state           text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sent', 'failed', 'skipped')),
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    last_error      text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    sent_at         timestamptz,
    UNIQUE (event_id, channel)  -- Wiederholungen erzeugen keine doppelten Benachrichtigungen
);
CREATE INDEX outbox_pending ON outbox (state, next_attempt_at);

-- Betrieb ----------------------------------------------------------------------
CREATE TABLE platform_settings (
    key   text PRIMARY KEY,
    value text NOT NULL
);

CREATE TABLE worker_heartbeats (
    name       text PRIMARY KEY,
    version    text NOT NULL,
    started_at timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    checks_run bigint NOT NULL DEFAULT 0
);

CREATE TABLE audit_log (
    id              bigserial PRIMARY KEY,
    created_at      timestamptz NOT NULL DEFAULT now(),
    organization_id bigint REFERENCES organizations(id) ON DELETE SET NULL,
    actor_user_id   bigint REFERENCES users(id) ON DELETE SET NULL,
    actor_label     text NOT NULL DEFAULT '',
    action          text NOT NULL,
    object_type     text NOT NULL DEFAULT '',
    object_id       text NOT NULL DEFAULT '',
    outcome         text NOT NULL DEFAULT 'ok',
    ip              text NOT NULL DEFAULT '',
    details         jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX audit_org ON audit_log (organization_id, id DESC);
CREATE INDEX audit_time ON audit_log (created_at);

-- Zuordnung importierter Desktop-Daten (alte ID → neue ID)
CREATE TABLE import_map (
    id              bigserial PRIMARY KEY,
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    source          text NOT NULL,
    source_type     text NOT NULL,
    source_id       bigint NOT NULL,
    target_id       bigint NOT NULL,
    imported_at     timestamptz NOT NULL DEFAULT now()
);
