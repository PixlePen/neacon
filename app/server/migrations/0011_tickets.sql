-- Neacon Server 0.9.2: Tickets (Techniker, Anwenderportal, E-Mail über das Support-Postfach)

CREATE TABLE ticket_counters (
    year  integer PRIMARY KEY,
    last  integer NOT NULL DEFAULT 0
);

CREATE TABLE tickets (
    id                 bigserial PRIMARY KEY,
    organization_id    bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    number             text NOT NULL UNIQUE,                 -- NT-2026-00042
    title              text NOT NULL,
    status             text NOT NULL DEFAULT 'neu'
                       CHECK (status IN ('neu', 'offen', 'in_bearbeitung', 'wartet_auf_kunde', 'geloest', 'geschlossen')),
    priority           text NOT NULL DEFAULT 'normal' CHECK (priority IN ('niedrig', 'normal', 'hoch', 'kritisch')),
    source             text NOT NULL CHECK (source IN ('portal', 'email', 'technician', 'alert')),
    triage             boolean NOT NULL DEFAULT false,       -- im Ticket-Eingang: Kunde noch nicht geklärt
    requester_user_id  bigint REFERENCES users(id) ON DELETE SET NULL,
    requester_email    text NOT NULL DEFAULT '',
    requester_name     text NOT NULL DEFAULT '',
    assignee_user_id   bigint REFERENCES users(id) ON DELETE SET NULL,
    asset_id           bigint REFERENCES assets(id) ON DELETE SET NULL,
    alert_id           bigint REFERENCES alerts(id) ON DELETE SET NULL,
    created_by         text NOT NULL DEFAULT '',
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    first_response_at  timestamptz,
    resolved_at        timestamptz,
    closed_at          timestamptz,
    due_response_at    timestamptz,
    due_resolve_at     timestamptz,
    sla_notified       boolean NOT NULL DEFAULT false,
    thread_message_id  text NOT NULL DEFAULT ''              -- Message-ID der ersten Mail (für Antworten)
);
CREATE INDEX tickets_org_status ON tickets (organization_id, status);
CREATE INDEX tickets_requester ON tickets (requester_user_id);
CREATE INDEX tickets_requester_email ON tickets (lower(requester_email));
CREATE INDEX tickets_assignee ON tickets (assignee_user_id);

CREATE TABLE ticket_comments (
    id              bigserial PRIMARY KEY,
    ticket_id       bigint NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    author_user_id  bigint REFERENCES users(id) ON DELETE SET NULL,
    author_name     text NOT NULL DEFAULT '',
    author_email    text NOT NULL DEFAULT '',
    author_staff    boolean NOT NULL DEFAULT false,
    body            text NOT NULL,
    visibility      text NOT NULL DEFAULT 'public' CHECK (visibility IN ('public', 'internal')),
    kind            text NOT NULL DEFAULT 'comment' CHECK (kind IN ('comment', 'system')),
    source          text NOT NULL DEFAULT 'web' CHECK (source IN ('web', 'email', 'system')),
    message_id      text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ticket_comments_ticket ON ticket_comments (ticket_id, id);
CREATE INDEX ticket_comments_msgid ON ticket_comments (message_id) WHERE message_id <> '';

CREATE TABLE ticket_attachments (
    id            bigserial PRIMARY KEY,
    ticket_id     bigint NOT NULL REFERENCES tickets(id) ON DELETE CASCADE,
    comment_id    bigint REFERENCES ticket_comments(id) ON DELETE CASCADE,
    filename      text NOT NULL,
    content_type  text NOT NULL DEFAULT 'application/octet-stream',
    size          integer NOT NULL,
    sha256        text NOT NULL,
    data          bytea NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ticket_attachments_ticket ON ticket_attachments (ticket_id);

-- Bekannte Absender (auch private Adressen) → Organisation
CREATE TABLE mail_contacts (
    email            text PRIMARY KEY,                       -- immer klein geschrieben
    organization_id  bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name             text NOT NULL DEFAULT '',
    created_by       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE mail_processed (
    message_id   text PRIMARY KEY,
    received_at  timestamptz NOT NULL DEFAULT now(),
    sender       text NOT NULL DEFAULT '',
    ticket_id    bigint REFERENCES tickets(id) ON DELETE SET NULL,
    outcome      text NOT NULL
);
CREATE INDEX mail_processed_sender ON mail_processed (sender, received_at);

CREATE TABLE ticket_mail_outbox (
    id               bigserial PRIMARY KEY,
    ticket_id        bigint REFERENCES tickets(id) ON DELETE CASCADE,
    to_addr          text NOT NULL,
    subject          text NOT NULL,
    body             text NOT NULL,
    message_id       text NOT NULL,
    in_reply_to      text NOT NULL DEFAULT '',
    auto             boolean NOT NULL DEFAULT false,
    state            text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'sent', 'failed')),
    attempts         integer NOT NULL DEFAULT 0,
    next_attempt_at  timestamptz NOT NULL DEFAULT now(),
    last_error       text NOT NULL DEFAULT '',
    created_at       timestamptz NOT NULL DEFAULT now(),
    sent_at          timestamptz
);
CREATE INDEX ticket_mail_outbox_pending ON ticket_mail_outbox (next_attempt_at) WHERE state = 'pending';
CREATE INDEX ticket_mail_outbox_msgid ON ticket_mail_outbox (message_id);

ALTER TABLE organizations ADD COLUMN mail_domains text NOT NULL DEFAULT '';
ALTER TABLE organizations ADD COLUMN auto_ticket_critical boolean NOT NULL DEFAULT false;
ALTER TABLE organizations ADD COLUMN ticket_sla jsonb NOT NULL
    DEFAULT '{"kritisch": [1, 8], "hoch": [4, 24], "normal": [8, 72], "niedrig": [24, 168]}';

ALTER TABLE notification_channels ADD COLUMN on_ticket boolean NOT NULL DEFAULT true;
ALTER TABLE alerts ADD COLUMN ticket_id bigint REFERENCES tickets(id) ON DELETE SET NULL;
ALTER TABLE events ADD COLUMN ticket_id bigint REFERENCES tickets(id) ON DELETE CASCADE;
