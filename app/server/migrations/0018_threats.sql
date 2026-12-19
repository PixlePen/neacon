-- 0.9.9: Sicherheitslage – bekannte Lücken aus öffentlichen Quellen und Abgleich mit dem Software-Inventar

-- Für alle Organisationen gleich (öffentliche Daten)
CREATE TABLE threats (
    id            bigserial PRIMARY KEY,
    source        text NOT NULL CHECK (source IN ('kev', 'bsi', 'euvd')),
    ext_id        text NOT NULL,
    cve           text NOT NULL DEFAULT '',
    title         text NOT NULL,
    vendor        text NOT NULL DEFAULT '',
    product       text NOT NULL DEFAULT '',
    summary       text NOT NULL DEFAULT '',
    action        text NOT NULL DEFAULT '',
    severity      text NOT NULL DEFAULT 'unknown' CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
    score         real,
    epss          real,
    exploited     boolean NOT NULL DEFAULT false,
    ransomware    boolean NOT NULL DEFAULT false,
    unpatched     boolean NOT NULL DEFAULT false,
    is_new        boolean NOT NULL DEFAULT true,      -- BSI: als [NEU] gesehen (nicht nur als [UPDATE])
    published_at  timestamptz NOT NULL,
    updated_at    timestamptz NOT NULL DEFAULT now(),
    refs          jsonb NOT NULL DEFAULT '[]'::jsonb,
    affected      jsonb,                              -- betroffene Produkte und Versionen
    affected_at   timestamptz,                        -- CVE-Eintrag zuletzt gelesen
    affected_tries integer NOT NULL DEFAULT 0,
    UNIQUE (source, ext_id)
);
CREATE INDEX threats_published ON threats (published_at DESC, id DESC);
CREATE INDEX threats_cve ON threats (cve) WHERE cve <> '';

-- Treffer je Gerät und Programm
CREATE TABLE threat_matches (
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id        bigint NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    threat_id       bigint NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
    software_key    text NOT NULL,
    software        text NOT NULL,
    version         text NOT NULL DEFAULT '',
    certainty       text NOT NULL CHECK (certainty IN ('affected', 'possible')),
    fixed           text NOT NULL DEFAULT '',
    first_seen_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, threat_id, software_key)
);
CREATE INDEX threat_matches_org ON threat_matches (organization_id, certainty);
CREATE INDEX threat_matches_threat ON threat_matches (threat_id);

-- „Ausblenden“: diese Lücken bei diesem Programm gelten in der Organisation als erledigt bzw. nicht zutreffend
CREATE TABLE threat_dismissals (
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    threat_id       bigint NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
    software_key    text NOT NULL,
    reason          text NOT NULL DEFAULT '',
    created_by      text NOT NULL DEFAULT '',
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, threat_id, software_key)
);
