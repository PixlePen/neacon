-- 0.9.10: Sicherheitslage für Linux – Sicherheitsupdates der Distributionen und Treffer je Gerät

-- In welcher Paketversion ist eine Lücke behoben? (öffentliche Daten von Fedora, Debian, Ubuntu)
CREATE TABLE distro_fixes (
    id        bigserial PRIMARY KEY,
    distro    text NOT NULL,
    release   text NOT NULL,
    advisory  text NOT NULL DEFAULT '',
    source    text NOT NULL,                 -- Quellpaket
    package   text NOT NULL DEFAULT '',      -- installiertes Paket; leer = gilt für alle Pakete des Quellpakets (Debian)
    fixed     text NOT NULL,
    cves      text[] NOT NULL DEFAULT '{}',
    severity  text NOT NULL DEFAULT 'unknown'
);
CREATE INDEX distro_fixes_rel ON distro_fixes (distro, release, package);
CREATE INDEX distro_fixes_adv ON distro_fixes (distro, release, advisory);

-- Debian: welches Paket gehört zu welchem Quellpaket
CREATE TABLE distro_sources (
    release        text NOT NULL,
    package        text NOT NULL,
    version        text NOT NULL,
    source         text NOT NULL,
    source_version text NOT NULL,
    PRIMARY KEY (release, package, version)
);

CREATE TABLE linux_findings (
    organization_id bigint NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    agent_id        bigint NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    source          text NOT NULL,
    package         text NOT NULL,
    installed       text NOT NULL,
    fixed           text NOT NULL,
    cves            text[] NOT NULL DEFAULT '{}',
    severity        text NOT NULL DEFAULT 'unknown',
    first_seen_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_id, source)
);
CREATE INDEX linux_findings_org ON linux_findings (organization_id);
CREATE INDEX linux_findings_cves ON linux_findings USING gin (cves);
