-- 0.9.7: Problemübersicht wie bei Zabbix – Stufe „Info“, Gesundheitsbericht der Agenten, Swap und Systemlast

-- Alarme kennen jetzt drei Stufen
ALTER TABLE alerts DROP CONSTRAINT IF EXISTS alerts_severity_check;
ALTER TABLE alerts ADD CONSTRAINT alerts_severity_check CHECK (severity IN ('info', 'warning', 'critical'));

-- Info-Meldungen nur, wer sie ausdrücklich will
ALTER TABLE notification_channels ADD COLUMN on_info boolean NOT NULL DEFAULT false;
ALTER TABLE organizations ADD COLUMN notify_info boolean NOT NULL DEFAULT false;

-- Einstellungen der Problemerkennung je Organisation (Prüfungen an/aus, ausgenommene Dienste)
ALTER TABLE organizations ADD COLUMN health_settings jsonb NOT NULL DEFAULT '{}'::jsonb;

-- Gesundheitsbericht der Agenten (Autostart-Dienste, Virenschutz, Firewall), Startzeit, Uhrzeitabweichung
ALTER TABLE agents ADD COLUMN health jsonb;
ALTER TABLE agents ADD COLUMN health_at timestamptz;
ALTER TABLE agents ADD COLUMN boot_at timestamptz;
ALTER TABLE agents ADD COLUMN clock_skew integer;

-- Neue Standard-Schwellwerte: Auslagerung/Swap und Systemlast je CPU (Linux)
ALTER TABLE metric_triggers DROP CONSTRAINT IF EXISTS metric_triggers_metric_check;
ALTER TABLE metric_triggers ADD CONSTRAINT metric_triggers_metric_check
    CHECK (metric IN ('cpu', 'mem', 'disk', 'service', 'swap', 'load'));

CREATE OR REPLACE FUNCTION neacon_default_triggers(org bigint) RETURNS void LANGUAGE sql AS $$
    INSERT INTO metric_triggers (organization_id, metric, selector, warn_threshold, crit_threshold, duration_seconds, created_by)
    VALUES (org, 'cpu', '*', 90, 98, 600, 'Standard'),
           (org, 'mem', '*', 90, 97, 600, 'Standard'),
           (org, 'disk', '*', 85, 95, 300, 'Standard'),
           (org, 'service', '*', NULL, 1, 120, 'Standard'),
           (org, 'swap', '*', 80, 95, 600, 'Standard'),
           (org, 'load', '*', 1.5, 3, 900, 'Standard')
    ON CONFLICT DO NOTHING;
$$;

INSERT INTO metric_triggers (organization_id, metric, selector, warn_threshold, crit_threshold, duration_seconds, created_by)
SELECT id, 'swap', '*', 80, 95, 600, 'Standard' FROM organizations
ON CONFLICT DO NOTHING;
INSERT INTO metric_triggers (organization_id, metric, selector, warn_threshold, crit_threshold, duration_seconds, created_by)
SELECT id, 'load', '*', 1.5, 3, 900, 'Standard' FROM organizations
ON CONFLICT DO NOTHING;
