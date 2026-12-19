-- Neacon Server 0.9.1: geplantes Herunterfahren / Ruhezustand eines Geräts, Verknüpfung Host ↔ Agent

ALTER TABLE agents ADD COLUMN shutdown_at timestamptz;
ALTER TABLE agents ADD COLUMN shutdown_reason text NOT NULL DEFAULT '';

-- Host, der dasselbe Gerät ist wie der Agent (automatisch über die IP-Adressen aus dem Inventar)
ALTER TABLE assets ADD COLUMN device_agent_id bigint REFERENCES agents(id) ON DELETE SET NULL;
CREATE INDEX assets_device_agent ON assets (device_agent_id) WHERE device_agent_id IS NOT NULL;
