-- 0.9.6: Bildschirm über RDP (Linux mit Wayland, GNOME Remote Desktop) – getunnelt über MeshCentral, angezeigt mit guacd
ALTER TABLE remote_sessions ADD COLUMN method text NOT NULL DEFAULT 'mesh' CHECK (method IN ('mesh', 'rdp'));
ALTER TABLE remote_sessions ADD COLUMN rdp_state text NOT NULL DEFAULT '';
ALTER TABLE remote_sessions ADD COLUMN rdp_secret text NOT NULL DEFAULT '';
ALTER TABLE remote_sessions ADD COLUMN rdp_port integer;
ALTER TABLE remote_sessions ADD COLUMN rdp_mode text NOT NULL DEFAULT '';
ALTER TABLE remote_sessions ADD COLUMN rdp_message text NOT NULL DEFAULT '';
ALTER TABLE remote_sessions ADD COLUMN tunnel_hash text NOT NULL DEFAULT '';
