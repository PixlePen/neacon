-- 0.9.5: Dienstüberwachung – Schonfrist nach dem (Wieder-)Start eines Geräts
ALTER TABLE agents ADD COLUMN online_since timestamptz;
UPDATE agents SET online_since = last_seen_at WHERE online;

-- 0.9.5: Skriptkatalog – Herkunft eines übernommenen Skripts
ALTER TABLE scripts ADD COLUMN catalog_key text NOT NULL DEFAULT '';
-- Beispielskripte aus 0.9.4 dem Katalog zuordnen (dann bietet die Oberfläche „Auf Katalogstand bringen“ an)
UPDATE scripts SET catalog_key = 'win-systeminfo' WHERE name = 'Systeminfo (Windows)' AND catalog_key = '';
UPDATE scripts SET catalog_key = 'win-print-spooler' WHERE name = 'Druckerwarteschlange neu starten' AND catalog_key = '';
UPDATE scripts SET catalog_key = 'win-network-check' WHERE name = 'DNS-Cache leeren und Netzwerk prüfen' AND catalog_key = '';
UPDATE scripts SET catalog_key = 'lx-disk-usage' WHERE name = 'Speicherplatz und große Ordner (Linux)' AND catalog_key = '';
UPDATE scripts SET catalog_key = 'lx-updates-install' WHERE name = 'Updates einspielen (Debian/Ubuntu)' AND catalog_key = '';
