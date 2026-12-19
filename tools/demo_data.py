"""Füllt eine Datenbank mit Demo-Daten (für Screenshots und Tests der Oberfläche).

Aufruf:  NEACON_DATA_DIR=./demo python -m tools.demo_data
"""
from __future__ import annotations

import random
import time

from app import storage
from app.models import HostResult, PortCheck

HOSTS = [
    ("10.0.0.1", "OPNsense", "Firewall / Router", "22,53,443", "online", [(22, "SSH"), (53, "DNS"), (443, "HTTPS")], 0.6),
    ("10.0.0.5", "pve-01", "Proxmox VE Node", "22,8006", "online", [(22, "SSH"), (8006, "Proxmox")], 0.9),
    ("10.0.0.6", "pve-02", "Proxmox VE Node", "22,8006", "online", [(22, "SSH"), (8006, "Proxmox")], 1.1),
    ("10.0.0.20", "Synology NAS", "Storage / Backup", "445,5000", "online", [(445, "SMB")], 1.8),
    ("10.0.0.31", "Pi-hole", "DNS-Filter (LXC)", "53,80", "online", [(53, "DNS"), (80, "HTTP")], 0.7),
    ("10.0.0.52", "Jellyfin", "Media-Server (LXC)", "8096", "offline", [(8096, "Jellyfin")], 2.1),
    ("10.0.0.60", "Home Assistant", "Smart Home", "8123", "online", [(8123, "Home Assistant")], 3.4),
    ("10.0.0.70", "Zabbix", "Monitoring-Server", "80,10050", "unknown", [(80, "HTTP")], 1.5),
    ("10.0.0.88", "Drucker Büro", "Netzwerkdrucker", "80,631", "online", [(80, "HTTP")], 4.9),
]


def main() -> None:
    now = time.time()
    rnd = random.Random(7)
    for ip, label, role, ports, final, open_ports, base in HOSTS:
        hid = storage.add_or_update_host(ip, label, role, "", ports, 300)
        with storage.connect() as con:
            con.execute("UPDATE hosts SET created_at=? WHERE id=?", (now - 86400 * 2, hid))
        for i in range(60):
            t = now - (60 - i) * 300
            if final == "offline" and i > 52:
                status = "offline"
            elif final == "unknown" and i > 56:
                status = "unknown"
            elif label == "pve-02" and 30 <= i <= 32:
                status = "offline"
            else:
                status = "online"
            ms = round(base * (0.7 + rnd.random() * 0.8) + (rnd.random() * 6 if rnd.random() > .92 else 0), 2) if status == "online" and base else None
            res = HostResult(ip=ip, hostname=None, open_ports=tuple(PortCheck(p, n) for p, n in open_ports) if status == "online" else (),
                             checked_ports=(), latency_ms=ms, status=status)
            storage.record_check(hid, res)
            with storage.connect() as con:
                con.execute("UPDATE checks SET created_at=? WHERE id=(SELECT MAX(id) FROM checks)", (t,))
                con.execute("UPDATE events SET created_at=? WHERE id=(SELECT MAX(id) FROM events) AND created_at > ?", (t, t))
                con.execute("UPDATE hosts SET last_check_at=? WHERE id=?", (t, hid))
    with storage.connect() as con:
        con.execute("UPDATE events SET created_at=? WHERE event_type='created'", (now - 60 * 305,))
        con.execute("UPDATE hosts SET last_seen_at=(SELECT MAX(created_at) FROM checks c WHERE c.host_id=hosts.id AND c.status='online')")
        con.execute("UPDATE hosts SET notes=? WHERE ip='10.0.0.52'", ("LXC 112 auf pve-01\nTranscoding über iGPU (Quick Sync)\nBackup: täglich 03:00 via PBS",))
        con.execute("UPDATE hosts SET enabled=0 WHERE ip='10.0.0.88'")
    storage.save_scan("10.0.0.0/24", [HostResult(ip=h[0], hostname=h[1].lower() + ".lan", open_ports=tuple(PortCheck(p, n) for p, n in h[5]),
                                                 checked_ports=(22, 80, 443), latency_ms=h[6], status="online") for h in HOSTS if h[4] == "online"],
                      ports="22,53,80,443,445,8006,8096", duration_s=41.3)
    from app import services
    from app.checks import CheckResult

    hosts = {h["ip"]: h["id"] for h in storage.list_hosts()}
    demo = [
        ("Nextcloud", "http", "https://cloud.example.lan/status.php", {"url": "https://cloud.example.lan/status.php", "expected_status": "200", "keyword": "installed", "verify_tls": True}, "10.0.0.52", [("online", "HTTP 200", 84.0)]),
        ("Proxmox-Zertifikat", "tls", "10.0.0.5:8006", {"host": "10.0.0.5", "port": 8006, "server_name": "", "warn_days": 21}, "10.0.0.5", [("warning", "Läuft in 12 Tagen ab (20.10.2026) · selbst signiert/privat", 9.0)]),
        ("nolden.tech", "http", "https://www.nolden.tech", {"url": "https://www.nolden.tech", "expected_status": "200-399", "verify_tls": True}, None, [("online", "HTTP 200", 142.0)]),
        ("Pi-hole DNS", "dns", "nas.example.lan (A @10.0.0.31)", {"name": "nas.example.lan", "record_type": "A", "server": "10.0.0.31", "expected": "10.0.0.20"}, "10.0.0.31", [("online", "A → 10.0.0.20", 3.0)]),
        ("Jellyfin Web", "http", "http://10.0.0.52:8096/web/", {"url": "http://10.0.0.52:8096/web/", "expected_status": "200-399", "verify_tls": True}, "10.0.0.52", [("offline", "Verbindung fehlgeschlagen: nicht erreichbar", None)]),
    ]
    rnd = random.Random(3)
    for name, kind, target, cfg, ip, final in demo:
        mid = services.create_monitor(name, kind, target, cfg, 300 if kind != "tls" else 3600, hosts.get(ip) if ip else None)
        st, summ, ms = final[0]
        for i in range(30):
            t = now - (30 - i) * 300
            if st == "offline" and i > 25:
                r = CheckResult("offline", summ)
            elif st == "warning" and i > 20:
                r = CheckResult("warning", summ, ms)
            else:
                base = ms or 50.0
                r = CheckResult("online", "HTTP 200" if kind == "http" else (summ if kind == "dns" else "Gültig bis 20.10.2026 · noch 40 Tage"), round(base * (0.8 + rnd.random() * 0.5), 1))
            if i == 29 and st != "offline":
                r = CheckResult(st, summ, ms)
            services.record_monitor_result(mid, r)
            with storage.connect() as con:
                con.execute("UPDATE monitor_results SET created_at=? WHERE id=(SELECT MAX(id) FROM monitor_results)", (t,))
                con.execute("UPDATE monitors SET last_check_at=? WHERE id=?", (t, mid))
    print("Demo-Daten angelegt:", storage.DB_PATH)


if __name__ == "__main__":
    main()
