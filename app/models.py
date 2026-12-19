from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from .config import APP_NAME, APP_TAGLINE, APP_VERSION  # noqa: F401  (Re-Export)

STATUS_LABELS = {"online": "Online", "offline": "Offline", "unknown": "Unbekannt", "warning": "Warnung"}

EVENT_LABELS = {
    "created": "Angelegt",
    "updated": "Bearbeitet",
    "outage": "Ausfall",
    "recovered": "Wiederhergestellt",
    "status": "Statuswechsel",
    "paused": "Pausiert",
    "resumed": "Fortgesetzt",
    "warning": "Warnung",
    "agent_offline": "Agent offline",
    "agent_online": "Agent verbunden",
    "metric_critical": "Schwelle kritisch",
    "metric_warning": "Schwelle Warnung",
    "metric_ok": "Schwelle normal",
    "agent_shutdown": "Heruntergefahren",
    "agent_started": "Gerät gestartet",
    "problem_critical": "Problem kritisch",
    "problem_warning": "Problem",
    "problem_info": "Info",
    "problem_ok": "Problem behoben",
    "problem_info_ok": "Info erledigt",
    "escalated": "Eskalation",
    "acknowledged": "Bestätigt",
    "ticket_new": "Neues Ticket",
    "ticket_reply": "Ticket-Antwort",
    "ticket_sla": "Ticket überfällig",
    "updates_warning": "Updates ausstehend",
    "updates_ok": "Updates erledigt",
    "snmp_trap": "SNMP-Trap",
    "agent_update": "Agent aktualisiert",
}


@dataclass(frozen=True)
class PortCheck:
    port: int
    name: str


@dataclass(frozen=True)
class HostResult:
    ip: str
    hostname: str | None
    open_ports: tuple[PortCheck, ...]
    checked_ports: tuple[int, ...]
    latency_ms: float | None = None
    status: str = "unknown"


DEFAULT_PORTS: tuple[PortCheck, ...] = (
    PortCheck(22, "SSH"),
    PortCheck(53, "DNS"),
    PortCheck(80, "HTTP"),
    PortCheck(443, "HTTPS"),
    PortCheck(445, "SMB"),
    PortCheck(587, "Mail Submission"),
    PortCheck(8006, "Proxmox"),
    PortCheck(8080, "HTTP Alt"),
    PortCheck(8096, "Jellyfin"),
    PortCheck(8443, "HTTPS Alt"),
    PortCheck(10050, "Zabbix Agent"),
)

KNOWN_PORTS: dict[int, str] = {
    **{p.port: p.name for p in DEFAULT_PORTS},
    21: "FTP",
    25: "SMTP",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    636: "LDAPS",
    993: "IMAPS",
    1883: "MQTT",
    3000: "Grafana",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8123: "Home Assistant",
    9000: "Portainer",
    9090: "Prometheus",
    9100: "Node Exporter",
    32400: "Plex",
}


def port_names(ports: Sequence[PortCheck]) -> str:
    return ", ".join(f"{p.port}/{p.name}" for p in ports) if ports else "-"


def parse_port_list(value: str | None) -> tuple[int, ...]:
    if not value or not value.strip():
        return tuple(p.port for p in DEFAULT_PORTS)
    ports: list[int] = []
    for raw in value.replace(";", ",").replace(" ", ",").split(","):
        part = raw.strip()
        if not part:
            continue
        if not part.isdigit():
            raise ValueError(f"Ungültiger Port: {part}")
        port = int(part)
        if port < 1 or port > 65535:
            raise ValueError(f"Port außerhalb des gültigen Bereichs: {port}")
        if port not in ports:
            ports.append(port)
    return tuple(ports)


def ports_to_checks(ports: Sequence[int]) -> tuple[PortCheck, ...]:
    return tuple(PortCheck(port, KNOWN_PORTS.get(port, "TCP")) for port in ports)
