"""SNMP-Traps lesen (v1, v2c, Inform) – gemeinsam für Agent und Server (0.9.4)."""
from __future__ import annotations

import socket
import threading
import time

from .snmp import OCTET_STRING, SEQUENCE, SnmpError, dec, dec_items, dec_oid, dec_value, enc_int, enc_str, seq, tlv

TRAP_V1, INFORM, TRAP_V2, RESPONSE = 0xA4, 0xA6, 0xA7, 0xA2
SNMP_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
GENERIC = ["coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss"]

class TrapError(Exception):
    pass


def parse(data: bytes) -> dict:
    try:
        tag, msg, _ = dec(data)
        if tag != SEQUENCE:
            raise TrapError("kein SNMP")
        items = dec_items(msg)
        version = dec_value(*items[0])
        community = items[1][1] if items[1][0] == OCTET_STRING else b""
        pdu_tag, pdu = items[2]
        out = {"version": {0: "1", 1: "2c"}.get(version, str(version)), "community": community, "varbinds": {}}
        f = dec_items(pdu)
        if pdu_tag == TRAP_V1:
            enterprise = dec_oid(f[0][1])
            generic, specific = dec_value(*f[2]), dec_value(*f[3])
            out["trap_oid"] = f"1.3.6.1.6.3.1.1.5.{generic + 1}" if generic < 6 else f"{enterprise}.0.{specific}"
            out["agent_addr"] = dec_value(*f[1])
            vbs = f[5][1]
        elif pdu_tag in (TRAP_V2, INFORM):
            out["request_id"] = dec_value(*f[0])
            out["inform"] = pdu_tag == INFORM
            vbs = f[3][1]
        else:
            raise TrapError(f"kein Trap (PDU {pdu_tag:#x})")
        for vt, vb in dec_items(vbs):
            pair = dec_items(vb)
            if len(pair) == 2:
                out["varbinds"][dec_oid(pair[0][1])] = dec_value(*pair[1])
        if pdu_tag != TRAP_V1:
            out["trap_oid"] = str(out["varbinds"].get(SNMP_TRAP_OID) or "")
        out["raw_pdu"] = pdu if pdu_tag == INFORM else b""
        return out
    except (SnmpError, IndexError, TypeError, ValueError) as exc:
        raise TrapError(f"nicht lesbar: {exc}") from exc


def inform_response(parsed: dict) -> bytes:
    """Antwort auf ein Inform (gleiche Request-ID und Varbinds)."""
    f = dec_items(parsed["raw_pdu"])
    pdu = tlv(RESPONSE, enc_int(parsed["request_id"]) + enc_int(0) + enc_int(0) + tlv(SEQUENCE, f[3][1]))
    return seq(enc_int(1), enc_str(parsed["community"]), pdu)



class Receiver(threading.Thread):
    """UDP-Empfänger: beantwortet Informs, übergibt jeden lesbaren Trap an ``callback(ip, parsed, raw)``."""

    def __init__(self, port: int, callback, host: str = "0.0.0.0", allow=None, log=None):
        super().__init__(name="neacon-traps", daemon=True)
        self.port, self.host, self.callback, self.allow, self.log = port, host, callback, allow, log
        self.sock: socket.socket | None = None
        self.stop = threading.Event()
        self.error = ""

    def bind(self) -> bool:
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.sock.bind((self.host, self.port))
            self.sock.settimeout(1.0)
            return True
        except OSError as exc:
            self.error = str(exc)
            if self.log:
                self.log.warning("SNMP-Trap-Empfang nicht möglich (UDP %s): %s", self.port, exc)
            return False

    def run(self) -> None:
        if not self.sock and not self.bind():
            return
        window, count = int(time.time()), 0
        while not self.stop.is_set():
            try:
                data, (ip, port) = self.sock.recvfrom(65535)
            except TimeoutError:
                continue
            except OSError:
                break
            now = int(time.time())
            if now != window:
                window, count = now, 0
            count += 1
            if count > 200:                   # Flutschutz
                continue
            if self.allow and not self.allow(ip):
                continue
            try:
                parsed = parse(data)
                if parsed.get("inform"):
                    self.sock.sendto(inform_response(parsed), (ip, port))
                self.callback(ip, parsed, data)
            except TrapError as exc:
                if self.log:
                    self.log.debug("Trap von %s verworfen: %s", ip, exc)
            except Exception:
                if self.log:
                    self.log.exception("Trap von %s konnte nicht verarbeitet werden", ip)
        try:
            self.sock.close()
        except OSError:
            pass
