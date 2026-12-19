"""Schlanker, rein lesender SNMP-Client (v2c und v3/USM) ohne Fremdbibliotheken.

- Nur GET, GETNEXT und GETBULK – **kein SET**. Neacon verändert über SNMP nichts.
- v3: Authentifizierung HMAC-MD5-96, HMAC-SHA-96, HMAC-SHA-256-192 (RFC 3414/7860), Verschlüsselung
  AES-128-CFB (RFC 3826). Für AES wird das Paket ``cryptography`` benötigt (Server und Agent bringen es mit).
- DES wird bewusst nicht unterstützt (unsicher).
"""
from __future__ import annotations

import hashlib
import hmac
import random
import socket
import struct
import time

# --------------------------------------------------------------------------- BER

INTEGER, OCTET_STRING, NULL, OID, SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDRESS, COUNTER32, GAUGE32, TIMETICKS, OPAQUE, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x44, 0x46
NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB = 0x80, 0x81, 0x82
GET, GETNEXT, RESPONSE, GETBULK, REPORT = 0xA0, 0xA1, 0xA2, 0xA5, 0xA8
_MISSING = object()


class SnmpError(Exception):
    """Fehler mit verständlicher deutscher Meldung."""


class SnmpTimeout(SnmpError):
    pass


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _len(len(content)) + content


def enc_int(v: int, tag: int = INTEGER) -> bytes:
    length = max(1, (v.bit_length() + 8) // 8)
    return tlv(tag, v.to_bytes(length, "big", signed=True))


def enc_str(v: bytes | str) -> bytes:
    return tlv(OCTET_STRING, v.encode() if isinstance(v, str) else v)


def enc_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".")]
    if len(parts) < 2:
        raise SnmpError(f"Ungültige OID: {oid}")
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(OID, bytes(out))


def seq(*items: bytes, tag: int = SEQUENCE) -> bytes:
    return tlv(tag, b"".join(items))


def dec(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """→ (Tag, Inhalt, nächste Position)."""
    if pos + 2 > len(data):
        raise SnmpError("Antwort unvollständig.")
    tag = data[pos]
    n = data[pos + 1]
    pos += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or pos + k > len(data):
            raise SnmpError("Antwort fehlerhaft (Länge).")
        n = int.from_bytes(data[pos:pos + k], "big")
        pos += k
    if pos + n > len(data):
        raise SnmpError("Antwort unvollständig.")
    return tag, data[pos:pos + n], pos + n


def dec_items(content: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(content):
        tag, val, pos = dec(content, pos)
        out.append((tag, val))
    return out


def dec_oid(b: bytes) -> str:
    if not b:
        return ""
    parts = [b[0] // 40, b[0] % 40] if b[0] < 80 else [2, b[0] - 80]
    n = 0
    for byte in b[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def dec_value(tag: int, b: bytes):
    if tag == INTEGER:
        return int.from_bytes(b, "big", signed=True) if b else 0
    if tag in (COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return int.from_bytes(b, "big", signed=False) if b else 0
    if tag == OCTET_STRING or tag == OPAQUE:
        return b
    if tag == OID:
        return dec_oid(b)
    if tag == IPADDRESS:
        return ".".join(str(x) for x in b)
    if tag == NULL:
        return None
    if tag in (NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB):
        return _MISSING
    return b


def text(value) -> str:
    """OCTET STRING lesbar machen (Drucker liefern oft Latin-1, manche Nullbytes am Ende)."""
    if isinstance(value, bytes):
        value = value.rstrip(b"\x00")
        try:
            s = value.decode("utf-8")
        except UnicodeDecodeError:
            s = value.decode("latin-1")
        return "".join(c for c in s if c.isprintable())
    return "" if value is None or value is _MISSING else str(value)


def mac(value) -> str:
    return ":".join(f"{x:02x}" for x in value) if isinstance(value, bytes) and len(value) == 6 else ""


# --------------------------------------------------------------------------- USM (v3)

AUTH = {"MD5": (hashlib.md5, 12), "SHA": (hashlib.sha1, 12), "SHA256": (hashlib.sha256, 24)}
PRIV = ("AES",)
REPORT_REASONS = {
    "1.3.6.1.6.3.15.1.1.1.0": "Sicherheitsstufe wird vom Gerät nicht unterstützt.",
    "1.3.6.1.6.3.15.1.1.2.0": "Zeitfenster abgelaufen.",
    "1.3.6.1.6.3.15.1.1.3.0": "Benutzername unbekannt.",
    "1.3.6.1.6.3.15.1.1.4.0": "Engine-ID unbekannt.",
    "1.3.6.1.6.3.15.1.1.5.0": "Authentifizierung fehlgeschlagen (Passwort oder Verfahren falsch).",
    "1.3.6.1.6.3.15.1.1.6.0": "Entschlüsselung fehlgeschlagen (Privacy-Passwort oder -Verfahren falsch).",
}
_key_cache: dict[tuple, bytes] = {}


def password_to_key(password: str, engine_id: bytes, proto: str) -> bytes:
    """RFC 3414 A.2: Passwort → lokalisierter Schlüssel (1 MB Hash, dann an die Engine-ID gebunden)."""
    cache_key = (hashlib.sha256(password.encode()).digest(), engine_id, proto)
    if cache_key in _key_cache:
        return _key_cache[cache_key]
    h = AUTH[proto][0]
    pw = password.encode("utf-8")
    if len(pw) < 8:
        raise SnmpError("SNMPv3-Passwörter müssen mindestens 8 Zeichen lang sein.")
    reps = 1048576 // len(pw) + 1
    ku = h((pw * reps)[:1048576]).digest()
    kul = h(ku + engine_id + ku).digest()
    _key_cache[cache_key] = kul
    return kul


def _aes_cfb(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        try:
            from cryptography.hazmat.decrepit.ciphers.modes import CFB   # cryptography ≥ 47
        except ImportError:
            from cryptography.hazmat.primitives.ciphers.modes import CFB
    except ImportError as exc:  # pragma: no cover
        raise SnmpError("Für SNMPv3-Verschlüsselung fehlt das Paket „cryptography“.") from exc
    c = Cipher(algorithms.AES(key[:16]), CFB(iv))
    op = c.encryptor() if encrypt else c.decryptor()
    return op.update(data) + op.finalize()


# --------------------------------------------------------------------------- Sitzung

class Session:
    def __init__(self, host: str, port: int = 161, *, version: str = "2c", community: str = "public",
                 user: str = "", auth_proto: str = "SHA", auth_pass: str = "", priv_proto: str = "AES",
                 priv_pass: str = "", timeout: float = 2.0, retries: int = 1) -> None:
        if version not in ("2c", "3"):
            raise SnmpError("Nur SNMP v2c und v3 werden unterstützt.")
        self.host, self.port, self.version = host, port, version
        self.community = community
        self.user = user
        self.auth_proto = auth_proto if auth_pass else ""
        self.priv_proto = priv_proto if (priv_pass and auth_pass) else ""
        if self.auth_proto and self.auth_proto not in AUTH:
            raise SnmpError("Unbekanntes Authentifizierungsverfahren.")
        if self.priv_proto and self.priv_proto not in PRIV:
            raise SnmpError("Nur AES-128 wird als Verschlüsselung unterstützt.")
        self.auth_pass, self.priv_pass = auth_pass, priv_pass
        self.timeout, self.retries = timeout, retries
        self.engine_id = b""
        self.boots = self.engine_time = 0
        self._time_ref = 0.0
        self._salt = random.getrandbits(64)
        self._addr = None

    # ---------------------------------------------- Transport
    def _sock(self):
        if self._addr is None:
            try:
                infos = socket.getaddrinfo(self.host, self.port, 0, socket.SOCK_DGRAM)
            except socket.gaierror as exc:
                raise SnmpError(f"Name nicht auflösbar: {self.host}") from exc
            self._addr = infos[0]
        fam, typ, proto, _, addr = self._addr
        s = socket.socket(fam, typ, proto)
        s.settimeout(self.timeout)
        return s, addr

    def _exchange(self, packet: bytes, match) -> bytes:
        s, addr = self._sock()
        try:
            for _ in range(self.retries + 1):
                s.sendto(packet, addr)
                deadline = time.monotonic() + self.timeout
                while time.monotonic() < deadline:
                    try:
                        data, _src = s.recvfrom(65535)
                    except socket.timeout:
                        break
                    except OSError as exc:
                        raise SnmpError(f"Gerät nicht erreichbar: {exc.strerror or exc}") from exc
                    if match(data):
                        return data
            raise SnmpTimeout("Keine Antwort (Gerät aus, SNMP nicht aktiv, falsche Community/Benutzer oder Firewall).")
        finally:
            s.close()

    # ---------------------------------------------- PDU
    @staticmethod
    def _pdu(kind: int, req_id: int, oids: list[str], a: int = 0, b: int = 0) -> bytes:
        binds = seq(*[seq(enc_oid(o), tlv(NULL, b"")) for o in oids])
        return seq(enc_int(req_id), enc_int(a), enc_int(b), binds, tag=kind)

    @staticmethod
    def _parse_pdu(pdu_tag: int, pdu: bytes) -> tuple[int, int, int, list[tuple[str, object]]]:
        items = dec_items(pdu)
        if len(items) < 4:
            raise SnmpError("Antwort fehlerhaft (PDU).")
        req_id = dec_value(INTEGER, items[0][1])
        err, idx = dec_value(INTEGER, items[1][1]), dec_value(INTEGER, items[2][1])
        binds = []
        for _t, vb in dec_items(items[3][1]):
            parts = dec_items(vb)
            if len(parts) == 2:
                binds.append((dec_oid(parts[0][1]), dec_value(*parts[1])))
        return req_id, err, idx, binds

    def _request(self, kind: int, oids: list[str], a: int = 0, b: int = 0) -> list[tuple[str, object]]:
        if self.version == "2c":
            return self._request_v2c(kind, oids, a, b)
        return self._request_v3(kind, oids, a, b)

    def _request_v2c(self, kind, oids, a, b):
        req_id = random.randint(1, 2**31 - 1)
        packet = seq(enc_int(1), enc_str(self.community), self._pdu(kind, req_id, oids, a, b))

        def parse(data):
            try:
                _t, body, _ = dec(data)
                items = dec_items(body)
                return items[2]
            except SnmpError:
                return None

        def match(data):
            p = parse(data)
            return p is not None and p[0] == RESPONSE and self._parse_pdu(*p)[0] == req_id

        data = self._exchange(packet, match)
        _rid, err, idx, binds = self._parse_pdu(*parse(data))
        if err:
            raise SnmpError(f"Gerät meldet SNMP-Fehler {err} (Index {idx}).")
        return binds

    # ---------------------------------------------- v3
    def _discover(self) -> None:
        msg_id = random.randint(1, 2**31 - 1)
        sec = seq(enc_str(b""), enc_int(0), enc_int(0), enc_str(b""), enc_str(b""), enc_str(b""))
        scoped = seq(enc_str(b""), enc_str(b""), self._pdu(GET, random.randint(1, 2**31 - 1), []))
        packet = seq(enc_int(3), seq(enc_int(msg_id), enc_int(65507), enc_str(b"\x04"), enc_int(3)), enc_str(sec), scoped)
        data = self._exchange(packet, lambda d: self._msg_id(d) == msg_id)
        engine, boots, etime = self._parse_v3(data, verify=False)[0:3]
        if not engine:
            raise SnmpError("Gerät hat keine Engine-ID gemeldet (SNMPv3 nicht aktiv?).")
        self.engine_id, self.boots, self.engine_time = engine, boots, etime
        self._time_ref = time.monotonic()

    @staticmethod
    def _msg_id(data: bytes):
        try:
            _t, body, _ = dec(data)
            items = dec_items(body)
            return dec_value(INTEGER, dec_items(items[1][1])[0][1])
        except (SnmpError, IndexError):
            return None

    def _keys(self) -> tuple[bytes, bytes]:
        ak = password_to_key(self.auth_pass, self.engine_id, self.auth_proto) if self.auth_proto else b""
        pk = password_to_key(self.priv_pass, self.engine_id, self.auth_proto) if self.priv_proto else b""
        return ak, pk

    def _parse_v3(self, data: bytes, verify: bool = True):
        """→ (engineID, boots, time, pdu_tag, pdu_bytes)."""
        _t, body, _ = dec(data)
        items = dec_items(body)
        if len(items) != 4 or dec_value(INTEGER, items[0][1]) != 3:
            raise SnmpError("Keine SNMPv3-Antwort.")
        flags = items[1][1] and dec_items(items[1][1])[2][1]
        flags = flags[0] if flags else 0
        secp = dec_items(dec(items[2][1])[1])
        engine, boots, etime = secp[0][1], dec_value(INTEGER, secp[1][1]), dec_value(INTEGER, secp[2][1])
        auth_params, priv_params = secp[4][1], secp[5][1]
        if verify and self.auth_proto and flags & 1:
            ak, _ = self._keys()
            h, n = AUTH[self.auth_proto]
            zeroed = data.replace(auth_params, b"\x00" * len(auth_params), 1)
            if not hmac.compare_digest(hmac.new(ak, zeroed, h).digest()[:n], auth_params):
                raise SnmpError("Antwort mit ungültiger Signatur verworfen.")
        if items[3][0] == OCTET_STRING:            # verschlüsselt
            if not self.priv_proto:
                raise SnmpError("Gerät antwortet verschlüsselt, aber es ist kein Privacy-Passwort hinterlegt.")
            _, pk = self._keys()
            iv = struct.pack(">II", boots, etime) + priv_params
            scoped = _aes_cfb(pk, iv, items[3][1], encrypt=False)
            _t2, sbody, _ = dec(scoped)
        else:
            sbody = items[3][1]
        sp = dec_items(sbody)
        return engine, boots, etime, sp[2][0], sp[2][1]

    def _request_v3(self, kind, oids, a, b, _retry=True):
        if not self.engine_id:
            self._discover()
        ak, pk = self._keys()
        msg_id = random.randint(1, 2**31 - 1)
        req_id = random.randint(1, 2**31 - 1)
        boots = self.boots
        etime = self.engine_time + int(time.monotonic() - self._time_ref)
        scoped = seq(enc_str(self.engine_id), enc_str(b""), self._pdu(kind, req_id, oids, a, b))
        priv_params = b""
        if self.priv_proto:
            self._salt = (self._salt + 1) & 0xFFFFFFFFFFFFFFFF
            priv_params = struct.pack(">Q", self._salt)
            scoped_part = enc_str(_aes_cfb(pk, struct.pack(">II", boots, etime) + priv_params, scoped, encrypt=True))
        else:
            scoped_part = scoped
        flags = 0x04 | (0x01 if self.auth_proto else 0) | (0x02 if self.priv_proto else 0)
        auth_len = AUTH[self.auth_proto][1] if self.auth_proto else 0
        placeholder = b"\x00" * auth_len

        def build(auth: bytes) -> bytes:
            sec = seq(enc_str(self.engine_id), enc_int(boots), enc_int(etime), enc_str(self.user), enc_str(auth),
                      enc_str(priv_params))
            return seq(enc_int(3), seq(enc_int(msg_id), enc_int(65507), enc_str(bytes([flags])), enc_int(3)),
                       enc_str(sec), scoped_part)

        packet = build(placeholder)
        if self.auth_proto:
            h, n = AUTH[self.auth_proto]
            packet = build(hmac.new(ak, packet, h).digest()[:n])
        data = self._exchange(packet, lambda d: self._msg_id(d) == msg_id)
        engine, r_boots, r_time, tag, pdu = self._parse_v3(data)
        _rid, err, idx, binds = self._parse_pdu(tag, pdu)
        if tag == REPORT:
            oid = binds[0][0] if binds else ""
            if oid == "1.3.6.1.6.3.15.1.1.2.0" and _retry:      # Zeitfenster: neu synchronisieren
                self.boots, self.engine_time, self._time_ref = r_boots, r_time, time.monotonic()
                return self._request_v3(kind, oids, a, b, _retry=False)
            raise SnmpError(REPORT_REASONS.get(oid, f"Gerät lehnt ab ({oid or 'Report'})."))
        if err:
            raise SnmpError(f"Gerät meldet SNMP-Fehler {err} (Index {idx}).")
        return binds

    # ---------------------------------------------- öffentliche API
    def get(self, oids: list[str]) -> dict[str, object]:
        """Mehrere OIDs auf einmal; fehlende Werte fehlen im Ergebnis."""
        out: dict[str, object] = {}
        for i in range(0, len(oids), 20):
            for oid, val in self._request(GET, oids[i:i + 20]):
                if val is not _MISSING:
                    out[oid] = val
        return out

    def walk(self, base: str, max_rows: int = 512) -> list[tuple[str, object]]:
        """Alle Werte unterhalb einer OID (GETBULK)."""
        base = base.strip(".")
        prefix = base + "."
        out: list[tuple[str, object]] = []
        current = base
        while len(out) < max_rows:
            binds = self._request(GETBULK, [current], 0, 25)
            if not binds:
                break
            done = False
            for oid, val in binds:
                if val is _MISSING or not oid.startswith(prefix):
                    done = True
                    break
                out.append((oid, val))
                current = oid
            if done:
                break
        return out[:max_rows]

    def table(self, columns: dict[str, str], max_rows: int = 256) -> dict[str, dict[str, object]]:
        """Mehrere Spalten einer Tabelle → {index: {spalte: wert}}."""
        rows: dict[str, dict[str, object]] = {}
        for name, base in columns.items():
            for oid, val in self.walk(base, max_rows):
                idx = oid[len(base.strip(".")) + 1:]
                rows.setdefault(idx, {})[name] = val
        return rows


def session_from_config(cfg: dict, timeout: float = 2.0) -> Session:
    return Session(cfg["host"], int(cfg.get("port") or 161), version=cfg.get("version", "2c"),
                   community=cfg.get("community", ""), user=cfg.get("user", ""),
                   auth_proto=cfg.get("auth_proto", "SHA"), auth_pass=cfg.get("auth_pass", ""),
                   priv_proto=cfg.get("priv_proto", "AES"), priv_pass=cfg.get("priv_pass", ""),
                   timeout=timeout, retries=1)

