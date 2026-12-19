import unittest

from app.models import DEFAULT_PORTS, parse_port_list, ports_to_checks
from app.scanner import ScanInputError, parse_network, validate_ports


class ScannerTests(unittest.TestCase):
    def test_parse_network_accepts_small_cidr(self):
        network = parse_network("192.168.1.0/30")
        self.assertEqual(str(network), "192.168.1.0/30")

    def test_parse_network_rejects_invalid_value(self):
        with self.assertRaises(ScanInputError):
            parse_network("not-a-network")

    def test_parse_network_rejects_too_large_network(self):
        with self.assertRaises(ScanInputError):
            parse_network("10.0.0.0/16")

    def test_default_ports_include_admin_services(self):
        ports = {p.port for p in DEFAULT_PORTS}
        for expected in [22, 80, 443, 445, 8006, 8096, 10050]:
            self.assertIn(expected, ports)

    def test_parse_port_list_validates_ports(self):
        self.assertEqual(parse_port_list("22, 80,443"), (22, 80, 443))
        with self.assertRaises(ValueError):
            parse_port_list("22, nope")
        with self.assertRaises(ValueError):
            parse_port_list("70000")

    def test_validate_ports_limits_count(self):
        many = ports_to_checks(tuple(range(1, 40)))
        with self.assertRaises(ScanInputError):
            validate_ports(many)


class PingParsingTests(unittest.TestCase):
    def test_windows_ping_output_german_and_english(self):
        from unittest import mock
        from app import scanner
        with mock.patch.object(scanner, "IS_WINDOWS", True):
            ok, ms = scanner.parse_ping_output("Antwort von 10.0.0.1: Bytes=32 Zeit=3ms TTL=64", 0)
            self.assertTrue(ok); self.assertEqual(ms, 3.0)
            ok, ms = scanner.parse_ping_output("Reply from 10.0.0.1: bytes=32 time<1ms TTL=64", 0)
            self.assertTrue(ok); self.assertLess(ms, 1.0)
            ok, _ = scanner.parse_ping_output("Antwort von 10.0.0.9: Zielhost nicht erreichbar.", 0)
            self.assertFalse(ok)
            self.assertEqual(scanner.ping_command("10.0.0.1")[:3], ["ping", "-n", "1"])

    def test_linux_ping_output(self):
        from unittest import mock
        from app import scanner
        with mock.patch.object(scanner, "IS_WINDOWS", False):
            ok, ms = scanner.parse_ping_output("64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=0.42 ms", 0)
            self.assertTrue(ok); self.assertEqual(ms, 0.42)
            self.assertFalse(scanner.parse_ping_output("", 1)[0])
            self.assertEqual(scanner.ping_command("10.0.0.1")[:3], ["ping", "-c", "1"])


if __name__ == "__main__":
    unittest.main()
