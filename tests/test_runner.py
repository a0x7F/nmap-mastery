"""nmap argument building per preset and XML parsing."""
import tempfile
import unittest
from pathlib import Path

from nmap_mastery.presets import PRESETS, SCAN_STEPS
from nmap_mastery.runner import (build_tcp_detail_args, build_tcp_discovery_args,
                                 build_udp_args, parse_open_ports)

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" product="OpenSSH" version="8.2p1"/></port>
<port protocol="tcp" portid="25"><state state="closed"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
</ports></host></nmaprun>
"""


def preset_defaults(preset_name: str) -> dict[str, bool]:
    return {step.key: step.defaults[preset_name] for step in SCAN_STEPS}


class BuildArgsTests(unittest.TestCase):
    def test_safe_discovery_keeps_default_ports(self) -> None:
        args = build_tcp_discovery_args(PRESETS["safe"], preset_defaults("safe"))
        self.assertIn("-T3", args)
        self.assertNotIn("-p-", args)
        self.assertNotIn("--max-retries", args)

    def test_aggressive_discovery_limits_retries(self) -> None:
        args = build_tcp_discovery_args(PRESETS["aggressive"], preset_defaults("aggressive"))
        self.assertIn("-p-", args)
        self.assertEqual(args[args.index("--max-retries") + 1], "3")

    def test_safe_has_no_detail_stage(self) -> None:
        self.assertIsNone(build_tcp_detail_args(PRESETS["safe"], preset_defaults("safe"), ["22"]))

    def test_detail_skipped_without_open_ports(self) -> None:
        self.assertIsNone(build_tcp_detail_args(PRESETS["balanced"], preset_defaults("balanced"), []))

    def test_aggressive_detail_contents(self) -> None:
        args = build_tcp_detail_args(PRESETS["aggressive"], preset_defaults("aggressive"), ["22", "80"])
        self.assertEqual(args[args.index("-p") + 1], "22,80")
        self.assertEqual(args[args.index("--script") + 1], "default or vuln")
        self.assertEqual(args[args.index("--version-intensity") + 1], "9")
        self.assertIn("-O", args)
        self.assertIn("--traceroute", args)

    def test_udp_only_when_chosen(self) -> None:
        self.assertIsNone(build_udp_args(PRESETS["safe"], preset_defaults("safe")))
        args = build_udp_args(PRESETS["balanced"], preset_defaults("balanced"))
        self.assertEqual(args[args.index("--top-ports") + 1], "100")


class ParseTests(unittest.TestCase):
    def test_only_open_ports_with_versions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            xml_path = Path(temp_dir) / "scan.xml"
            xml_path.write_text(SAMPLE_XML, encoding="utf-8")
            ports = parse_open_ports(xml_path)
        self.assertEqual([entry["port"] for entry in ports], ["22", "80"])
        self.assertEqual(ports[0]["version"], "OpenSSH 8.2p1")
        self.assertEqual(ports[1]["version"], "")


if __name__ == "__main__":
    unittest.main()
