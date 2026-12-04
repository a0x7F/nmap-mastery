"""nmap argument building from answers, progress lines and XML parsing."""
import io
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

from nmap_mastery.progress import Progress, parse_progress, render_bar
from nmap_mastery.questions import default_answers
from nmap_mastery.runner import (line_buffered, run_nmap, build_tcp_detail_args, build_tcp_discovery_args,
                                 build_udp_args, find_closed_port, parse_open_ports,
                                 parse_ports)

SAMPLE_XML = """<?xml version="1.0"?>
<nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open"/>
<service name="ssh" product="OpenSSH" version="8.2p1"/></port>
<port protocol="tcp" portid="25"><state state="closed"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
</ports></host></nmaprun>
"""

UDP_XML = """<?xml version="1.0"?>
<nmaprun><host><ports>
<port protocol="udp" portid="53"><state state="open"/><service name="domain"/></port>
<port protocol="udp" portid="161"><state state="open|filtered"/><service name="snmp"/></port>
<port protocol="udp" portid="69"><state state="closed"/></port>
</ports></host></nmaprun>
"""

EXTRAPORTS_XML = """<?xml version="1.0"?>
<nmaprun><host><ports>
<extraports state="filtered" count="10"><extrareasons reason="no-response" count="10" ports="1000-1009"/></extraports>
<extraports state="closed" count="65533"><extrareasons reason="reset" count="65533" ports="1-21,23-79,81-65535"/></extraports>
<port protocol="tcp" portid="22"><state state="open"/></port>
</ports></host></nmaprun>
"""

OLD_NMAP_XML = """<?xml version="1.0"?>
<nmaprun><host><ports>
<extraports state="closed" count="998"><extrareasons reason="resets" count="998"/></extraports>
<port protocol="tcp" portid="22"><state state="open"/></port>
</ports></host></nmaprun>
"""


def write_xml(directory: str, content: str) -> Path:
    xml_path = Path(directory) / "scan.xml"
    xml_path.write_text(content, encoding="utf-8")
    return xml_path


def answers(**changes: bool | str) -> dict[str, bool | str]:
    return {**default_answers(), **changes}


MINIMAL = dict(all_ports=False, timing="-T3", version=False, scripts="none", udp=False)
FULL = dict(limit_retries=True, version_intensity="9", scripts="default or vuln",
            os_detection=True, traceroute=True)


class BuildArgsTests(unittest.TestCase):
    def test_minimal_discovery_keeps_default_ports(self) -> None:
        args = build_tcp_discovery_args(answers(**MINIMAL))
        self.assertIn("-T3", args)
        self.assertNotIn("-p-", args)
        self.assertNotIn("--max-retries", args)

    def test_discovery_with_all_ports_and_retry_limit(self) -> None:
        args = build_tcp_discovery_args(answers(**FULL))
        self.assertIn("-p-", args)
        self.assertIn("-T4", args)
        self.assertEqual(args[args.index("--max-retries") + 1], "3")

    def test_no_detail_stage_without_detail_options(self) -> None:
        self.assertIsNone(build_tcp_detail_args(answers(**MINIMAL), ["22"]))

    def test_detail_skipped_without_open_ports(self) -> None:
        self.assertIsNone(build_tcp_detail_args(answers(), []))

    def test_default_detail_contents(self) -> None:
        args = build_tcp_detail_args(answers(), ["22", "80"])
        self.assertEqual(args[args.index("--script") + 1], "default")
        self.assertEqual(args[args.index("--version-intensity") + 1], "7")
        self.assertNotIn("-O", args)

    def test_full_detail_contents(self) -> None:
        args = build_tcp_detail_args(answers(**FULL), ["22", "80"])
        self.assertEqual(args[args.index("-p") + 1], "22,80")
        self.assertEqual(args[args.index("--script") + 1], "default or vuln")
        self.assertEqual(args[args.index("--version-intensity") + 1], "9")
        self.assertIn("-O", args)
        self.assertIn("--traceroute", args)

    def test_closed_port_added_for_os_detection(self) -> None:
        args = build_tcp_detail_args(answers(**FULL), ["22", "80"], "1")
        self.assertEqual(args[args.index("-p") + 1], "22,80,1")

    def test_closed_port_ignored_without_os_detection(self) -> None:
        args = build_tcp_detail_args(answers(), ["22"], "1")
        self.assertEqual(args[args.index("-p") + 1], "22")

    def test_udp_only_when_chosen(self) -> None:
        self.assertIsNone(build_udp_args(answers(**MINIMAL)))
        args = build_udp_args(answers(udp_top_ports="20"))
        self.assertEqual(args[args.index("--top-ports") + 1], "20")


class ProgressTests(unittest.TestCase):
    def test_timing_line_parsed(self) -> None:
        progress = parse_progress("SYN Stealth Scan Timing: About 43.21% done; "
                                  "ETC: 21:45 (0:01:20 remaining)")
        self.assertEqual(progress, Progress("SYN Stealth Scan", 43.21, "0:01:20"))

    def test_timing_line_without_estimate(self) -> None:
        progress = parse_progress("NSE Timing: About 0.00% done")
        self.assertEqual(progress, Progress("NSE", 0.0, None))

    def test_other_lines_ignored(self) -> None:
        self.assertIsNone(parse_progress("22/tcp open  ssh"))
        self.assertIsNone(parse_progress("Stats: 0:00:05 elapsed; 0 hosts completed (1 up)"))

    def test_bar_rendering(self) -> None:
        line = render_bar("Stage 1/3 TCP ports", Progress("SYN Stealth Scan", 50.0, "0:00:30"), width=10)
        self.assertEqual(line, "Stage 1/3 TCP ports | SYN Stealth Scan [#####-----]  50.0% ~0:00:30 left")

    def test_bar_clamped_and_estimating(self) -> None:
        line = render_bar("S", Progress("UDP Scan", 120.0, None), width=4)
        self.assertEqual(line, "S | UDP Scan [####] 100.0% estimating...")


class ParseTests(unittest.TestCase):
    def test_only_open_ports_with_versions(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            xml_path = Path(temp_dir) / "scan.xml"
            xml_path.write_text(SAMPLE_XML, encoding="utf-8")
            ports = parse_open_ports(xml_path)
        self.assertEqual([entry["port"] for entry in ports], ["22", "80"])
        self.assertEqual(ports[0]["version"], "OpenSSH 8.2p1")
        self.assertEqual(ports[1]["version"], "")

    def test_udp_states_include_open_filtered(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            ports = parse_ports(write_xml(temp_dir, UDP_XML), ("open", "open|filtered"))
        self.assertEqual([(entry["port"], entry["state"]) for entry in ports],
                         [("53", "open"), ("161", "open|filtered")])


class ClosedPortTests(unittest.TestCase):
    def test_listed_closed_port(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            self.assertEqual(find_closed_port(write_xml(temp_dir, SAMPLE_XML)), "25")

    def test_closed_port_from_extrareasons(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            self.assertEqual(find_closed_port(write_xml(temp_dir, EXTRAPORTS_XML)), "1")

    def test_no_port_list_in_old_nmap(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            self.assertIsNone(find_closed_port(write_xml(temp_dir, OLD_NMAP_XML)))


FAKE_NMAP = (
    "print('Starting Nmap');"
    "print('Stats: 0:00:05 elapsed; 0 hosts completed (1 up)');"
    "print('SYN Stealth Scan Timing: About 50.00% done; ETC: 21:45 (0:00:30 remaining)');"
    "print('22/tcp open  ssh');"
    "raise SystemExit({code})"
)


class RunNmapTests(unittest.TestCase):
    def run_fake(self, code: int) -> str:
        output = io.StringIO()
        with mock.patch("sys.stdout", output):
            run_nmap([sys.executable, "-c", FAKE_NMAP.format(code=code)], "Stage 1/1 TCP ports")
        printed = output.getvalue()
        return printed[printed.index("Stage 1/1"):]  # drop the echoed command

    def test_progress_lines_become_bar_and_rest_is_shown(self) -> None:
        text = self.run_fake(0)
        self.assertIn("Starting Nmap", text)
        self.assertIn("22/tcp open  ssh", text)
        self.assertIn("[############------------]  50.0% ~0:00:30 left", text)
        self.assertNotIn("Stats:", text)
        self.assertNotIn("Timing: About", text)

    def test_finished_line_with_duration(self) -> None:
        self.assertIn("Stage 1/1 TCP ports | finished in 0:0", self.run_fake(0))

    def test_stdbuf_added_after_sudo_when_installed(self) -> None:
        with mock.patch("shutil.which", return_value="/usr/bin/stdbuf"):
            self.assertEqual(line_buffered(["sudo", "nmap", "-sS"]),
                             ["sudo", "stdbuf", "-oL", "nmap", "-sS"])
        with mock.patch("shutil.which", return_value=None):
            self.assertEqual(line_buffered(["sudo", "nmap"]), ["sudo", "nmap"])
        self.assertEqual(line_buffered(["python", "-c", "x"]), ["python", "-c", "x"])

    def test_nonzero_exit_raises(self) -> None:
        with self.assertRaises(subprocess.CalledProcessError) as caught:
            self.run_fake(3)
        self.assertEqual(caught.exception.returncode, 3)


if __name__ == "__main__":
    unittest.main()
