"""
Scan presets and the steps the user confirms before a scan.

A preset sets timing, intensity and the default answer for each step.
Every step is still confirmed individually. Help texts and links follow nmap.org/book.
"""
from dataclasses import dataclass

DOC = "https://nmap.org/book/"


@dataclass(frozen=True)
class Preset:
    """Settings shared by the whole scan."""
    name: str
    timing: str               # -T template from the Timing and Performance chapter
    version_intensity: int    # 0-9 for --version-intensity, nmap default is 7
    script_expression: str    # expression passed to --script
    udp_top_ports: int        # number of most common UDP ports
    max_retries: int | None   # None keeps nmap's own retransmission logic


PRESETS = {
    "safe": Preset("safe", "-T3", 2, "default and safe", 20, None),
    "balanced": Preset("balanced", "-T4", 7, "default", 100, None),
    "aggressive": Preset("aggressive", "-T4", 9, "default or vuln", 100, 3),
}

PRESET_DESCRIPTIONS = {
    "safe": "-T3, top 1000 ports, no -sV or scripts by default",
    "balanced": "-T4, all ports, -sV, -sC, UDP top 100",
    "aggressive": "-T4 --max-retries 3, --version-all, vuln scripts, -O, traceroute",
}


@dataclass(frozen=True)
class ScanStep:
    """A step the tool asks about before scanning."""
    key: str
    question: str
    help_text: str
    doc_url: str
    defaults: dict[str, bool]  # default answer for each preset


SCAN_STEPS = (
    ScanStep(
        "skip_discovery", "Skip host discovery (-Pn)?",
        "Windows hosts often drop ICMP, so nmap marks them down. -Pn is normal for a single "
        "known lab host. On a large range it scans every address.",
        DOC + "man-host-discovery.html",
        {"safe": True, "balanced": True, "aggressive": True},
    ),
    ScanStep(
        "all_ports", "Scan all TCP ports (-p-)?",
        "Without it nmap checks the 1000 most common ports.",
        DOC + "man-port-specification.html",
        {"safe": False, "balanced": True, "aggressive": True},
    ),
    ScanStep(
        "version", "Detect services and versions (-sV)?",
        "A port number alone is a guess from nmap-services. The docs note that skipping -sV "
        "reduces the risk of crashing a service more than slower timing does.",
        DOC + "man-version-detection.html",
        {"safe": False, "balanced": True, "aggressive": True},
    ),
    ScanStep(
        "scripts", "Run NSE scripts?",
        "safe: 'default and safe'. balanced: 'default' (-sC), some intrusive. "
        "aggressive: adds the vuln category, also partly intrusive. Scripts are not sandboxed.",
        DOC + "man-nse.html",
        {"safe": False, "balanced": True, "aggressive": True},
    ),
    ScanStep(
        "os_detection", "Detect the operating system (-O)?",
        "Needs root. With open ports only, nmap may warn that the result is unreliable.",
        DOC + "man-os-detection.html",
        {"safe": False, "balanced": False, "aggressive": True},
    ),
    ScanStep(
        "traceroute", "Trace the route (--traceroute)?",
        "Part of -A. Does not work with -sT.",
        DOC + "man-host-discovery.html",
        {"safe": False, "balanced": False, "aggressive": True},
    ),
    ScanStep(
        "udp", "Scan UDP (-sU, most common ports)?",
        "The docs call skipping UDP a mistake: DNS, SNMP, DHCP. UDP scans are slow.",
        DOC + "man-port-scanning-techniques.html",
        {"safe": False, "balanced": True, "aggressive": True},
    ),
)
