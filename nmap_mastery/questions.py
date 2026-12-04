"""
The questions asked before a scan. Every answer maps to nmap flags.

Each question shows its description up front. '?' prints the nmap documentation link.
Defaults suit a single lab host (Hack The Box and similar). Texts follow nmap.org/book.
"""
from dataclasses import dataclass

DOC = "https://nmap.org/book/"


@dataclass(frozen=True)
class Question:
    """
    One configuration question.

    options empty: a yes/no question, default is a bool.
    options set: a choice, default is one of the option values.
    depends_on: key of a yes/no question that must be answered yes, otherwise this one is skipped.
    """
    key: str
    question: str
    description: str
    doc_url: str
    default: bool | str
    options: tuple[tuple[str, str], ...] = ()
    depends_on: str | None = None


QUESTIONS = (
    Question(
        "skip_discovery", "Skip host discovery (-Pn)?",
        "Windows hosts often drop ping, so nmap marks them down and scans nothing. "
        "-Pn is normal for one known lab host. On a large range it scans every address.",
        DOC + "man-host-discovery.html", True,
    ),
    Question(
        "all_ports", "Scan all 65535 TCP ports (-p-)?",
        "Without it nmap checks only the 1000 most common ports. Lab services often hide on "
        "high ports. Costs a few extra minutes.",
        DOC + "man-port-specification.html", True,
    ),
    Question(
        "timing", "Timing template?",
        "Controls delays and parallelism. -T3 is nmap's default. The docs recommend -T4 on "
        "reliable networks and call -T5 too aggressive.",
        DOC + "man-performance.html", "-T4",
        options=(("-T3", "normal: nmap default, careful"),
                 ("-T4", "aggressive: faster, fine for HTB over VPN")),
    ),
    Question(
        "limit_retries", "Limit retransmissions (--max-retries 3)?",
        "nmap resends a probe up to 10 times when a port does not answer. A limit speeds up "
        "scans of filtered hosts, but a port may be missed on a lossy link.",
        DOC + "man-performance.html", False,
    ),
    Question(
        "version", "Detect services and versions (-sV)?",
        "Without it the service name is only a guess from the port number. Versions are what "
        "you look up in exploit databases. Runs only on open ports from stage 1.",
        DOC + "man-version-detection.html", True,
    ),
    Question(
        "version_intensity", "Version detection intensity?",
        "How many probes are tried per port. Higher finds more rare services, but is slower. "
        "The docs note that skipping -sV lowers the risk of crashing a service.",
        DOC + "man-version-detection.html", "7",
        options=(("2", "light: common probes only"),
                 ("7", "default: nmap's standard"),
                 ("9", "all: every probe (--version-all)")),
        depends_on="version",
    ),
    Question(
        "scripts", "NSE scripts?",
        "Scripts talk to each service and pull details: anonymous FTP, page titles, SMB info. "
        "Scripts are not sandboxed. The vuln category includes intrusive checks.",
        DOC + "man-nse.html", "default",
        options=(("none", "no scripts"),
                 ("default and safe", "default scripts that are also marked safe"),
                 ("default", "the -sC set, some are intrusive"),
                 ("default or vuln", "-sC plus vulnerability checks, intrusive")),
    ),
    Question(
        "os_detection", "Detect the operating system (-O)?",
        "Needs root. Works best with one open and one closed port. The tool adds a closed port "
        "found in stage 1, if nmap listed one.",
        DOC + "man-os-detection.html", False,
    ),
    Question(
        "traceroute", "Trace the route (--traceroute)?",
        "Shows the hops to the target. On HTB it is usually one hop over the VPN, so rarely useful.",
        DOC + "man-host-discovery.html", False,
    ),
    Question(
        "udp", "Scan UDP (-sU)?",
        "The docs call skipping UDP a common mistake: DNS, SNMP, TFTP live there. UDP scans "
        "are slow because closed ports often do not answer.",
        DOC + "man-port-scanning-techniques.html", True,
    ),
    Question(
        "udp_top_ports", "How many common UDP ports?",
        "Most UDP findings are in the top 100. More ports cost much more time.",
        DOC + "man-port-specification.html", "100",
        options=(("20", "top 20: a quick look"),
                 ("100", "top 100: good balance"),
                 ("1000", "top 1000: thorough, can take long")),
        depends_on="udp",
    ),
)


def default_answers() -> dict[str, bool | str]:
    """Every question answered with its default."""
    return {question.key: question.default for question in QUESTIONS}
