"""
Building nmap commands from the answers, running them with a live progress bar and reading XML results.

Every run saves -oA output, so results stay on disk and an interrupted
scan can be resumed with `nmap --resume <file>`.
"""
import shlex
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from nmap_mastery.progress import STATS_INTERVAL, ProgressDisplay, is_stats_line, parse_progress

Answers = dict[str, bool | str]

# How long nmap gets to write partial output after Ctrl+C before it is killed.
INTERRUPT_GRACE_SECONDS = 10


def build_tcp_discovery_args(answers: Answers) -> list[str]:
    """Stage 1: which TCP ports are open, without -sV or scripts."""
    args = ["-sS", str(answers["timing"]), "--reason"]
    if answers["all_ports"]:
        args.append("-p-")
    if answers["skip_discovery"]:
        args.append("-Pn")
    if answers["limit_retries"]:
        args += ["--max-retries", "3"]
    return args


def build_tcp_detail_args(answers: Answers, open_ports: list[str],
                          closed_port: str | None = None) -> list[str] | None:
    """
    Stage 2: detailed probes on open ports. None when there is nothing to do.

    @param closed_port: a port stage 1 saw closed. Added only for -O, which needs one
                        open and one closed port for a reliable guess.
    """
    detail = []
    if answers["version"]:
        detail += ["-sV", "--version-intensity", str(answers["version_intensity"])]
    if answers["scripts"] != "none":
        detail += ["--script", str(answers["scripts"])]
    if answers["os_detection"]:
        detail.append("-O")
    if answers["traceroute"]:
        detail.append("--traceroute")
    if not detail or not open_ports:
        return None

    ports = list(open_ports)
    if answers["os_detection"] and closed_port and closed_port not in ports:
        ports.append(closed_port)
    args = ["-sS", str(answers["timing"]), "--reason", "-p", ",".join(ports), *detail]
    if answers["skip_discovery"]:
        args.append("-Pn")
    return args


def build_udp_args(answers: Answers) -> list[str] | None:
    """Stage 3: most common UDP ports. None when UDP is not selected."""
    if not answers["udp"]:
        return None
    args = ["-sU", str(answers["timing"]), "--reason", "--top-ports", str(answers["udp_top_ports"])]
    if answers["skip_discovery"]:
        args.append("-Pn")
    return args


def build_nmap_command(target_ip: str, output_base: Path, scan_args: list[str]) -> list[str]:
    """Full `sudo nmap` command with -oA output and periodic timing stats for the progress bar."""
    return ["sudo", "nmap", *scan_args, "--stats-every", STATS_INTERVAL,
            "-oA", str(output_base), target_ip]


def line_buffered(command: list[str]) -> list[str]:
    """
    Command as actually started: with `stdbuf -oL` after sudo when stdbuf is installed.

    nmap's stdout is block-buffered when it goes to a pipe, so its timing lines would
    arrive only at the end of the scan and the progress bar would never move.
    The logged command stays without stdbuf.
    """
    if command[:1] == ["sudo"] and shutil.which("stdbuf"):
        return ["sudo", "stdbuf", "-oL", *command[1:]]
    return command


def run_nmap(command: list[str], stage: str) -> None:
    """
    Print and run an nmap command. Timing lines become a live progress bar, other output is shown as is.

    On Ctrl+C nmap receives the signal too. It gets INTERRUPT_GRACE_SECONDS to write its
    partial output, so the scan can be resumed. A second Ctrl+C kills it at once.

    @param command: from build_nmap_command
    @param stage: label shown in front of the bar, e.g. "Stage 1/3 TCP ports"
    @throws subprocess.CalledProcessError: when nmap exits with an error
    @throws KeyboardInterrupt: on Ctrl+C, after nmap has stopped
    """
    print(f"\n[*] {shlex.join(command)}\n")
    display = ProgressDisplay(stage)
    started = time.monotonic()
    process = subprocess.Popen(line_buffered(command), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               text=True, errors="replace", bufsize=1)
    try:
        display.start()
        for line in process.stdout:
            progress = parse_progress(line)
            if progress is not None:
                display.update(progress)
            elif not is_stats_line(line):
                display.clear()
                print(line, end="", flush=True)
        display.clear()
    except KeyboardInterrupt:
        display.clear()
        try:
            process.wait(timeout=INTERRUPT_GRACE_SECONDS)
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            process.kill()
            process.wait()
        raise
    finally:
        process.stdout.close()

    return_code = process.wait()
    elapsed = int(time.monotonic() - started)
    print(f"{stage} | finished in {elapsed // 60}:{elapsed % 60:02d}", flush=True)
    if return_code != 0:
        raise subprocess.CalledProcessError(return_code, command)


def parse_ports(xml_path: Path, states: tuple[str, ...] = ("open",)) -> list[dict]:
    """
    Read ports in the given states from nmap XML.

    @param xml_path: file written by -oA
    @param states: port states to keep, e.g. ("open", "open|filtered") for UDP
    @returns: list of dicts with port, protocol, state, service, version
    """
    root = ET.parse(xml_path).getroot()
    found_ports = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") not in states:
            continue

        service = port.find("service")
        name, version = "", ""
        if service is not None:
            name = service.get("name", "")
            parts = [service.get("product"), service.get("version"), service.get("extrainfo")]
            version = " ".join(part for part in parts if part)

        found_ports.append({
            "port": port.get("portid"),
            "protocol": port.get("protocol"),
            "state": state.get("state"),
            "service": name,
            "version": version,
        })
    return found_ports


def host_is_up(xml_path: Path) -> bool:
    """
    Whether nmap saw the host as up. Without -Pn a host that drops ping counts as down,
    and nmap then scans no ports at all. Missing run stats count as up.
    """
    hosts = ET.parse(xml_path).getroot().find("runstats/hosts")
    return hosts is None or hosts.get("up") != "0"


def parse_open_ports(xml_path: Path) -> list[dict]:
    """Ports in the open state only."""
    return parse_ports(xml_path, ("open",))


def find_closed_port(xml_path: Path) -> str | None:
    """
    Return one port that nmap saw as closed, or None.

    Closed ports are usually collapsed into <extraports>. Newer nmap versions list
    them in <extrareasons ports="1-21,23-79">, older ones do not, so None is possible.

    @param xml_path: stage 1 XML
    @returns: port number as text, or None
    """
    root = ET.parse(xml_path).getroot()
    for port in root.iter("port"):
        state = port.find("state")
        if state is not None and state.get("state") == "closed":
            return port.get("portid")
    for extraports in root.iter("extraports"):
        if extraports.get("state") != "closed":
            continue
        for reasons in extraports.iter("extrareasons"):
            first_range = reasons.get("ports", "").split(",")[0]
            first_port = first_range.split("-")[0].strip()
            if first_port.isdigit():
                return first_port
    return None
