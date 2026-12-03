"""
Building nmap commands, running them and reading XML results.

Every run saves -oA output, so results stay on disk and an interrupted
scan can be resumed with `nmap --resume <file>`.
"""
import shlex
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from nmap_mastery.presets import Preset


def build_tcp_discovery_args(preset: Preset, choices: dict[str, bool]) -> list[str]:
    """Stage 1: which TCP ports are open, without -sV or scripts."""
    args = ["-sS", preset.timing, "--reason"]
    if choices["all_ports"]:
        args.append("-p-")
    if choices["skip_discovery"]:
        args.append("-Pn")
    if preset.max_retries is not None:
        args += ["--max-retries", str(preset.max_retries)]
    return args


def build_tcp_detail_args(preset: Preset, choices: dict[str, bool],
                          open_ports: list[str]) -> list[str] | None:
    """Stage 2: detailed probes on open ports only. None when there is nothing to do."""
    detail = []
    if choices["version"]:
        detail += ["-sV", "--version-intensity", str(preset.version_intensity)]
    if choices["scripts"]:
        detail += ["--script", preset.script_expression]
    if choices["os_detection"]:
        detail.append("-O")
    if choices["traceroute"]:
        detail.append("--traceroute")
    if not detail or not open_ports:
        return None

    args = ["-sS", preset.timing, "--reason", "-p", ",".join(open_ports), *detail]
    if choices["skip_discovery"]:
        args.append("-Pn")
    return args


def build_udp_args(preset: Preset, choices: dict[str, bool]) -> list[str] | None:
    """Stage 3: most common UDP ports. None when UDP is not selected."""
    if not choices["udp"]:
        return None
    args = ["-sU", preset.timing, "--reason", "--top-ports", str(preset.udp_top_ports)]
    if choices["skip_discovery"]:
        args.append("-Pn")
    return args


def run_nmap(target_ip: str, output_base: Path, scan_args: list[str]) -> tuple[Path, str]:
    """
    Run `sudo nmap` with -oA output.

    @param target_ip: target address
    @param output_base: output path without extension
    @param scan_args: scan flags
    @returns: (path to the XML file, command as text for the session log)
    @throws subprocess.CalledProcessError: when nmap exits with an error
    """
    command = ["sudo", "nmap", *scan_args, "-oA", str(output_base), target_ip]
    command_text = shlex.join(command)
    print(f"\n[*] {command_text}\n")
    subprocess.run(command, check=True)
    return Path(f"{output_base}.xml"), command_text


def parse_open_ports(xml_path: Path) -> list[dict]:
    """
    Read ports in the open state from nmap XML.

    @param xml_path: file written by -oA
    @returns: list of dicts with port, protocol, service, version
    """
    root = ET.parse(xml_path).getroot()
    open_ports = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue

        service = port.find("service")
        name, version = "", ""
        if service is not None:
            name = service.get("name", "")
            parts = [service.get("product"), service.get("version"), service.get("extrainfo")]
            version = " ".join(part for part in parts if part)

        open_ports.append({
            "port": port.get("portid"),
            "protocol": port.get("protocol"),
            "service": name,
            "version": version,
        })
    return open_ports
