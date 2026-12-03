"""
Command-line flow: authorization check, machine folder, preset, step questions, scan.

Usage:
  ./nmap-mastery <ip> --name lame               folder ~/Desktop/labshtb/lame
  ./nmap-mastery <ip> --dir ~/htb/active/lame   any path
  ./nmap-mastery <ip>                           asks for the folder
  --preset safe|balanced|aggressive skips the preset question
"""
import argparse
import ipaddress
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from nmap_mastery.presets import DOC, PRESET_DESCRIPTIONS, PRESETS, SCAN_STEPS
from nmap_mastery.prompts import ask_preset, ask_yes_no
from nmap_mastery.report import SESSION_LOG_NAME, append_session_log, print_summary
from nmap_mastery.runner import (build_tcp_detail_args, build_tcp_discovery_args,
                                 build_udp_args, parse_open_ports, run_nmap)
from nmap_mastery.workspace import SCANS_SUBDIR, resolve_machine_dir


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="nmap-mastery",
                                     description="Guided nmap scans with presets.")
    parser.add_argument("ip", help="target IP address")
    location = parser.add_mutually_exclusive_group()
    location.add_argument("-d", "--dir", help="machine folder path")
    location.add_argument("-n", "--name", help="machine name, folder under the base directory")
    parser.add_argument("--preset", choices=list(PRESETS), help="skip the preset question")
    return parser.parse_args()


def collect_choices(preset_name: str) -> dict[str, bool]:
    """Ask about every step. The default answer comes from the preset."""
    print("\nEnter = preset default, ? = help and source.\n")
    return {
        step.key: ask_yes_no(step.question, step.defaults[preset_name], step.help_text, step.doc_url)
        for step in SCAN_STEPS
    }


def print_plan(machine_dir: Path, preset_name: str, choices: dict[str, bool]) -> None:
    """Show the folder, preset and selected steps."""
    print(f"\nFolder: {machine_dir}\nPreset: {preset_name}")
    for step in SCAN_STEPS:
        mark = "x" if choices[step.key] else " "
        print(f"  [{mark}] {step.question}")


def run_scan(target_ip: str, machine_dir: Path, preset_name: str, choices: dict[str, bool]) -> None:
    """
    Run the TCP and UDP stages, append the session log and print tables.

    @throws subprocess.CalledProcessError: when any nmap run fails
    """
    preset = PRESETS[preset_name]
    scan_dir = machine_dir / SCANS_SUBDIR
    stamp = datetime.now().strftime("%Y-%m-%d_%H%M")

    def run_and_log(stage: str, scan_args: list[str]) -> list[dict]:
        xml_path, command_text = run_nmap(target_ip, scan_dir / f"{stage}-{stamp}", scan_args)
        append_session_log(machine_dir, target_ip, preset_name, command_text)
        return parse_open_ports(xml_path)

    tcp_ports = run_and_log("tcp-ports", build_tcp_discovery_args(preset, choices))

    detail_args = build_tcp_detail_args(preset, choices, [entry["port"] for entry in tcp_ports])
    if detail_args:
        tcp_ports = run_and_log("tcp-detail", detail_args)
    print_summary("TCP", tcp_ports)

    udp_args = build_udp_args(preset, choices)
    if udp_args:
        print_summary("UDP", run_and_log("udp", udp_args))

    print(f"\nFull results: {scan_dir}\nSession log: {machine_dir / SESSION_LOG_NAME}")


def main() -> None:
    args = parse_arguments()
    try:
        ipaddress.ip_address(args.ip)
    except ValueError:
        sys.exit(f"[!] Invalid IP address: {args.ip}")

    if not ask_yes_no("Are you authorized to scan this target (e.g. an HTB machine over VPN)?", False,
                      "nmap docs: get written permission from the network owner before scanning.",
                      DOC + "legal-issues.html"):
        sys.exit("[!] No authorization, no scan.")

    machine_dir = resolve_machine_dir(args.dir, args.name, args.ip)
    preset_name = args.preset or ask_preset(PRESET_DESCRIPTIONS)
    choices = collect_choices(preset_name)
    print_plan(machine_dir, preset_name, choices)
    if not ask_yes_no("\nStart?", True):
        sys.exit("Aborted.")

    try:
        run_scan(args.ip, machine_dir, preset_name, choices)
    except subprocess.CalledProcessError as error:
        sys.exit(f"[!] nmap exited with code {error.returncode}.")
    except KeyboardInterrupt:
        sys.exit(f"\n[!] Interrupted. Files stay in {SCANS_SUBDIR}/, resume with: nmap --resume <file.nmap>")
