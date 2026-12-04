"""
Command-line flow: authorization check, machine folder, scan questions, scan.

Usage:
  ./nmap-mastery <ip> --name lame               folder ~/Desktop/labshtb/lame
  ./nmap-mastery <ip> --dir ~/htb/active/lame   any path
  ./nmap-mastery <ip>                           asks for the folder
  ./nmap-mastery --setup                        choose the base folder again
"""
import argparse
import ipaddress
import shlex
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from nmap_mastery.config import config_path, resolve_base_dir, run_setup
from nmap_mastery.prompts import (ask_question_choice, ask_question_yes_no, ask_yes_no, bold,
                                  print_question_header)
from nmap_mastery.questions import DOC, QUESTIONS, Question
from nmap_mastery.report import SESSION_LOG_NAME, append_session_log, print_summary
from nmap_mastery.runner import (Answers, build_nmap_command, build_tcp_detail_args,
                                 build_tcp_discovery_args, build_udp_args, find_closed_port,
                                 host_is_up, parse_open_ports, parse_ports, run_nmap)
from nmap_mastery.workspace import SCANS_SUBDIR, resolve_machine_dir

UDP_STATES = ("open", "open|filtered")


class ScanInterrupted(Exception):
    """Ctrl+C during an nmap run. Carries the output base so the scan can be resumed."""

    def __init__(self, output_base: Path) -> None:
        super().__init__(str(output_base))
        self.output_base = output_base


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="nmap-mastery",
                                     description="Guided nmap scans, every option explained.")
    parser.add_argument("ip", nargs="?", help="target IP address")
    location = parser.add_mutually_exclusive_group()
    location.add_argument("-d", "--dir", help="machine folder path")
    location.add_argument("-n", "--name", help="machine name, folder under the base folder")
    parser.add_argument("--setup", action="store_true",
                        help="choose the base folder for machine folders and save it")
    args = parser.parse_args()
    if args.ip is None and not args.setup:
        parser.error("the target IP address is required")
    return args


def is_asked(question: Question, answers: Answers) -> bool:
    """A follow-up question is asked only when the question it depends on was answered yes."""
    return question.depends_on is None or bool(answers.get(question.depends_on))


def ask_question(number: int, question: Question) -> bool | str:
    print_question_header(number, len(QUESTIONS), question.question, question.description)
    if question.options:
        return ask_question_choice(question.options, str(question.default), question.doc_url)
    return ask_question_yes_no(bool(question.default), question.doc_url)


def collect_answers() -> Answers:
    """Ask every question in order. Skipped follow-ups keep their default, which is then unused."""
    print(f"\n{bold('Scan options')}: Enter on every question gives a solid scan of one lab host.")
    answers: Answers = {}
    for number, question in enumerate(QUESTIONS, start=1):
        answers[question.key] = (ask_question(number, question) if is_asked(question, answers)
                                 else question.default)
    return answers


def format_answer(value: bool | str) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    return value


def print_plan(machine_dir: Path, answers: Answers) -> None:
    """Show the folder and every answer that applies."""
    print(f"\n{bold('Plan')}\n  Folder: {machine_dir}")
    for question in QUESTIONS:
        if is_asked(question, answers):
            print(f"  {question.question:<44} {format_answer(answers[question.key])}")


def unique_stamp(scan_dir: Path, now: datetime | None = None) -> str:
    """
    Timestamp for this run's output files that no earlier run in scan_dir uses.

    Two runs in the same minute would otherwise overwrite each other's -oA files,
    so a -2, -3, ... suffix is added when the minute is taken.

    @param scan_dir: folder holding the scan files
    @param now: time to use, defaults to the current time
    @returns: e.g. "2026-12-03_2130" or "2026-12-03_2130-2"
    """
    base = (now or datetime.now()).strftime("%Y-%m-%d_%H%M")
    stamp, counter = base, 2
    while any(scan_dir.glob(f"*-{stamp}.*")):
        stamp = f"{base}-{counter}"
        counter += 1
    return stamp


def print_no_open_ports_hint(answers: Answers) -> None:
    """The host is up but stage 1 found nothing: say what to check next."""
    print("\n[!] The host is up, but no open TCP port was found.")
    if not answers["all_ports"]:
        print("    Only the 1000 most common ports were scanned. Services may be on higher ports: try -p-.")
    print("    Check that the VPN is up (ip a show tun0) and that the machine IP is current.")


def run_scan(target_ip: str, machine_dir: Path, answers: Answers) -> None:
    """
    Run the TCP and UDP stages, append the session log and print tables.

    Every command goes to session.md with its result, including failed and interrupted runs.

    @throws subprocess.CalledProcessError: when any nmap run fails
    @throws ScanInterrupted: on Ctrl+C during an nmap run
    """
    scan_dir = machine_dir / SCANS_SUBDIR
    stamp = unique_stamp(scan_dir)
    wants_detail = (answers["version"] or answers["scripts"] != "none"
                    or answers["os_detection"] or answers["traceroute"])
    stage_total = 1 + int(bool(wants_detail)) + int(bool(answers["udp"]))
    stage_number = 0

    def run_and_log(stage: str, title: str, scan_args: list[str]) -> Path:
        nonlocal stage_number
        stage_number += 1
        output_base = scan_dir / f"{stage}-{stamp}"
        command = build_nmap_command(target_ip, output_base, scan_args)
        command_text = shlex.join(command)
        try:
            run_nmap(command, f"Stage {stage_number}/{stage_total} {title}")
        except subprocess.CalledProcessError as error:
            append_session_log(machine_dir, target_ip, command_text, f"exit {error.returncode}")
            raise
        except KeyboardInterrupt:
            append_session_log(machine_dir, target_ip, command_text, "interrupted")
            raise ScanInterrupted(output_base) from None
        append_session_log(machine_dir, target_ip, command_text)
        return Path(f"{output_base}.xml")

    discovery_xml = run_and_log("tcp-ports", "TCP ports", build_tcp_discovery_args(answers))
    if not host_is_up(discovery_xml):
        print(f"\n[!] nmap thinks {target_ip} is down: it did not answer host discovery (ping),\n"
              f"    so no ports were scanned. HTB machines, especially Windows, often drop ping.")
        if not ask_yes_no("    Repeat stage 1 with -Pn (treat the host as up)?", True,
                          DOC + "man-host-discovery.html"):
            print("[!] Stopped. Check the VPN (ip a show tun0) and the IP, or run again with -Pn.")
            return
        answers = {**answers, "skip_discovery": True}
        stage_total += 1
        discovery_xml = run_and_log("tcp-ports-pn", "TCP ports (-Pn)", build_tcp_discovery_args(answers))
    tcp_ports = parse_open_ports(discovery_xml)
    if not tcp_ports:
        print_no_open_ports_hint(answers)

    detail_args = build_tcp_detail_args(answers, [entry["port"] for entry in tcp_ports],
                                        find_closed_port(discovery_xml))
    if detail_args:
        tcp_ports = parse_open_ports(run_and_log("tcp-detail", "TCP details", detail_args))
    elif wants_detail:
        stage_total -= 1  # no open ports, nothing to probe
    print_summary("TCP: open ports", tcp_ports)

    udp_args = build_udp_args(answers)
    if udp_args:
        udp_xml = run_and_log("udp", "UDP", udp_args)
        print_summary("UDP: open and open|filtered ports", parse_ports(udp_xml, UDP_STATES))

    print(f"\nFull results: {scan_dir}\nSession log: {machine_dir / SESSION_LOG_NAME}")


def main() -> None:
    """Entry point. Ctrl+C or Ctrl+D at any prompt aborts without a traceback."""
    try:
        run_cli()
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nAborted.")


def run_cli() -> None:
    args = parse_arguments()
    if args.setup:
        run_setup(config_path())
        if args.ip is None:
            return
    try:
        ipaddress.ip_address(args.ip)
    except ValueError:
        sys.exit(f"[!] Invalid IP address: {args.ip}")

    print("nmap docs: get written permission from the network owner before scanning.")
    if not ask_yes_no("Are you authorized to scan this target (e.g. an HTB machine over VPN)?", False,
                      DOC + "legal-issues.html"):
        sys.exit("[!] No authorization, no scan.")

    base_dir = None if args.dir else resolve_base_dir()
    machine_dir = resolve_machine_dir(args.dir, args.name, args.ip, base_dir)
    answers = collect_answers()
    print_plan(machine_dir, answers)
    if not ask_yes_no("\nStart?", True):
        sys.exit("Aborted.")

    try:
        run_scan(args.ip, machine_dir, answers)
    except subprocess.CalledProcessError as error:
        sys.exit(f"[!] nmap exited with code {error.returncode}.")
    except ScanInterrupted as interrupted:
        resume_file = shlex.quote(f"{interrupted.output_base}.gnmap")
        sys.exit(f"\n[!] Interrupted. Partial results stay in {SCANS_SUBDIR}/.\n"
                 f"    Resume this stage with: sudo nmap --resume {resume_file}")
