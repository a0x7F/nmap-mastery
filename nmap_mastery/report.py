"""Terminal summary of results and the session.md command log in the machine folder."""
from datetime import datetime
from pathlib import Path

SESSION_LOG_NAME = "session.md"


def print_summary(title: str, open_ports: list[dict]) -> None:
    """Print a table of open ports."""
    print(f"\n=== {title}: open ports ===")
    if not open_ports:
        print("None.")
        return
    print(f"{'PORT':<10}{'SERVICE':<16}VERSION")
    for entry in open_ports:
        label = f"{entry['port']}/{entry['protocol']}"
        print(f"{label:<10}{entry['service']:<16}{entry['version']}")


def append_session_log(machine_dir: Path, target_ip: str, preset_name: str, command_text: str) -> None:
    """
    Append an executed command to session.md. A new log starts with the folder name and IP.

    @param machine_dir: machine folder
    @param target_ip: target address for the header
    @param preset_name: preset used
    @param command_text: full nmap command
    """
    log_path = machine_dir / SESSION_LOG_NAME
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    is_new_log = not log_path.exists()
    with log_path.open("a", encoding="utf-8") as log_file:
        if is_new_log:
            log_file.write(f"# {machine_dir.name} ({target_ip})\n\n")
        log_file.write(f"- {timestamp} [{preset_name}] `{command_text}`\n")
