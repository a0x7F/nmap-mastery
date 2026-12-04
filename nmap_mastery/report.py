"""Terminal summary of results and the session.md command log in the machine folder."""
from datetime import datetime
from pathlib import Path

SESSION_LOG_NAME = "session.md"


def print_summary(title: str, ports: list[dict]) -> None:
    """Print a table of ports with their state."""
    print(f"\n=== {title} ===")
    if not ports:
        print("None.")
        return
    print(f"{'PORT':<10}{'STATE':<15}{'SERVICE':<16}VERSION")
    for entry in ports:
        label = f"{entry['port']}/{entry['protocol']}"
        state = entry.get("state", "open")
        print(f"{label:<10}{state:<15}{entry['service']:<16}{entry['version']}")


def append_session_log(machine_dir: Path, target_ip: str, command_text: str, result: str = "ok") -> None:
    """
    Append an executed command and its result to session.md. A new log starts with the folder name and IP.

    @param machine_dir: machine folder
    @param target_ip: target address for the header
    @param command_text: full nmap command
    @param result: "ok", "exit <code>" or "interrupted"
    """
    log_path = machine_dir / SESSION_LOG_NAME
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    is_new_log = not log_path.exists()
    with log_path.open("a", encoding="utf-8") as log_file:
        if is_new_log:
            log_file.write(f"# {machine_dir.name} ({target_ip})\n\n")
        log_file.write(f"- {timestamp} `{command_text}` ({result})\n")
