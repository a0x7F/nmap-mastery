"""
Machine folder: choosing the path and keeping its layout.

Contract: resolve_machine_dir returns an existing folder that contains scans/.
The path comes from --dir, from --name (a folder under the base folder) or from a prompt.
The base folder is resolved in config.py. A missing folder is created only after
confirmation. Declining lets the user enter another path or abort. Paths may contain
~ and environment variables.
"""
import os
from pathlib import Path

from nmap_mastery.prompts import ask_text, ask_yes_no

SCANS_SUBDIR = "scans"


def expand_path(raw_path: str) -> Path:
    """Expand ~ and $VARIABLES and return an absolute path."""
    return Path(os.path.expandvars(raw_path)).expanduser().resolve()


def ensure_machine_dir(machine_dir: Path) -> Path | None:
    """
    Prepare the machine folder for writing.

    @param machine_dir: target machine folder
    @returns: the same folder with scans/ ready, or None if the user declines creation
    @throws NotADirectoryError: when the path points to an existing file
    """
    if machine_dir.is_file():
        raise NotADirectoryError(f"{machine_dir} is a file, not a folder.")

    if not machine_dir.exists():
        if not ask_yes_no(f"Folder {machine_dir} does not exist. Create it?", True):
            return None
        machine_dir.mkdir(parents=True)
        print(f"[+] Created {machine_dir}")

    (machine_dir / SCANS_SUBDIR).mkdir(exist_ok=True)
    return machine_dir


def resolve_machine_dir(dir_arg: str | None, name_arg: str | None, target_ip: str,
                        base_dir: Path | None = None) -> Path:
    """
    Determine the machine folder, asking again until one is ready.

    @param dir_arg: path from --dir or None
    @param name_arg: name from --name or None
    @param target_ip: target address, used as the suggested name when both are missing
    @param base_dir: base folder, required unless dir_arg is given
    @returns: existing folder containing scans/
    @throws SystemExit: when the user aborts path selection
    """
    if dir_arg:
        candidate = expand_path(dir_arg)
    elif name_arg:
        candidate = base_dir / name_arg
    else:
        candidate = expand_path(ask_text("Machine folder", str(base_dir / target_ip)))

    while True:
        try:
            ready_dir = ensure_machine_dir(candidate)
        except NotADirectoryError as error:
            print(f"[!] {error}")
            ready_dir = None

        if ready_dir is not None:
            return ready_dir

        raw_path = ask_text("Enter another path (Enter = abort)", "")
        if not raw_path:
            raise SystemExit("Aborted.")
        candidate = expand_path(raw_path)
