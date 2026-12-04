"""
Base folder for machine folders, chosen once and remembered.

Where the base folder comes from, first match wins:
  1. NMAP_MASTERY_BASE environment variable: a one-off override, e.g. for a different lab platform
  2. base_dir in the config file, written by the first-run setup or --setup
  3. first-run setup: asks once, suggests DEFAULT_BASE, saves the answer

The config file follows the XDG convention: $XDG_CONFIG_HOME/nmap-mastery/config.json,
by default ~/.config/nmap-mastery/config.json.
"""
import json
import os
from pathlib import Path

from nmap_mastery.prompts import ask_text
from nmap_mastery.workspace import expand_path

ENV_BASE = "NMAP_MASTERY_BASE"
DEFAULT_BASE = "~/Desktop/labshtb"


def config_path() -> Path:
    """Location of the config file."""
    config_home = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(config_home).expanduser() / "nmap-mastery" / "config.json"


def load_config(path: Path) -> dict:
    """
    Read the config file. A missing file gives an empty config.

    @throws ValueError: when the file exists but is not a JSON object
    """
    if not path.exists():
        return {}
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"{path} is not valid JSON: {error}") from None
    if not isinstance(config, dict):
        raise ValueError(f"{path} must contain a JSON object.")
    return config


def save_config(path: Path, config: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")


def run_setup(path: Path) -> Path:
    """
    Ask for the base folder, create it and save it in the config file.

    @param path: config file
    @returns: the chosen base folder
    """
    try:
        current = load_config(path).get("base_dir", DEFAULT_BASE)
    except ValueError as error:
        print(f"[!] {error} It will be overwritten.")
        current = DEFAULT_BASE
    print(f"\nSetup: where should machine folders go? --name lame creates <base>/lame.\n"
          f"Saved in {path}. Change it later with: ./nmap-mastery --setup")
    base_dir = expand_path(ask_text("Base folder", current))
    base_dir.mkdir(parents=True, exist_ok=True)
    save_config(path, {"base_dir": str(base_dir)})
    print(f"[+] Base folder: {base_dir}")
    return base_dir


def resolve_base_dir(path: Path | None = None) -> Path:
    """
    Base folder from the environment, the config file or the first-run setup.

    @param path: config file, defaults to config_path()
    @returns: base folder; it exists unless it came from the environment or was removed later
    @throws SystemExit: when the config file is broken
    """
    path = path or config_path()
    if os.environ.get(ENV_BASE):
        base_dir = expand_path(os.environ[ENV_BASE])
        print(f"Base folder: {base_dir} (from {ENV_BASE})")
        return base_dir
    try:
        saved = load_config(path).get("base_dir")
    except ValueError as error:
        raise SystemExit(f"[!] {error}\n    Fix it or run: ./nmap-mastery --setup") from None
    if saved:
        base_dir = expand_path(saved)
        print(f"Base folder: {base_dir} (from {path})")
        return base_dir
    return run_setup(path)
