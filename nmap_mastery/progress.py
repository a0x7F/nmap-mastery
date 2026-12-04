"""
Live progress bar built from nmap's own timing estimates.

With --stats-every nmap prints lines such as:
  SYN Stealth Scan Timing: About 43.21% done; ETC: 21:45 (0:01:20 remaining)
Each scan phase (port scan, service scan, NSE) counts from 0% again.
"""
import re
import sys
from dataclasses import dataclass
from typing import TextIO

STATS_INTERVAL = "5s"
BAR_WIDTH = 24
CLEAR_LINE = "\r\x1b[K"

_PROGRESS_LINE = re.compile(
    r"^(?P<phase>.+?) Timing: About (?P<percent>\d+(?:\.\d+)?)% done"
    r"(?:; ETC: \S+ \((?P<remaining>[\d:]+) remaining\))?"
)


@dataclass(frozen=True)
class Progress:
    phase: str
    percent: float
    remaining: str | None  # h:mm:ss as nmap prints it, None before nmap has an estimate


def parse_progress(line: str) -> Progress | None:
    """Progress from an nmap timing line, None for any other line."""
    match = _PROGRESS_LINE.match(line.strip())
    if not match:
        return None
    return Progress(match["phase"], float(match["percent"]), match["remaining"])


def is_stats_line(line: str) -> bool:
    """The 'Stats: ... elapsed' line nmap prints before each timing line. The bar replaces it."""
    return line.startswith("Stats: ")


def render_bar(stage: str, progress: Progress, width: int = BAR_WIDTH) -> str:
    """One line: stage, phase, bar, percent and time left."""
    percent = min(max(progress.percent, 0.0), 100.0)
    filled = round(width * percent / 100)
    bar = "#" * filled + "-" * (width - filled)
    left = f"~{progress.remaining} left" if progress.remaining else "estimating..."
    return f"{stage} | {progress.phase} [{bar}] {percent:5.1f}% {left}"


class ProgressDisplay:
    """
    Draws the bar on one terminal line and redraws it in place.

    When output is not a terminal (piped to a file), every update is a plain new line instead.
    """

    def __init__(self, stage: str, stream: TextIO | None = None) -> None:
        self.stage = stage
        self.stream = stream or sys.stdout
        self.live = self.stream.isatty()
        self.shown = False

    def start(self) -> None:
        self._show(f"{self.stage} | starting, first estimate in {STATS_INTERVAL}...")

    def update(self, progress: Progress) -> None:
        self._show(render_bar(self.stage, progress))

    def clear(self) -> None:
        """Remove the bar so normal nmap output can be printed on a clean line."""
        if self.shown:
            self.stream.write(CLEAR_LINE)
            self.stream.flush()
            self.shown = False

    def _show(self, text: str) -> None:
        if self.live:
            self.stream.write(CLEAR_LINE + text)
            self.shown = True
        else:
            self.stream.write(text + "\n")
        self.stream.flush()
