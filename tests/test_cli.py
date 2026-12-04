"""Scan flow: session log entries for successful, failed and interrupted runs."""
import subprocess
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

from nmap_mastery import cli
from nmap_mastery.questions import QUESTIONS, default_answers

EMPTY_XML = '<?xml version="1.0"?><nmaprun><host><ports></ports></host></nmaprun>'


def minimal_answers() -> dict[str, bool | str]:
    return {**default_answers(), "version": False, "scripts": "none", "udp": False}


class RunScanLogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.machine_dir = Path(self.temp_dir.name) / "lame"
        (self.machine_dir / "scans").mkdir(parents=True)
        self.quiet = mock.patch("builtins.print")
        self.quiet.start()

    def tearDown(self) -> None:
        self.quiet.stop()
        self.temp_dir.cleanup()

    def log_text(self) -> str:
        return (self.machine_dir / "session.md").read_text(encoding="utf-8")

    def test_success_logged_as_ok(self) -> None:
        def fake_run(command: list[str], stage: str) -> None:
            base = command[command.index("-oA") + 1]
            Path(f"{base}.xml").write_text(EMPTY_XML, encoding="utf-8")

        with mock.patch.object(cli, "run_nmap", side_effect=fake_run):
            cli.run_scan("10.129.0.1", self.machine_dir, minimal_answers())
        self.assertIn("(ok)", self.log_text())

    def test_failure_logged_with_exit_code(self) -> None:
        error = subprocess.CalledProcessError(1, ["nmap"])
        with mock.patch.object(cli, "run_nmap", side_effect=error):
            with self.assertRaises(subprocess.CalledProcessError):
                cli.run_scan("10.129.0.1", self.machine_dir, minimal_answers())
        self.assertIn("(exit 1)", self.log_text())

    def test_interrupt_logged_and_carries_output_base(self) -> None:
        with mock.patch.object(cli, "run_nmap", side_effect=KeyboardInterrupt):
            with self.assertRaises(cli.ScanInterrupted) as caught:
                cli.run_scan("10.129.0.1", self.machine_dir, minimal_answers())
        self.assertIn("(interrupted)", self.log_text())
        self.assertTrue(caught.exception.output_base.name.startswith("tcp-ports-"))


class UniqueStampTests(unittest.TestCase):
    NOW = datetime(2026, 12, 3, 21, 30)

    def test_free_minute_has_no_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            self.assertEqual(cli.unique_stamp(Path(temp_dir), self.NOW), "2026-12-03_2130")

    def test_taken_minute_gets_suffix(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            scan_dir = Path(temp_dir)
            (scan_dir / "tcp-ports-2026-12-03_2130.xml").touch()
            self.assertEqual(cli.unique_stamp(scan_dir, self.NOW), "2026-12-03_2130-2")
            (scan_dir / "tcp-ports-2026-12-03_2130-2.nmap").touch()
            self.assertEqual(cli.unique_stamp(scan_dir, self.NOW), "2026-12-03_2130-3")

    def test_second_run_in_same_minute_keeps_first_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            machine_dir = Path(temp_dir) / "lame"
            (machine_dir / "scans").mkdir(parents=True)

            def fake_run(command: list[str], stage: str) -> None:
                Path(f"{command[command.index('-oA') + 1]}.xml").write_text(EMPTY_XML, encoding="utf-8")

            fixed_now = mock.Mock(wraps=datetime)
            fixed_now.now.return_value = self.NOW
            with mock.patch.object(cli, "run_nmap", side_effect=fake_run), \
                    mock.patch.object(cli, "datetime", fixed_now), mock.patch("builtins.print"):
                cli.run_scan("10.129.0.1", machine_dir, minimal_answers())
                cli.run_scan("10.129.0.1", machine_dir, minimal_answers())
            names = sorted(path.name for path in (machine_dir / "scans").iterdir())
        self.assertEqual(names, ["tcp-ports-2026-12-03_2130-2.xml", "tcp-ports-2026-12-03_2130.xml"])


class QuestionFlowTests(unittest.TestCase):
    def test_all_enter_gives_defaults(self) -> None:
        with mock.patch("builtins.input", return_value=""), mock.patch("builtins.print"):
            self.assertEqual(cli.collect_answers(), default_answers())

    def test_follow_up_skipped_when_parent_is_no(self) -> None:
        asked = []

        def fake_input(prompt: str) -> str:
            asked.append(prompt)
            return "n" if prompt.startswith("Scan UDP") else ""

        with mock.patch("builtins.input", side_effect=fake_input), mock.patch("builtins.print"):
            result = cli.collect_answers()
        self.assertFalse(result["udp"])
        self.assertEqual(len(asked), len(QUESTIONS) - 1)

    def test_choice_by_number(self) -> None:
        def fake_input(prompt: str) -> str:
            return "1" if "Choice [1-2" in prompt else ""

        with mock.patch("builtins.input", side_effect=fake_input), mock.patch("builtins.print"):
            self.assertEqual(cli.collect_answers()["timing"], "-T3")


class MainAbortTests(unittest.TestCase):
    def test_ctrl_c_at_prompt_exits_cleanly(self) -> None:
        with mock.patch("sys.argv", ["nmap-mastery", "10.129.0.1"]), \
                mock.patch("builtins.input", side_effect=KeyboardInterrupt), \
                mock.patch("builtins.print"):
            with self.assertRaises(SystemExit) as caught:
                cli.main()
        self.assertIn("Aborted", str(caught.exception.code))


if __name__ == "__main__":
    unittest.main()
