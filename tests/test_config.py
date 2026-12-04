"""Base folder: environment over config file over first-run setup, and --setup."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nmap_mastery import cli, config


class ResolveBaseDirTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.config_file = self.root / "config" / "nmap-mastery" / "config.json"
        self.patches = [mock.patch("builtins.print"),
                        mock.patch.dict(os.environ, {}, clear=False)]
        for patch in self.patches:
            patch.start()
        os.environ.pop(config.ENV_BASE, None)

    def tearDown(self) -> None:
        for patch in reversed(self.patches):
            patch.stop()
        self.temp_dir.cleanup()

    def test_first_run_asks_and_saves(self) -> None:
        chosen = self.root / "labs"
        with mock.patch("builtins.input", return_value=str(chosen)):
            result = config.resolve_base_dir(self.config_file)
        self.assertEqual(result, chosen.resolve())
        self.assertTrue(chosen.is_dir())
        saved = json.loads(self.config_file.read_text(encoding="utf-8"))
        self.assertEqual(saved["base_dir"], str(chosen.resolve()))

    def test_saved_value_used_without_asking(self) -> None:
        config.save_config(self.config_file, {"base_dir": str(self.root / "saved")})
        with mock.patch("builtins.input", side_effect=AssertionError("should not prompt")):
            result = config.resolve_base_dir(self.config_file)
        self.assertEqual(result, (self.root / "saved").resolve())

    def test_environment_wins_over_config(self) -> None:
        config.save_config(self.config_file, {"base_dir": str(self.root / "saved")})
        os.environ[config.ENV_BASE] = str(self.root / "env")
        with mock.patch("builtins.input", side_effect=AssertionError("should not prompt")):
            result = config.resolve_base_dir(self.config_file)
        self.assertEqual(result, (self.root / "env").resolve())

    def test_broken_config_stops_with_hint(self) -> None:
        self.config_file.parent.mkdir(parents=True)
        self.config_file.write_text("{not json", encoding="utf-8")
        with self.assertRaises(SystemExit) as caught:
            config.resolve_base_dir(self.config_file)
        self.assertIn("--setup", str(caught.exception.code))

    def test_setup_suggests_current_value(self) -> None:
        config.save_config(self.config_file, {"base_dir": str(self.root / "old")})
        prompts = []

        def fake_input(prompt: str) -> str:
            prompts.append(prompt)
            return ""

        with mock.patch("builtins.input", side_effect=fake_input):
            result = config.run_setup(self.config_file)
        self.assertIn(str(self.root / "old"), prompts[0])
        self.assertEqual(result, (self.root / "old").resolve())

    def test_xdg_config_home_respected(self) -> None:
        os.environ["XDG_CONFIG_HOME"] = str(self.root / "xdg")
        self.assertEqual(config.config_path(), self.root / "xdg" / "nmap-mastery" / "config.json")


class SetupFlagTests(unittest.TestCase):
    def test_setup_without_ip_only_runs_setup(self) -> None:
        with mock.patch("sys.argv", ["nmap-mastery", "--setup"]), \
                mock.patch.object(cli, "run_setup") as setup, \
                mock.patch.object(cli, "ask_yes_no", side_effect=AssertionError("should not scan")):
            cli.run_cli()
        setup.assert_called_once()

    def test_missing_ip_is_an_error(self) -> None:
        with mock.patch("sys.argv", ["nmap-mastery"]), mock.patch("sys.stderr"):
            with self.assertRaises(SystemExit):
                cli.run_cli()


if __name__ == "__main__":
    unittest.main()
