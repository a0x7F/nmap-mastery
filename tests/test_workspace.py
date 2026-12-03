"""Machine folder resolution: existing, created after confirmation, declined, file instead of folder."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from nmap_mastery import workspace


class ResolveMachineDirTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.quiet = mock.patch("builtins.print")
        self.quiet.start()

    def tearDown(self) -> None:
        self.quiet.stop()
        self.temp_dir.cleanup()

    def test_existing_dir_gets_scans_without_asking(self) -> None:
        machine_dir = self.root / "lame"
        machine_dir.mkdir()
        with mock.patch("builtins.input", side_effect=AssertionError("should not prompt")):
            result = workspace.resolve_machine_dir(str(machine_dir), None, "10.129.0.1")
        self.assertEqual(result, machine_dir.resolve())
        self.assertTrue((machine_dir / "scans").is_dir())

    def test_missing_dir_created_after_yes(self) -> None:
        machine_dir = self.root / "nested" / "lame"
        with mock.patch("builtins.input", return_value="y"):
            result = workspace.resolve_machine_dir(str(machine_dir), None, "10.129.0.1")
        self.assertTrue((result / "scans").is_dir())

    def test_decline_then_other_path(self) -> None:
        declined = self.root / "declined"
        other = self.root / "other"
        other.mkdir()
        with mock.patch("builtins.input", side_effect=["n", str(other)]):
            result = workspace.resolve_machine_dir(str(declined), None, "10.129.0.1")
        self.assertFalse(declined.exists())
        self.assertEqual(result, other.resolve())

    def test_decline_then_empty_aborts(self) -> None:
        with mock.patch("builtins.input", side_effect=["n", ""]):
            with self.assertRaises(SystemExit):
                workspace.resolve_machine_dir(str(self.root / "x"), None, "10.129.0.1")

    def test_file_path_asks_for_other(self) -> None:
        file_path = self.root / "file.txt"
        file_path.write_text("x")
        with mock.patch("builtins.input", side_effect=[""]):
            with self.assertRaises(SystemExit):
                workspace.resolve_machine_dir(str(file_path), None, "10.129.0.1")

    def test_name_uses_base_dir(self) -> None:
        with mock.patch.object(workspace, "BASE_DIR", self.root), \
                mock.patch("builtins.input", return_value=""):
            result = workspace.resolve_machine_dir(None, "lame", "10.129.0.1")
        self.assertEqual(result, self.root / "lame")
        self.assertTrue((result / "scans").is_dir())


if __name__ == "__main__":
    unittest.main()
