"""Negative controls use the real production notice file produced by Vite."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))
from check_frontend_licenses import APP, audit


class LicenseChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.notices = (APP / "dist/frontend-licenses.txt").read_text(encoding="utf-8")

    def test_removed_runtime_notice(self):
        changed = self.notices.replace("## scheduler -", "# scheduler -")
        with self.assertRaises(ValueError):
            audit(changed)

    def test_altered_copyright(self):
        with self.assertRaises(ValueError):
            audit(
                self.notices.replace(
                    "Copyright (c) Meta Platforms", "Missing attribution"
                )
            )

    def test_unexpected_package(self):
        with self.assertRaises(ValueError):
            audit(
                self.notices + "\n## additional-module - 1.0.0 (MIT)\n\nMIT License\n"
            )


if __name__ == "__main__":
    unittest.main()
