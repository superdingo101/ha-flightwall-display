"""Initial packaging checks; real runtime tests will follow implementation."""

import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "custom_components" / "flightwall_display"


class TestMetadata(unittest.TestCase):
    """Keep the integration and Marketplace identifiers consistent."""

    def test_manifest(self):
        manifest = json.loads((PACKAGE / "manifest.json").read_text())
        self.assertEqual(manifest["domain"], PACKAGE.name)
        self.assertEqual(manifest["name"], "FlightWall Display")
        for key in ("version", "documentation", "issue_tracker", "codeowners"):
            self.assertTrue(manifest[key], key)

    def test_marketplace_metadata(self):
        marketplace = json.loads((ROOT / "hacs.json").read_text())
        manifest = json.loads((PACKAGE / "manifest.json").read_text())
        self.assertEqual(marketplace["name"], manifest["name"])

    def test_package_and_icon_present(self):
        self.assertTrue((PACKAGE / "__init__.py").is_file())
        self.assertEqual(
            (PACKAGE / "brand" / "icon.png").read_bytes()[:8],
            b"\x89PNG\r\n\x1a\n",
        )


if __name__ == "__main__":
    unittest.main()
