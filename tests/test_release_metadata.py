import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class ReleaseMetadataTests(unittest.TestCase):
    def test_zenodo(self):
        meta = json.loads((ROOT / ".zenodo.json").read_text(encoding="utf-8"))
        self.assertEqual(meta["version"], "v1.0.0")
        self.assertEqual(meta["upload_type"], "software")
        self.assertTrue(meta["creators"][0]["name"])
        self.assertIn("10.5281/zenodo.25219441",
                      [item["identifier"] for item in meta["related_identifiers"]])

    def test_disclosures(self):
        text = (ROOT / "RELEASE_NOTES_v1.0.0.md").read_text(encoding="utf-8")
        notes = " ".join(text.lower().split())
        for phrase in ("267 synthetic", "12 families", "conflict of interest (coi)",
                       "baselines are synthetic reference models", "author-supplied `verifier.py`",
                       "scores do not measure real-world commercial tool detection"):
            self.assertIn(phrase, notes)
