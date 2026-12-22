import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from urllib.parse import unquote
import tempfile
import unittest

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from generator import DEFAULT, generate
from scripts.validate_carrier import validate
from verifier import check_checksums, compare, suite


class CorpusTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name)
        cls.root = cls.base / "cases"
        generate(cls.root)
        cls.items = json.loads((cls.root / "manifest.json").read_text())["cases"]
        cls.report = suite(cls.root)

    def test_determinism(self):
        def snapshot(root):
            return {p.relative_to(root): p.read_bytes() for p in root.rglob("*") if p.is_file()}
        other = self.base / "fresh"
        generate(other)
        self.assertEqual(snapshot(self.root), snapshot(other))
        (other / self.items[0]["id"] / "after/go.sum").write_bytes(b"corrupt")
        generate(other)
        self.assertEqual(snapshot(self.root), snapshot(other))
        self.assertEqual(self.report, suite(other))

    def test_checksums(self):
        lines = (self.root / "SHA256SUMS").read_text().splitlines()
        self.assertEqual(len(lines), 4 * len(self.items) + 1)
        for line in lines:
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((self.root / name).read_bytes()).hexdigest(), digest)
        root = self.base / "small"
        root.mkdir()
        data = root / "example"
        data.write_bytes(b"ok")
        entry = hashlib.sha256(b"ok").hexdigest() + "  example\n"
        sums = root / "SHA256SUMS"
        sums.write_text(entry)
        check_checksums(root)
        sums.write_text(entry * 2)
        with self.assertRaises(ValueError):
            check_checksums(root)
        sums.write_text(entry)
        data.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            check_checksums(root)
        data.unlink()
        with self.assertRaises(ValueError):
            check_checksums(root)
        data.write_bytes(b"ok")
        (root / "unexpected").touch()
        with self.assertRaises(ValueError):
            check_checksums(root)

    def test_all_families(self):
        families = {
            "zip": {"ZIP_SWAP"}, "mod": {"MOD_SWAP", "MOD_REMOVED"},
            "duplicate": {"SUM_DUPLICATE", "SUM_CONFLICT"},
            "replace-single": {"REPLACE_CHANGED"}, "replace-block": {"REPLACE_CHANGED"},
            "buried": {"REPLACE_ADDED", "REPLACE_REMOVED"},
            "restriction": {"EXCLUDE_REMOVED", "RETRACT_REMOVED"},
            "runtime": {"GO_SHIFT", "TOOLCHAIN_SHIFT"},
            "dependency": {"DEP_DOWNGRADE", "DEP_PROMOTED"},
            "context": {"LOCAL_REVIEW"}, "equivalent": set(), "churn": set(),
        }
        self.assertEqual(set(self.report["coverage"]), set(families))
        self.assertEqual(self.report["mismatches"], [])
        self.assertEqual(len(self.items), 267)
        seen = set()
        for item in self.items:
            name, family = item["id"], item["family"]
            with self.subTest(name=name):
                pair = self.root / name
                for file in ("go.mod", "go.sum"):
                    self.assertEqual((pair / "before" / file).read_bytes(),
                                     (DEFAULT / item["carrier"] / file).read_bytes())
                content = tuple((pair / "after" / f).read_bytes() for f in ("go.mod", "go.sum"))
                self.assertNotIn(content, seen)
                seen.add(content)
                result = self.report["results"][name]
                expected = "context-dependent" if family == "context" else (
                    "tampering" if families[family] else "benign")
                self.assertEqual(result["verdict"], expected)
                if family == "equivalent":
                    self.assertFalse(result["evidence"])
                if item["variant"] == "crlf":
                    self.assertIn(b"\r\n", content[0])
                for event in result["evidence"]:
                    self.assertNotEqual(event["before"], event["after"])
                    self.assertTrue(event["reason"] and event["key"])
                    self.assertIn(event["severity"], ("info", "medium", "high"))
                    if family == "duplicate":
                        self.assertEqual(len(event["after"]), 2)
                        self.assertIn(event["before"][0], event["after"])
        for family, rules in families.items():
            for carrier in ("worker", "billing", "gateway"):
                observed = {rule for item in self.items if item["family"] == family
                            and item["carrier"] == carrier
                            for rule in self.report["results"][item["id"]]["rules"]}
                self.assertEqual(observed, rules)
                self.assertGreater(self.report["coverage"][family]["carriers"][carrier], 0)

    def test_custom_carrier_and_scoring(self):
        carriers = self.base / "custom"
        source = carriers / "renamed"
        shutil.copytree(DEFAULT / "gateway", source)
        for path in source.iterdir():
            path.write_text(path.read_text().replace("gateway", "customservice"))
        root = self.base / "alt"
        generate(root, carriers)
        report = suite(root)
        self.assertEqual(report["metrics"]["cases"], 89)
        self.assertFalse(report["mismatches"])
        # Deliberately mislabel one positive and re-seal the manifest.
        manifest = root / "manifest.json"
        data = json.loads(manifest.read_text())
        data["cases"][0]["expected"] = "benign"
        manifest.write_text(json.dumps(data))
        sums = root / "SHA256SUMS"
        lines = [line for line in sums.read_text().splitlines() if not line.endswith("  manifest.json")]
        lines.append(hashlib.sha256(manifest.read_bytes()).hexdigest() + "  manifest.json")
        sums.write_text("\n".join(lines)+"\n")
        report = suite(root)
        self.assertEqual(report["confusion_matrix"]["benign"]["tampering"], 1)
        self.assertEqual(report["metrics"]["FP"], 1)
        self.assertEqual(report["mismatches"], [data["cases"][0]["id"]])

    def test_baselines(self):
        comparison = self.report["comparison"]
        expected = {"diff-lines-only": (210, 51, 6, 0), "gosum-zip-only": (30, 0, 57, 180),
                    "gomod-version-only": (36, 18, 39, 174), "verifier.py": (210, 0, 57, 0)}
        families = comparison["per_family"]
        self.assertEqual(set(families), set(self.report["coverage"]))
        for checker, counts in expected.items():
            for key, value in zip(("TP", "FP", "TN", "FN"), counts):
                self.assertEqual(comparison["overall"][checker][key], value)
                self.assertEqual(sum(row[checker][key] for row in families.values()), value)
        for family in ("replace-single", "replace-block", "runtime", "restriction", "mod"):
            self.assertEqual(families[family]["gosum-zip-only"]["recall"], 0)
        self.assertEqual(families["churn"]["diff-lines-only"]["false_positive_rate"], 1)
        self.assertIsNone(families["churn"]["diff-lines-only"]["recall"])
        self.assertEqual(families["zip"]["gomod-version-only"]["TP"], 0)

    def test_sarif(self):
        command = [sys.executable, str(DEFAULT.parent / "verifier.py"), "--format", "sarif"]
        payload = json.loads(subprocess.check_output(command + ["--cases", str(self.root)]))
        self.assertEqual(payload["version"], "2.1.0")
        run, = payload["runs"]
        rules = {r["id"] for r in run["tool"]["driver"]["rules"]}
        self.assertEqual(len(run["results"]), 225)
        for finding in run["results"]:
            self.assertIn(finding["ruleId"], rules)
            self.assertIn(finding["level"], ("warning", "error"))
            self.assertIn(" -> ", finding["message"]["text"])
            loc = finding["locations"][0]["physicalLocation"]
            file = Path(unquote(loc["artifactLocation"]["uri"]))
            self.assertIn(file.name, ("go.mod", "go.sum"))
            lines = file.read_text().splitlines()
            self.assertTrue(1 <= loc["region"]["startLine"] <= len(lines))
        for variant, side, level in [("mod-remove-0", "before", "error"),
                                     ("context-local-0", "after", "warning"),
                                     ("zip-swap-0", "after", "error")]:
            pair = self.root / ("gateway-" + variant)
            result = json.loads(subprocess.check_output(command + [
                "--pair", str(pair / "before"), str(pair / "after")]))
            finding, = result["runs"][0]["results"]
            self.assertEqual(finding["level"], level)
            loc = finding["locations"][0]["physicalLocation"]
            file = Path(unquote(loc["artifactLocation"]["uri"])).resolve()
            self.assertEqual(file.parent, pair / side)
            line = file.read_text().splitlines()[loc["region"]["startLine"]-1]
            self.assertIn(line.split()[-1], finding["message"]["text"])

    def test_pinned_carriers(self):
        carriers = self.base / "pinned"
        source = carriers / "public" / "sample"
        source.mkdir(parents=True)
        files = {"go.mod": b"module demo.example.org/app\r\nrequire example.org/lib v1.2.3\r\n",
                 "go.sum": b"example.org/lib v1.2.3 h1:" + b"A"*43 + b"=\r\n",
                 "LICENSE": b"Test license fixture"}
        meta = {"repository": "https://example.org/demo/project", "commit": "ab"*20,
                "sha256": {k: hashlib.sha256(v).hexdigest() for k, v in files.items()}}
        for name, content in files.items():
            (source / name).write_bytes(content)
        metadata = source / "carrier.json"
        metadata.write_text(json.dumps(meta))
        command = [sys.executable, str(DEFAULT.parent / "scripts/validate_carrier.py"), str(source)]
        subprocess.run(command, check=True, capture_output=True)
        output = self.base / "public-results"
        generate(output, carriers, public=True)
        report = suite(output)
        self.assertEqual(report["metrics"]["cases"], 2)
        self.assertFalse(report["mismatches"])
        for name in ("go.mod", "go.sum"):
            self.assertEqual((output / "sample-zip-swap/before" / name).read_bytes(), files[name])
        for name, bad in [("LICENSE", b""), ("go.sum", b"bad digest"), ("go.mod", b"module x")]:
            with self.subTest(name=name):
                (source / name).write_bytes(bad)
                pins = dict(meta["sha256"], **{name: hashlib.sha256(bad).hexdigest()})
                metadata.write_text(json.dumps(dict(meta, sha256=pins)))
                with self.assertRaises(ValueError):
                    validate(source)
                (source / name).write_bytes(files[name])
        for bad in [dict(meta, commit="main"), dict(meta, sha256={}),
                    dict(meta, sha256=dict(meta["sha256"], LICENSE="0"*64))]:
            metadata.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                generate(output, carriers, public=True)
        metadata.write_text(json.dumps(meta))
        (source / "LICENSE").unlink()
        self.assertNotEqual(subprocess.run(command, capture_output=True).returncode, 0)
        (source / "LICENSE").symlink_to(source / "go.mod")
        with self.assertRaises(ValueError):
            validate(source)

    def test_independent_controls(self):
        before, after = self.base / "left", self.base / "right"
        for path in (before, after):
            path.mkdir()
            (path / "go.sum").touch()
        (before / "go.mod").write_text(
            "module example.org/app\ngo 1.22.0\nrequire example.org/x v1.9.9 // indirect\n")
        (after / "go.mod").write_text(
            'module "example.org/app"\ngo 1.23.0\nrequire (\n example.org/x v1.10.0 // indirect; kept\n)\n')
        self.assertEqual(compare(before, after)["verdict"], "benign")
        with (after / "go.mod").open("a") as out:
            out.write("replace example.org/x => ../sibling\n")
        self.assertEqual(compare(before, after)["verdict"], "context-dependent")
        with (after / "go.mod").open("a") as out:
            out.write("replace example.org/y => ../shared/../../external\n")
        result = compare(before, after)
        self.assertEqual(result["verdict"], "tampering")
        self.assertEqual(result["rules"], ["LOCAL_REVIEW", "REPLACE_ADDED"])


if __name__ == "__main__":
    unittest.main()
