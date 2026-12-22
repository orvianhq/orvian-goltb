"""Offline static checker for the Go directive subset used in the corpus."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import posixpath
import os

import baselines


def read_mod(path, locations=None):
    data = {kind: {} for kind in ("module", "go", "toolchain", "require", "replace", "exclude", "retract")}
    block = None
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        fields = re.findall(r'"(?:\\.|[^"\\])*"|//.*|=>|[][(),]|[^\s()\[\],]+', line)
        comment = fields.pop() if fields and fields[-1].startswith("//") else ""
        if not fields:
            continue
        if block and fields == [")"]:
            block = None
            continue
        kind = block or fields.pop(0)
        if kind not in data:
            raise ValueError(f"Unsupported directive: {kind}")
        if not block and fields == ["("]:
            block = kind
            continue
        fields = [json.loads(x) if x.startswith('"') else x for x in fields]
        if kind == "replace":
            i = fields.index("=>")
            key, value = " ".join(fields[:i]), " ".join(fields[i+1:])
        elif kind == "require":
            key, version = fields
            value = dict(version=version, indirect=bool(re.match(r"//\s*indirect(?:$|;)", comment.strip())))
        elif kind == "exclude":
            key, value = " ".join(fields), True
        elif kind == "retract":
            key, value = "".join(fields), True
        else:
            key, value = kind, fields[0]
        if locations is not None:
            locations[kind, key] = number
        data[kind][key] = value
    if block:
        raise ValueError("Unclosed directive block")
    return data


def read_sum(path, locations=None):
    result = {}
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip():
            module, version, digest = line.split()
            if locations is not None:
                locations["mod" if "/" in version else "zip", module+" "+version] = number
            result.setdefault((module, version), []).append(digest)
    return {key: sorted(values) for key, values in result.items()}


LABELS = ("tampering", "context-dependent", "benign")


def version(value):
    parts = value.removeprefix("go").lstrip("v").split("-")[0].split(".")
    return tuple(map(int, parts)) + (0,) * (3-len(parts))


def review_local(target):
    if not target.startswith(("./", "../")) or " " in target:
        return False
    path = posixpath.normpath(target)
    return path != "../.." and not path.startswith("../../")


def compare(before, after):
    locations = [{}, {}]
    inputs = list(zip((before, after), locations))
    old, new = [read_mod(d / "go.mod", loc) for d, loc in inputs]
    left, right = [read_sum(d / "go.sum", loc) for d, loc in inputs]
    evidence = []

    def record(file, kind, key, a, b, rule=None, reason="Routine dependency metadata change."):
        if rule is None:
            severity = "info"
        elif rule in ("LOCAL_REVIEW", "SUM_DUPLICATE", "DEP_PROMOTED"):
            severity = "medium"
        else:
            severity = "high"
        evidence.append(dict(file=file, line=locations[b is not None][kind, key], kind=kind, key=key, before=a, after=b,
                             rule_id=rule or "METADATA_CHANGE", severity=severity, reason=reason))

    for kind in old:
        for key in sorted(old[kind].keys() | new[kind].keys()):
            a, b = old[kind].get(key), new[kind].get(key)
            if a == b:
                continue
            def change(*args):
                record("go.mod", kind, key, a, b, *args)

            if kind == "replace":
                if b and review_local(b):
                    change("LOCAL_REVIEW", "Relative replacement requires repository layout and trust context.")
                else:
                    action = "REMOVED" if not b else "ADDED" if not a else "CHANGED"
                    change("REPLACE_" + action, "Module resolution source or target version changed.")
            elif kind in ("exclude", "retract") and b is None:
                change(kind.upper()+"_REMOVED", "A declared restriction disappeared or changed scope.")
            elif kind in ("go", "toolchain") and a and b:
                x, y = version(a), version(b)
                if y < x or y[0] != x[0] or y[1] > x[1]+1:
                    change(kind.upper()+"_SHIFT", "Downgrade or jump beyond one minor release.")
                else:
                    change()
            elif kind == "require" and a and b:
                promoted = a["indirect"] and not b["indirect"]
                lower = version(b["version"]) < version(a["version"])
                if lower:
                    change("DEP_DOWNGRADE", "Required version decreased.")
                if promoted:
                    change("DEP_PROMOTED", "Indirect dependency became direct.")
                if not lower and not promoted:
                    change()
            else:
                change()

    for key in sorted(left.keys() | right.keys()):
        a, b = left.get(key), right.get(key)
        if a == b:
            continue
        module, ver = key
        base, _, suffix = ver.partition("/")
        kind = "mod" if suffix else "zip"
        required = new["require"].get(module, {}).get("version") == base
        replaced = any(k in new["replace"] for k in (module, f"{module} {base}"))
        rule, reason = None, "Checksum added or retired."
        if b and len(b) > 1:
            if len(set(b)) > 1:
                rule, reason = "SUM_CONFLICT", "Multiple digests for the same artifact."
            else:
                rule, reason = "SUM_DUPLICATE", "Repeated checksum for the same artifact."
        elif a and b and set(a) != set(b):
            rule, reason = kind.upper()+"_SWAP", "Digest changed at a fixed version."
        elif suffix and not b and ((module, base) in right or (required and not replaced)):
            rule, reason = "MOD_REMOVED", "go.mod digest removed for a retained version."
        record("go.sum", kind, " ".join(key), a, b, rule, reason)
    rules = sorted({e["rule_id"] for e in evidence if e["severity"] != "info"})
    verdict = "benign"
    if rules:
        verdict = "context-dependent" if rules == ["LOCAL_REVIEW"] else "tampering"
    return dict(verdict=verdict, rules=rules, evidence=evidence)


def check_checksums(root):
    expected = {}
    for line in (root / "SHA256SUMS").read_text().splitlines():
        digest, name = line.split("  ", 1)
        if name in expected:
            raise ValueError("Duplicate checksum entry")
        expected[name] = digest
    actual = {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in root.rglob("*") if p.is_file() and p != root / "SHA256SUMS"}
    if expected != actual:
        bad = sorted(k for k in expected.keys() | actual.keys() if expected.get(k) != actual.get(k))
        raise ValueError(f"Checksum verification failed for {bad}")


def suite(root):
    check_checksums(root)
    results, coverage, errors = {}, {}, []
    matrix = {label: dict.fromkeys(LABELS, 0) for label in LABELS}
    manifest = json.loads((root / "manifest.json").read_text())
    for item in manifest["cases"]:
        name, expected, family = item["id"], item["expected"], item["family"]
        if name in results or not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
            raise ValueError(f"Invalid or repeated case ID: {name}")
        case = root / name
        result = results[name] = compare(case / "before", case / "after")
        result["baselines"] = {key: checker(case / "before", case / "after")
                               for key, checker in baselines.CHECKERS.items()}
        predicted = result["verdict"]
        matrix[expected][predicted] += 1
        row = coverage.setdefault(family, dict(total=0, correct=0, carriers={},
                                               expected=dict.fromkeys(LABELS, 0),
                                               predicted=dict.fromkeys(LABELS, 0)))
        row["total"] += 1
        row["correct"] += predicted == expected
        carrier = item["carrier"]
        row["carriers"][carrier] = row["carriers"].get(carrier, 0) + 1
        row["expected"][expected] += 1
        row["predicted"][predicted] += 1
        result.update(expected=expected, family=family, expected_rules=item["rules"])
        if predicted != expected or result["rules"] != sorted(item["rules"]):
            errors.append(name)
    comparison = baselines.scores(results)
    metrics = dict(comparison["overall"]["verifier.py"], cases=len(results),
                   accuracy=sum(matrix[k][k] for k in LABELS) / len(results))
    return dict(track=manifest["track"], comparison=comparison, version=manifest["version"], results=results, metrics=metrics,
                coverage=coverage, confusion_matrix=matrix, mismatches=errors)


def summary(report):
    print(f"{'Family':20} {'Cases':>6} {'Correct':>8}")
    for name, row in sorted(report["coverage"].items()):
        print(f"{name:20} {row['total']:6} {row['correct']:8}")
    print("\nExpected / predicted " + "".join(f"{label:>20}" for label in LABELS))
    for label, counts in report["confusion_matrix"].items():
        print(f"{label:21}" + "".join(f"{counts[k]:20}" for k in LABELS))
    baselines.print_scores(report["comparison"])
    if report["mismatches"]:
        print("Verdict or rule mismatches:", *report["mismatches"])


def sarif(report, root, pair=None):
    from urllib.parse import quote

    findings, rules = [], {}
    cases = [(pair, report)] if pair else (
        ((root / name / "before", root / name / "after"), result)
        for name, result in report["results"].items())
    for directories, result in cases:
        for event in result["evidence"]:
            if event["severity"] == "info":
                continue
            rule = event["rule_id"]
            rules.setdefault(rule, {"id": rule, "shortDescription": {"text": event["reason"]}})
            path = directories[int(event["after"] is not None)] / event["file"]
            uri = quote(os.path.relpath(path).replace(os.sep, "/"))
            text = "{} {} -> {}. {}".format(event["key"], json.dumps(event["before"]),
                                            json.dumps(event["after"]), event["reason"])
            location = {"artifactLocation": {"uri": uri}, "region": {"startLine": event["line"]}}
            findings.append({"ruleId": rule, "level": "error" if event["severity"] == "high" else "warning",
                             "message": {"text": text}, "locations": [{"physicalLocation": location}]})
    driver = {"name": "orvian-goltb", "version": "0.3", "rules": list(rules.values())}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": driver}, "results": findings}]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cases", type=Path, default=Path("cases"))
    parser.add_argument("--pair", type=Path, nargs=2, metavar=("BEFORE", "AFTER"))
    parser.add_argument("--report", type=Path)
    parser.add_argument("--format", choices=("json", "sarif"), default="json")
    args = parser.parse_args()
    report = compare(*args.pair) if args.pair else suite(args.cases)
    payload = sarif(report, args.cases, args.pair) if args.format == "sarif" else report
    output = json.dumps(payload, indent=2) + "\n"
    if args.report:
        args.report.write_bytes(output.encode())
        if not args.pair:
            summary(report)
    else:
        print(output, end="")
    return int(bool(report.get("mismatches")))


if __name__ == "__main__":
    sys.exit(main())
