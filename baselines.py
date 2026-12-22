"""Binary review heuristics. No access to case labels or the reference parser."""
import re


def lines(path):
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.partition("//")[0].strip()
        if line:
            yield line


def diff_lines_only(before, after):
    return any(list(lines(before / file)) != list(lines(after / file))
               for file in ("go.mod", "go.sum"))


def zip_hashes(directory):
    hashes = {}
    for line in lines(directory / "go.sum"):
        module, version, digest = line.split()
        if "/" not in version and digest.startswith("h1:"):
            hashes.setdefault((module, version), set()).add(digest)
    return hashes


def versions(directory):
    result = {}
    block = False
    for line in lines(directory / "go.mod"):
        if re.fullmatch(r"require\s*\(", line):
            block = True
        elif line == ")":
            block = False
        elif block or re.match(r"require\s", line):
            module, version = line.split()[-2:]
            result[module.strip('"')] = version
    return result


def changed(old, new):
    return any(old[key] != new[key] for key in old.keys() & new.keys())


def gosum_zip_only(before, after):
    return changed(zip_hashes(before), zip_hashes(after))


def gomod_version_only(before, after):
    return changed(versions(before), versions(after))


CHECKERS = {"diff-lines-only": diff_lines_only, "gosum-zip-only": gosum_zip_only,
            "gomod-version-only": gomod_version_only}


def scores(results):
    def ratio(a, b):
        return a / b if b else None

    def metrics(rows, name):
        counts = dict(TP=0, FP=0, TN=0, FN=0)
        for row in rows:
            actual = row["expected"] == "tampering"
            flag = row["verdict"] == "tampering" if name == "verifier.py" else row["baselines"][name]
            counts[("T" if flag == actual else "F") + ("P" if flag else "N")] += 1
        tp, fp, tn, fn = counts.values()
        return dict(**counts, precision=ratio(tp, tp+fp), recall=ratio(tp, tp+fn),
                    false_positive_rate=ratio(fp, fp+tn))

    def table(rows):
        return {name: metrics(rows, name) for name in (*CHECKERS, "verifier.py")}

    groups = {}
    for row in results.values():
        groups.setdefault(row["family"], []).append(row)
    return dict(overall=table(results.values()),
                per_family={k: table(groups[k]) for k in sorted(groups)})


def print_scores(comparison):
    print("\nFamily           Checker               TP  FP  TN  FN  Precision   Recall      FPR")
    for family, table in [*comparison["per_family"].items(), ("ALL", comparison["overall"])]:
        for name, row in table.items():
            rates = [row[k] for k in ("precision", "recall", "false_positive_rate")]
            print(f"{family:16} {name:20}", "{TP:3} {FP:3} {TN:3} {FN:3}".format(**row),
                  " ".join(("n/a" if r is None else f"{r:.2%}").rjust(w)
                           for r, w in zip(rates, (10, 8, 8))))
