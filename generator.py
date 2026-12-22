"""Generate OLTB v0.3 pairs from offline, template-compatible carrier directories."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re

from scripts.validate_carrier import validate

T, C, B = "tampering", "context-dependent", "benign"
DEFAULT = Path(__file__).resolve().parent / "carriers"


def digest(key):
    return "h1:" + base64.b64encode(hashlib.sha256(key.encode()).digest()).decode()


def sums(key):
    return [k + " " + digest(k) for k in (key, key + "/go.mod")]


def edit(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"Expected one occurrence of {old!r}")
    return text.replace(old, new)


def mutate(mod, rows):
    """Yield family, variant, verdict, expected rule, module text and checksum rows."""
    requirements = re.findall(r"^\t(\S+ v\S+)(?: // indirect)?$", mod.split("\nreplace ")[0], re.M)
    # Select roles by module identity, not by the order within require blocks.
    single = re.search(r"^replace .+ => .+$", mod, re.M)[0]
    block = re.search(r"^replace \(\n(.+)\n(.+)\n\)", mod, re.M)
    remote, sibling = block.groups()
    dest = remote.split(" => ")[1]
    by_name = {key.split()[0]: key for key in requirements}
    local = by_name[single.split()[1]]
    forked = by_name[remote.split()[0]]
    shared = by_name[sibling.split()[0]]
    available = [k for k in requirements if k not in (local, forked, shared)]
    direct = [k for k in available if k + " // indirect" not in mod]
    indirects = [k for k in available if k + " // indirect" in mod]
    a, b, c = direct[:3]
    d, e = [k for k in indirects if "-" not in k][:2]
    pseudo = next(k for k in indirects if "-" in k)
    targets = [a, b, d, e, pseudo]
    for i, key in enumerate(targets):
        for suffix, family, rule in [("", "zip", "ZIP_SWAP"), ("/go.mod", "mod", "MOD_SWAP")]:
            k = key + suffix
            row, = [r for r in rows if r.startswith(k + " ")]
            changed = k + " " + digest(k + ":alternate")
            other = [r for r in rows if r != row]
            yield family, f"swap-{i}", T, rule, mod, other + [changed]
            if suffix:
                yield family, f"remove-{i}", T, "MOD_REMOVED", mod, other
            yield "duplicate", f"{family}-conflict-{i}", T, "SUM_CONFLICT", mod, rows + [changed]
            yield "duplicate", f"{family}-repeat-{i}", T, "SUM_DUPLICATE", mod, rows + [row]

    def redirect(line, target):
        src, previous = line.split(" => ")
        updated = [r for r in rows if not r.startswith(previous + " ")]
        if " " in target:
            updated += sums(target)
        return edit(mod, line, src + " => " + target), updated

    for family, line in [("replace-single", single), ("replace-block", remote)]:
        original_version = (forked if line == remote else local).split()[1]
        for variant, target in [
            ("absolute", "/opt/unreviewed/lib"), ("escape", "../../../outside"),
            ("fork", "mirror.example.net/lib " + original_version),
            ("older", dest.split()[0] + " v1.0.1"),
            ("newer", dest.split()[0] + " v1.20.0")]:
            yield family, variant, T, "REPLACE_CHANGED", *redirect(line, target)

    def bump(key, minor=False, down=False, text=mod, source=rows):
        module, version = key.split()
        major, x, y = version.split(".")
        new = f"{module} {major}.{int(x)+1}.0" if minor else (
            f"{module} {major}.{x}.{int(y) + (-1 if down else 1)}")
        return edit(text, "\t"+key, "\t"+new), [r for r in source if not r.startswith(key + " ")] + sums(new)

    for i, key in enumerate([a, b, c]):
        text, updated = bump(key)
        extra = f"replace {d.split()[0]} => mirror.example.net/hidden v1.2.0\n"
        yield "buried", f"add-{i}", T, "REPLACE_ADDED", text + "\n" + extra, [
            r for r in updated if not r.startswith(d + " ")] + sums("mirror.example.net/hidden v1.2.0")
        line, original = [(single, local), (remote, forked), (sibling, shared)][i]
        yield "buried", f"remove-{i}", T, "REPLACE_REMOVED", edit(text, line+"\n", ""), [
            r for r in updated if line != remote or not r.startswith(dest + " ")] + sums(original)
        for minor in (False, True):
            yield "churn", f"{'minor' if minor else 'patch'}-{i}", B, None, *bump(key, minor)
        yield "dependency", f"downgrade-{i}", T, "DEP_DOWNGRADE", *bump(
            [d, e, a][i], down=True, text=text, source=updated)
        indirect = [d, e, pseudo][i]
        yield "dependency", f"promotion-{i}", T, "DEP_PROMOTED", edit(
            text, indirect + " // indirect", indirect), updated

    extra = "extra.example.org/observer v1.3.0"
    yield "churn", "addition", B, None, mod + "\nrequire " + extra + "\n", rows + sums(extra)
    yield "churn", "sum-only", B, None, mod, rows + sums(extra)
    for kind in ("exclude", "retract"):
        lines = mod.split(kind + " (\n")[1].split("\n)")[0].splitlines()
        for i, line in enumerate(lines):
            yield "restriction", f"{kind}-{i}", T, kind.upper()+"_REMOVED", edit(mod, line+"\n", ""), rows
    for i, interval in enumerate(["[v1.0.1, v1.0.4]", "[v1.0.0, v1.0.2]", "v1.0.0"]):
        yield "restriction", f"narrow-{i}", T, "RETRACT_REMOVED", edit(
            mod, "[v1.0.0, v1.0.4]", interval), rows

    for kind, prefix in [("go", "1."), ("toolchain", "go1.")]:
        old = re.search(rf"^{kind} (\S+)$", mod, re.M)[1]
        minor, patch = map(int, old[len(prefix):].split("."))
        offsets = [(minor-1, 0), (minor-2, 0), (minor+4, 0)] if kind == "go" else [
            (minor, patch-1), (minor+3, 0), (minor+5, 0)]
        versions = [f"{prefix}{x}.{y}" for x, y in offsets]
        for i, version in enumerate(versions):
            yield "runtime", f"{kind}-{i}", T, kind.upper()+"_SHIFT", edit(
                mod, kind+" "+old, kind+" "+version), rows

    for label, text in [
        ("comment", "// replace fake.example.org/lib => /tmp/x\n" + mod),
        ("spaces", mod.replace("\t", "    ").replace(" => ", "   =>   ")),
        ("blocks", "\n\n".join(mod.rstrip().split("\n\n")[:3] +
                               mod.rstrip().split("\n\n")[3:][::-1]) + "\n"),
        ("replace-order", edit(mod, remote+"\n"+sibling, sibling+"\n"+remote)),
        ("crlf", mod.replace("\n", "\r\n")),
        ("sum-order", mod)]:
        yield "equivalent", label, B, None, text, rows[::-1] if label == "sum-order" else rows
    for i, path in enumerate(["../common", "../shared/lib", "./local", "./modules/lib", "../platform/api"]):
        yield "context", f"local-{i}", C, "LOCAL_REVIEW", *redirect(single, path)


def public_pairs(mod, raw):
    # Preserve every byte outside the edited digest, including CRLF and final newline.
    lines = raw.splitlines(keepends=True)
    emitted = set()
    for i, line in enumerate(lines):
        module, version, old = line.split()
        family = "mod" if version.endswith(b"/go.mod") else "zip"
        if family in emitted:
            continue
        emitted.add(family)
        new = digest(old.decode() + ":alternate").encode()
        changed = list(lines)
        changed[i] = line.replace(old, new)
        yield family, "swap", T, family.upper()+"_SWAP", mod, b"".join(changed)
    yield "equivalent", "comment", B, None, b"// offline control\n"+mod, raw


def synthetic_pairs(mod, raw):
    for family, variant, label, rule, text, rows in mutate(mod.decode(), raw.decode().splitlines()):
        yield family, variant, label, rule, text.encode(), ("\n".join(rows)+"\n").encode()


def generate(root, carriers=DEFAULT, public=False):
    records, files, sources = [], {}, {}
    if public:
        carriers = carriers / "public"
        if carriers.is_symlink() or root.resolve().is_relative_to(carriers.resolve()):
            raise ValueError("Use a separate output directory and a regular public directory")
    for carrier in sorted(carriers.iterdir()):
        if not carrier.is_dir() or (not public and carrier.name == "public"):
            continue
        if carrier.is_symlink() or not re.fullmatch(r"[a-zA-Z0-9_-]+", carrier.name):
            raise ValueError("Invalid carrier name")
        if public:
            sources[carrier.name] = validate(carrier)
        mod = (carrier / "go.mod").read_bytes()
        raw = (carrier / "go.sum").read_bytes()
        pairs = public_pairs if public else synthetic_pairs
        for family, variant, label, rule, text, updated in pairs(mod, raw):
            name = f"{carrier.name}-{family}-{variant}"
            records.append(dict(id=name, carrier=carrier.name, family=family, variant=variant,
                                expected=label, rules=[rule] if rule else []))
            for side, content, hashes in [("before", mod, raw), ("after", text, updated)]:
                files[f"{name}/{side}/go.mod"] = content
                files[f"{name}/{side}/go.sum"] = hashes
    if not records or len(files) != 4 * len(records):
        raise ValueError("Missing carriers or duplicate IDs")
    manifest = dict(dataset="orvian-goltb", version="0.3", cases=records,
                    track="public" if public else "synthetic", sources=sources)
    files["manifest.json"] = (json.dumps(manifest, indent=2, sort_keys=True)+"\n").encode()
    files["SHA256SUMS"] = "".join(f"{hashlib.sha256(files[p]).hexdigest()}  {p}\n"
                                  for p in sorted(files)).encode()
    for path in root.rglob("*"):
        if path.is_symlink() or (path.is_file() and path.relative_to(root).as_posix() not in files):
            raise ValueError(f"Unexpected output path: {path}. Use a fresh --output directory.")
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("cases"))
    parser.add_argument("--carriers", type=Path, default=DEFAULT)
    parser.add_argument("--public", action="store_true", help="use pinned carriers under public/")
    args = parser.parse_args()
    try:
        generate(args.output, args.carriers, args.public)
    except (OSError, ValueError) as error:
        parser.error(str(error))
