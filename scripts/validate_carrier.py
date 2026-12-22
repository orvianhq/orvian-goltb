"""Check local public carrier pins and supported input syntax without executing Go."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import re
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from verifier import read_mod

FILES = ("go.mod", "go.sum", "LICENSE")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    require(len(dict(pairs)) == len(pairs), "Duplicate metadata key")
    return dict(pairs)


def validate(root):
    require(root.is_dir() and not root.is_symlink() and
            re.fullmatch(r"[A-Za-z0-9_-]+", root.name), "Invalid carrier directory")
    for name in (*FILES, "carrier.json"):
        path = root / name
        require(path.is_file() and not path.is_symlink(), f"Missing or unsafe {name}")
    meta = json.loads((root / "carrier.json").read_bytes(), object_pairs_hook=unique)
    require(isinstance(meta, dict) and set(meta) == {"repository", "commit", "sha256"},
            "Expected repository, commit and sha256")
    require(isinstance(meta["repository"], str) and re.fullmatch(
        r"https://[a-zA-Z0-9.-]+/[\w.-]+(?:/[\w.-]+)+", meta["repository"]), "Invalid repository")
    commit = meta["commit"]
    require(isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", commit)
            and commit.strip("0"), "Expected full lowercase commit ID")
    pins = meta["sha256"]
    require(isinstance(pins, dict) and set(pins) == set(FILES), "Missing or extra SHA-256 pins")
    for name in FILES:
        content = (root / name).read_bytes()
        require(content.decode("utf-8").strip() and b"\0" not in content, f"Empty or binary {name}")
        require(hashlib.sha256(content).hexdigest() == pins[name], f"SHA-256 mismatch for {name}")

    try:
        data = read_mod(root / "go.mod")
    except IndexError as exc:
        raise ValueError("Incomplete go.mod directive") from exc
    require(len(data["module"]) == 1 and data["require"], "Missing module or requirements")
    for value in data["require"].values():
        require(re.fullmatch(r"v\d+\.\d+\.\d+[\w.+-]*", value["version"]), "Invalid required version")
    seen = set()
    zip_found = False
    for line in (root / "go.sum").read_text(encoding="utf-8").splitlines():
        module, version, digest = line.split()
        require(re.fullmatch(r"v\d+\.\d+\.\d+[\w.+-]*(?:/go\.mod)?", version), "Invalid sum version")
        require((module, version) not in seen, "Duplicate checksum key")
        seen.add((module, version))
        require(digest.startswith("h1:") and len(base64.b64decode(digest[3:], validate=True)) == 32,
                "Expected h1 SHA-256 digest")
        zip_found |= "/" not in version
    require(zip_found, "Missing ZIP digest")
    return meta


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        meta = validate(args.directory)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(f"Validated {args.directory} at {meta['commit']}")


if __name__ == "__main__":
    main()
