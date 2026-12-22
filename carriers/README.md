# Offline carrier contract

The top-level billing, gateway and worker directories are synthetic templates.
Keep public inputs under the reserved `public/` directory. Ordinary `make`
skips that directory, keeping the 267-case comparison stable.

## Add a pinned snapshot

Use an already available local snapshot of a public repository. Check its
license and attribution requirements before redistribution. Create a directory
like this, using only ASCII letters, digits, underscores and hyphens for its name.

```text
carriers/public/example/
    carrier.json
    go.mod
    go.sum
    LICENSE
```

Copy the original bytes from the same commit. Preserve line endings. Copy the
applicable license text to LICENSE even if upstream uses a different filename.
All four required paths must be regular files, with no symlinks. Put only
carrier directories directly inside public/. Additional files within a carrier
are ignored. Keep upstream notices with any redistributed data.

Use this JSON shape, replacing all placeholders with verified values.

```json
{
  "repository": "https://example.org/owner/project",
  "commit": "<full lowercase 40- or 64-hex Git object ID>",
  "sha256": {
    "go.mod": "<64 lowercase hex digits>",
    "go.sum": "<64 lowercase hex digits>",
    "LICENSE": "<64 lowercase hex digits>"
  }
}
```

Use an HTTPS repository URL with at least two path components, no credentials,
query, fragment or trailing slash. The commit cannot be all zeros. Exact keys
are required. Compute each pin over the unmodified bytes. To inspect hashes
locally, run this from the project root.

```sh
python3 - <<'PY'
from pathlib import Path
import hashlib
for name in ("go.mod", "go.sum", "LICENSE"):
    print(name, hashlib.sha256((Path("carriers/public/example") / name).read_bytes()).hexdigest())
PY
```

Compare these against a trusted local record. The validator detects drift
from the supplied pins. It cannot authenticate the stated commit, verify
public availability, or determine whether a license grants permission.

## Accepted inputs

- Nonempty UTF-8 text without NULs. Both LF and CRLF are accepted.
- A module declaration and at least one versioned requirement. The parser
  supports module, go, toolchain, require, replace, exclude and retract.
  Use canonical vX.Y.Z versions, optionally with prerelease or build suffixes.
  No template layout, particular dependency count or replacement is required.
- Each go.sum line contains a module, version optionally ending in /go.mod,
  and an h1 digest encoding 32 bytes in Base64. Keys must be unique. At least
  one ZIP entry is required. The checks cover the supported subset of Go
  syntax and do not establish whether the project builds.

## Validate and generate

From the project root, use a fresh output directory for each new set of inputs.

```sh
python3 scripts/validate_carrier.py carriers/public/example
python3 generator.py --public --output public-cases
python3 verifier.py --cases public-cases --report public-report.json
```

The generator revalidates every public carrier before writing cases. Invalid
input exits nonzero. The manifest records source metadata and pins. Every
before pair is byte-identical to its input. Each carrier gets a swap of the
first ZIP digest, a swap of the first module-file digest if present, and a
comment control. These are synthetic edits on pinned files, not historical
incidents. The workflow neither resolves dependencies nor executes Go,
repository code, network requests or Git commands.
