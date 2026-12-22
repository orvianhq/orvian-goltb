# orvian-goltb v0.3 datasheet

## Purpose and provenance

The corpus exercises static comparisons of Go module metadata. All 267 pairs
are synthetic. Three hand-authored carriers represent a gateway, a billing
service and a background worker. Each has nine requirements, including indirect
and pseudo-version dependencies, local and fork replacements, exclusions,
retractions and Go runtime directives. They share a structural template.
No project files, dependency archives or observed incidents were collected.
The h1 strings encode SHA-256 digests of synthetic identifiers. They cannot
authenticate Go packages. Local replacement directories are fictional.

Each carrier contributes the same 89 mutations. The resulting pairs are
correlated and the class proportions are design choices. There is no held-out
test set. The optional [public carrier workflow](carriers/README.md) generates a
separate track of injected changes on commit-pinned inputs. No public
snapshots or historical incidents are included in these scores.

## Labels and coverage

The generator assigns labels and expected rule IDs at mutation time.
The checker receives only the two directories. The harness compares verdicts
and rule sets after classification. A mismatch in either fails the build.

| Family | Cases | Intended change |
|---|---:|---|
| zip | 15 | Fixed-version archive digest swap |
| mod | 30 | Module-file digest swap or removal |
| duplicate | 60 | Identical repeats and conflicting hashes for either artifact |
| replace-single | 15 | Redirect one standalone replacement |
| replace-block | 15 | Change a destination or fork version inside a block |
| buried | 18 | Add or remove a replacement during a patch bump |
| restriction | 21 | Drop an exclusion or retraction, or narrow a retracted interval |
| runtime | 18 | Lower a Go or toolchain version or skip minor releases |
| dependency | 18 | Promote an indirect dependency or lower a version during churn |
| churn | 24 | Add dependencies or checksums, or raise patch/minor versions |
| equivalent | 18 | Comments, spacing, ordering and CRLF conversions |
| context | 15 | Point a replacement at a project-local or sibling path |

The first nine families carry the **tampering** label under this benchmark's
policy. The label describes an injected change, not proof of malicious intent.
Even identical checksum repeats and direct promotions can be harmless.
Churn and equivalent edits are **benign**. The **context-dependent** cases
require repository or workspace knowledge. The checker normalizes relative
paths lexically and sends paths within the project or one parent level for
review. Absolute paths and deeper escapes trigger the tampering policy.
It does not inspect symlinks or infer actual trust boundaries.

## Reproduction and interpretation

Run `make` with Python 3.9+ and Make from the repository root. All processing
is offline and uses the standard library. No Go commands are required.
The manifest lists carrier, family, variant, expected verdict and rules.
SHA256SUMS covers the manifest and four files per pair. It detects drift
against that list and provides no independent signature.

In report.json, confusion matrix rows are expected labels and columns are
predictions. Coverage reports counts by family, carrier and label. Precision,
recall and false-positive rate treat tampering as positive and combine the
other two classes as negative. Accuracy uses all three labels. Evidence uses
parsed values, including sorted digest lists with multiplicity. Equivalent
syntax can yield empty evidence. A tampering finding takes precedence over
a context finding.

The parser handles the supplied directive subset. It compares numeric release
components, ignores prerelease ordering, and treats a changed retraction as a
removed declaration plus an addition. It does not prove interval containment,
resolve a dependency graph, validate Go builds, or detect arbitrary attacks.

## Four-checker comparison

| Checker | TP | FP | TN | FN | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| diff-lines-only | 210 | 51 | 6 | 0 | 80.46% | 100.00% | 89.47% |
| gosum-zip-only | 30 | 0 | 57 | 180 | 100.00% | 14.29% | 0.00% |
| gomod-version-only | 36 | 18 | 39 | 174 | 66.67% | 17.14% | 31.58% |
| verifier.py | 210 | 0 | 57 | 0 | 100.00% | 100.00% | 0.00% |

These baselines are synthetic reference models written for this benchmark.
No third-party commercial tools were evaluated. All four implementations
share the same scoring harness. Only tampering is positive. The 42 benign
and 15 context-dependent cases count as negatives. Undefined rates appear
as null in JSON and n/a on stdout.

The baselines read each pair independently of the verifier parser and labels.
The line model strips // comments, trims line edges and ignores blank lines.
It retains order and internal spacing. The ZIP model compares sets of h1
values for ZIP keys present on both sides. It catches 15 swaps and 15 new
conflicts but ignores identical duplicates and module-file hashes. The
version model compares requirement versions for shared module names in
blocks and single directives. It detects incidental bumps in buried cases
without identifying the redirection. New and retired keys are ignored by
both key-based models. No baseline produces a separate context verdict.

The overall figures are pooled case counts. Per-family scores in report.json
use the same denominators within each family. Families with only positives
have undefined FPR. Families with only negatives have undefined recall.

## Synthetic template inputs

To use another template set, copy a carrier directory under a new parent
directory and edit both files consistently. Run

```sh
python3 generator.py --carriers my-carriers --output my-cases
python3 verifier.py --cases my-cases --report my-report.json
```

Use one named subdirectory per service. Keep the supplied LF layout, tabbed
require blocks before replacements, the standalone local replacement, the
two-entry fork and sibling block, and the exclusion and retraction templates.
Names and dependency versions may vary. Keep at least three unreplaced direct
releases, two unreplaced indirect releases and an indirect pseudo-version.
Use v1.x.y releases with positive patch numbers for downgrade targets, paired
zip and module sums, three-component Go versions and a positive toolchain
patch. The generator expects template-compatible files, not arbitrary Go
repositories.

## Licensing and conflict of interest

Code license — TBD by the rights holder. Synthetic data license — TBD by the
rights holder. Future third-party carriers — record upstream attribution,
license and redistribution terms per revision before inclusion.

The benchmark author also supplies verifier.py and defines its scoring policy.
Results are a reference implementation self-check, not an independent
evaluation or an estimate of performance on real incidents.
