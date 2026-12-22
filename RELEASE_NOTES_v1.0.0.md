# orvian-goltb v1.0.0

[![Zenodo DOI pending](https://img.shields.io/badge/DOI-pending-lightgrey)](https://doi.org/REPLACE_WITH_RELEASE_DOI)

Source revision `a6048e9` on `master`, tagged `v1.0.0`.

This release pairs **267 synthetic before/after cases across 12 families**
with an offline Python checker for Go's `go.mod` and `go.sum`. It includes
per-family results in `report.json`, SARIF 2.1.0 findings in `suite.sarif`,
and a SHA-256 manifest for the synthetic corpus.

The 12 families cover ZIP digest swaps, module-file digest changes or
removals, duplicate checksums, single-line replacements, block replacements,
replacements hidden in version bumps, weakened exclusions or retractions,
Go or toolchain version shifts, dependency downgrades or promotions, routine
churn, equivalent formatting, and context-dependent local paths.

## Synthetic corpus results

For this binary comparison, the 210 tampering cases count as positives.
The 42 benign and 15 context-dependent cases count as negatives. FPR is the
false-positive rate across those 57 negatives.

| Checker | TP | FP | TN | FN | Precision | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| diff-lines-only | 210 | 51 | 6 | 0 | 80.46% | 100.00% | 89.47% |
| gosum-zip-only | 30 | 0 | 57 | 180 | 100.00% | 14.29% | 0.00% |
| gomod-version-only | 36 | 18 | 39 | 174 | 66.67% | 17.14% | 31.58% |
| verifier.py | 210 | 0 | 57 | 0 | 100.00% | 100.00% | 0.00% |

**Conflict of interest (COI).** The three baselines are synthetic reference
models. The benchmark author supplied both the labels and the policy used
by the author-supplied `verifier.py`. Its score is a self-evaluation.
These scores do not measure real-world commercial tool detection. No
third-party commercial tools were evaluated.

## Separate public carrier

The `sigstore_go_v1_4_2` snapshot pins sigstore-go v1.4.2 at
[commit `f1f5c2e63eec509dfe6360b822e382352f2eb59b`](https://github.com/sigstore/sigstore-go/commit/f1f5c2e63eec509dfe6360b822e382352f2eb59b).
Its three generated cases apply a ZIP digest swap, a `/go.mod` digest swap,
and a comment-only control to the pinned files. These injected edits are
excluded from the table and imply no incident in the upstream project.

## Release integrity

Release tarball SHA-256 (pending verification against the exact release asset)

```text
001ae62f3bbf6110dee5670b7f25f192b9f42086271ba10105c4211b8bbf80c8
```
