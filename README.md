# orvian-goltb v0.3

Offline Go dependency diff benchmark with 267 synthetic cases across 12
families. From the repository root with Python 3.9+ and Make, run

```sh
make
```

This runs the tests, rebuilds the corpus, verifies SHA256SUMS and prints
overall and per-family comparisons. See `report.json` for `comparison.overall`,
`comparison.per_family`, individual baseline flags and reference evidence.
All processing uses the standard library. No network or Go commands run.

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

## Inspect a pair or export SARIF

```sh
python3 verifier.py --pair cases/gateway-zip-swap-0/before cases/gateway-zip-swap-0/after
python3 verifier.py --pair cases/gateway-zip-swap-0/before cases/gateway-zip-swap-0/after --format sarif --report pair.sarif
python3 verifier.py --format sarif --report suite.sarif
```

Omit `--report` for machine-readable stdout. SARIF 2.1.0 includes reference
findings only. High severity maps to error, medium to warning. Informational
edits are omitted. Run from the repository root for relative artifact URIs.
Changes point to the after snapshot and deletions to the before snapshot.
CI annotations require those paths to exist in the checkout. Pair mode
returns success on completed analysis even when it finds issues. Suite mode
fails on reference label or rule mismatches.

See the [public carrier contract](carriers/README.md) for opt-in offline
ingestion and the [datasheet](DATASHEET.md) for scoring limits. The author
supplied both the reference verifier and the labels. These scores do not
measure real-world effectiveness.
