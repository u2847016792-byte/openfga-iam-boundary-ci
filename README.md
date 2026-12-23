# OpenFGA IAM Boundary CI

[![OpenFGA IAM boundary CI](https://github.com/u2847016792-byte/openfga-iam-boundary-ci/actions/workflows/ci.yml/badge.svg)](https://github.com/u2847016792-byte/openfga-iam-boundary-ci/actions/workflows/ci.yml)

A security regression project for [OpenFGA](https://github.com/openfga/openfga), built around a [pinned source revision](security/openfga-revision.txt). Its **16 boundary matrices** turn authentication, API permissions, store isolation, authorization decisions, and data integrity rules into **51 executable scenarios**. The project builds and tests OpenFGA locally; it does not deploy it.

A boundary matrix states a rule that must hold where trust changes. Positive checks exercise permitted behavior; negative probes check that restricted behavior is rejected. The [matrix catalog](security/matrices/catalog.json) is the source of truth for the rules and scenario IDs.

## Boundary graph

![OpenFGA IAM boundary graph showing 16 matrices, 51 scenarios, and the known ListStores failure](docs/assets/boundary-matrix-graph.png)

Large nodes are matrices; small green and pink dots are positive and negative scenarios. Gray links connect matrices that share source coverage. The amber dot identifies the observed failure in `FGA-LIST-STORES-01-N1`.

## Current baseline

| Check | Result at the pinned revision |
| --- | --- |
| Live IAM scenarios | **50 PASS · 1 FAIL · 0 SKIP** |
| Mutation sensitivity | **60 KILLED · 0 SURVIVED** |

The failing ListStores scenario shows that a client allowed to call the list API, but not allowed to view any store, can still receive store metadata. This is a real behavioral failure in the tested revision, so the CI gate is **red**. See the [upstream fix proposal](https://github.com/openfga/openfga/pull/3487); this repository does not treat the proposal as an applied fix.

Mutation probes are a separate check of the test oracles. They inject simulated faults into the test HTTP adapter, **not** OpenFGA source. A killed mutation means a scenario noticed that simulated fault; it does not establish a new product vulnerability. The [mutation catalog](security/matrices/mutations.json) binds each probe to the matrix it challenges.

## CI overview

`Pull request → catalog and source review → build pinned OpenFGA → 51 live scenarios → 60 mutation probes → evidence and verdict`

The main [GitHub Actions workflow](.github/workflows/ci.yml) runs on pull requests, pushes to `main`, and manual dispatch. If the pinned source changes, CI compares exact SHA-256 fingerprints of relevant Go files and dependencies, then requires a coverage decision before the behavioral run. A failed or missing scenario result makes CI red; `SKIP` never counts as `PASS`. A separate [manual sensitivity workflow](.github/workflows/sensitivity.yml) can run one mutation, one matrix, or the full mutation set.

<details>
<summary>Run the checks locally</summary>

With Go 1.27.5, Python 3.12, and a checkout of `openfga/openfga` beside this repository:

```bash
python3 -m pip install -r requirements.txt
python3 scripts/matrix_ci.py validate --source ../openfga
mkdir -p artifacts
cd ../openfga
go build -o ../openfga-iam-boundary-ci/artifacts/openfga ./cmd/openfga
go build -o ../openfga-iam-boundary-ci/artifacts/grpc-probe ../openfga-iam-boundary-ci/scripts/grpc_probe.go
cd ../openfga-iam-boundary-ci
python3 scripts/run_all.py --binary artifacts/openfga --grpc-probe artifacts/grpc-probe --revision "$(cat security/openfga-revision.txt)"
python3 scripts/sensitivity.py --binary artifacts/openfga --grpc-probe artifacts/grpc-probe --matrix all
```

The local run returns a nonzero exit code while the known ListStores failure remains. Reports and per-scenario evidence are written under `artifacts/`.

</details>

The observed verdicts describe isolated local profiles at the pinned revision, not the security of a production OpenFGA deployment.
