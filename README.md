# OpenFGA IAM boundary CI

CI for the existing OpenFGA IAM boundary catalog: 16 matrices and 51 executable scenarios. The source revision is pinned in [`security/openfga-revision.txt`](security/openfga-revision.txt); OpenFGA is built from that revision for each CI run. The project does not deploy OpenFGA.

The workflow reviews exact SHA-256 changes to tracked production Go files and Go dependencies when the pinned revision moves. New changes need a documented coverage decision before the behavioral run. It then executes the catalog on isolated local memory and SQLite profiles, including PSK, a loopback OIDC issuer, HTTP, and gRPC. Every scenario must have fresh evidence. A FAIL or missing result makes CI red; SKIP never counts as PASS.

The currently pinned source reproduces one known failure: `FGA-LIST-STORES-01-N1` can disclose store metadata to a list-only client. CI is expected to stay red for this revision. The corresponding upstream [fix proposal](https://github.com/openfga/openfga/pull/3487) is still under review; this repository does not treat the proposal as merged or the issue as fixed.

The 60 mutation probes check whether existing scenario oracles notice plausible authorization, authentication, list, model, and state errors. Two are compound probes where a simulated scope error affects two APIs in sequence. They alter the test HTTP adapter only, never OpenFGA source; a killed probe does **not** prove a product vulnerability. `security/matrices/mutations.json` binds every probe to its matrix SHA-256, so a matrix edit invalidates its probes until reviewed. The real ListStores failure is detected by the live negative scenario, independently of these synthetic probes.

The main workflow can also be started manually. A separate **Manual OpenFGA matrix sensitivity** workflow runs one mutation ID, all probes for one matrix, or all 60 probes without the full deterministic suite.

Local run with Go 1.27.5 and Python 3.12:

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

`artifacts/matrix-results.json` and the GitHub Actions artifact contain the per-scenario verdicts and evidence. The local run exits nonzero while the known ListStores failure remains.
