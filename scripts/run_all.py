#!/usr/bin/env python3
"""Run every locally executable OpenFGA matrix scenario and publish one verdict."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "artifacts/evidence"
RUNNERS = ("run_core_http.py", "run_identity_acl.py", "run_psk.py", "run_sql_atomicity.py")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--grpc-probe", type=Path, required=True)
    parser.add_argument("--revision", required=True)
    args = parser.parse_args()
    if not args.binary.is_file() or not args.grpc_probe.is_file():
        parser.error("built OpenFGA and gRPC probe binaries are required")
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    for path in (*EVIDENCE.glob("*_results.json"), *EVIDENCE.glob("*.log")):
        path.unlink()
    env = os.environ.copy()
    env.update(OPENFGA_BIN=str(args.binary.resolve()),
               OPENFGA_GRPC_PROBE_BIN=str(args.grpc_probe.resolve()),
               OPENFGA_REVISION=args.revision)
    runner_errors = []
    with tempfile.TemporaryDirectory(prefix="openfga-boundary-ci-") as temp_dir:
        env["OPENFGA_RUN_DIR"] = temp_dir
        for runner in RUNNERS:
            print(f"\n=== {runner} ===", flush=True)
            proc = subprocess.run([sys.executable, str(ROOT / "scripts" / runner)],
                                  cwd=ROOT, env=env, check=False)
            if proc.returncode:
                runner_errors.append(f"{runner}: exit {proc.returncode}")
    report = subprocess.run([sys.executable, str(ROOT / "scripts/matrix_ci.py"), "report",
                             "--evidence-dir", str(EVIDENCE), "--revision", args.revision,
                             "--out", str(ROOT / "artifacts/matrix-results.json"),
                             "--markdown", str(ROOT / "artifacts/matrix-results.md")],
                            cwd=ROOT, check=False)
    for error in runner_errors:
        print(error, file=sys.stderr)
    return 1 if runner_errors or report.returncode else 0


if __name__ == "__main__":
    raise SystemExit(main())
