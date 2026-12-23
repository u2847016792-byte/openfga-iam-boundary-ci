#!/usr/bin/env python3
"""Exercise the existing live scenario oracles with one HTTP adapter fault per matrix."""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_core_http as core
import matrix_ci


def load_specs() -> list[dict]:
    catalog = json.loads((ROOT / "security/matrices/catalog.json").read_text())
    matrix_ci.validate(catalog)
    document = json.loads((ROOT / "security/matrices/mutations.json").read_text())
    if document.get("schema_version") != "1.0":
        raise ValueError("unsupported mutation schema")
    matrices = {m["id"]: {s["id"] for s in m["scenarios"]} for m in catalog["matrices"]}
    specs = document["mutations"]
    if len(specs) != len(matrices) or {s["matrix_id"] for s in specs} != set(matrices):
        raise ValueError("each matrix needs one mutation probe")
    for spec in specs:
        if spec["scenario_id"] not in matrices[spec["matrix_id"]]:
            raise ValueError(f"mutation targets wrong scenario: {spec}")
        if spec["group"] not in ("core-memory", "core-cache", "core-batch", "identity", "psk"):
            raise ValueError(f"unknown runner group: {spec}")
        if sum(k in spec for k in ("exact", "prefix", "suffix")) != 1:
            raise ValueError(f"mutation needs one endpoint matcher: {spec}")
        if spec.get("mutation_kind") not in ("force_allow", "force_success", "append_object", "force_forbidden"):
            raise ValueError(f"unknown mutation kind: {spec}")
        if not spec.get("fault"):
            raise ValueError(f"mutation needs a stated fault: {spec}")
    return specs


def run_group(group: str, output_dir: Path) -> list[dict]:
    output_dir.mkdir(parents=True, exist_ok=True)
    for stale_db in output_dir.glob("*.db*"):
        stale_db.unlink()
    core.EVIDENCE = output_dir
    core.RESULT = output_dir / "core_http_results.json"
    core.results.clear()
    core.all_calls.clear()
    if group == "core-memory":
        core.run_memory()
    elif group == "core-cache":
        core.run_cache()
    elif group == "core-batch":
        core.run_batch_limit()
    elif group == "identity":
        import run_identity_acl as identity
        identity.RESULT = output_dir / "identity_acl_results.json"
        identity.DB = str(output_dir / "identity.db")
        identity.run()
    elif group == "psk":
        import run_psk as psk
        psk.run()
    return [dict(result) for result in core.results]


def matches(spec: dict, method: str, path: str) -> bool:
    if method != spec["method"]:
        return False
    if "exact" in spec:
        return path == spec["exact"]
    if "prefix" in spec:
        return path.startswith(spec["prefix"])
    return path.endswith(spec["suffix"])


def run_mutant(spec: dict, output_dir: Path) -> tuple[list[dict], bool]:
    original = core.scenario
    fired = False

    def wrapped(client, scenario_id, action):
        nonlocal fired
        if scenario_id != spec["scenario_id"]:
            return original(client, scenario_id, action)
        real_call = client.call

        def faulty_call(method, path, body=None, headers=None):
            nonlocal fired
            code, response = real_call(method, path, body, headers)
            if not fired and matches(spec, method, path) and (
                not spec.get("when_allowed_false") or
                (isinstance(response, dict) and response.get("allowed") is False)
            ):
                fired = True
                kind = spec["mutation_kind"]
                if kind == "force_allow":
                    changed_code, changed = 200, {"allowed": True}
                elif kind == "force_success":
                    changed_code, changed = 200, {}
                elif kind == "append_object":
                    changed_code, changed = code, copy.deepcopy(response)
                    changed["objects"].append("document:d3")
                else:
                    changed_code, changed = 403, {"code": "forbidden", "message": "HTTP adapter sensitivity injection"}
                if client.trace:
                    client.trace[-1]["status"] = changed_code
                    client.trace[-1]["response"] = changed
                return changed_code, changed
            return code, response

        client.call = faulty_call
        try:
            return original(client, scenario_id, action)
        finally:
            client.call = real_call

    core.scenario = wrapped
    try:
        return run_group(spec["group"], output_dir), fired
    finally:
        core.scenario = original


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--grpc-probe", type=Path, required=True)
    parser.add_argument("--matrix", default="all")
    parser.add_argument("--out", type=Path, default=ROOT / "artifacts/sensitivity-results.json")
    args = parser.parse_args()
    if not args.binary.is_file() or not args.grpc_probe.is_file():
        parser.error("built OpenFGA and gRPC probe binaries are required")
    os.environ["OPENFGA_BIN"] = str(args.binary.resolve())
    os.environ["OPENFGA_GRPC_PROBE_BIN"] = str(args.grpc_probe.resolve())
    core.BIN = os.environ["OPENFGA_BIN"]
    specs = load_specs()
    if args.matrix != "all":
        specs = [s for s in specs if s["matrix_id"] == args.matrix]
        if not specs:
            parser.error(f"unknown matrix {args.matrix}")
    baseline: dict[str, dict[str, str]] = {}
    output_root = args.out.parent / "sensitivity-evidence"
    results = []
    for spec in specs:
        group = spec["group"]
        if group not in baseline:
            base_results = run_group(group, output_root / f"baseline-{group}")
            baseline[group] = {r["scenario_id"]: r["verdict"] for r in base_results}
        target = spec["scenario_id"]
        mutant_results, fired = run_mutant(spec, output_root / spec["matrix_id"])
        mutant = {r["scenario_id"]: r for r in mutant_results}.get(target)
        status = "KILLED" if baseline[group].get(target) == "PASS" and fired and mutant and mutant["verdict"] == "FAIL" else "SURVIVED"
        results.append({"matrix_id": spec["matrix_id"], "scenario_id": target,
                        "layer": "test HTTP adapter", "fault": spec["fault"],
                        "baseline": baseline[group].get(target), "mutation_fired": fired,
                        "mutated": mutant["verdict"] if mutant else None, "result": status})
        print(spec["matrix_id"], status, flush=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"layer": "test HTTP adapter; upstream source unchanged",
                                    "mutations": results}, indent=2) + "\n")
    return 0 if all(r["result"] == "KILLED" for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
