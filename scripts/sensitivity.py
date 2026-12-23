#!/usr/bin/env python3
"""Exercise live IAM oracles against 60 test HTTP adapter mutations."""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import run_core_http as core
import matrix_ci

GROUPS = {"core-memory", "core-cache", "core-batch", "identity", "psk"}
KINDS = {"force_allow", "force_deny", "force_success", "force_forbidden",
         "force_no_content", "force_stream", "append_object", "append_user",
         "set_batch_result", "replace_store_list", "append_tuple", "replace_id",
         "force_assertion", "force_tuples", "set_decision",
         "set_evaluations_decision", "append_stream_object"}


def load_specs() -> list[dict]:
    catalog = json.loads((ROOT / "security/matrices/catalog.json").read_text())
    matrix_ci.validate(catalog)
    document = json.loads((ROOT / "security/matrices/mutations.json").read_text())
    if document.get("schema_version") != "2.0":
        raise ValueError("unsupported mutation schema")
    matrices = {m["id"]: {s["id"] for s in m["scenarios"]} for m in catalog["matrices"]}
    specs = document["mutations"]
    if len(specs) != 60 or set(Counter(s["matrix_id"] for s in specs)) != set(matrices):
        raise ValueError("expected 60 probes covering all matrices")
    if len({s["id"] for s in specs}) != len(specs):
        raise ValueError("duplicate mutation ID")
    for spec in specs:
        if spec["scenario_id"] not in matrices[spec["matrix_id"]]:
            raise ValueError(f"mutation targets wrong scenario: {spec}")
        if spec["group"] not in GROUPS:
            raise ValueError(f"unknown runner group: {spec}")
        steps = spec.get("steps")
        if not isinstance(steps, list) or len(steps) not in (1, 2):
            raise ValueError(f"mutation needs one or two steps: {spec['id']}")
        if (len(steps) == 2) != (spec.get("type") == "compound"):
            raise ValueError(f"compound marker disagrees with steps: {spec['id']}")
        for step in steps:
            if sum(k in step for k in ("exact", "prefix", "suffix")) != 1:
                raise ValueError(f"step needs one endpoint matcher: {spec['id']}")
            if step.get("kind") not in KINDS or step.get("method") not in ("GET", "POST", "PUT", "DELETE"):
                raise ValueError(f"unknown mutation operator: {spec['id']}")
            if "call_number" in step and (not isinstance(step["call_number"], int) or step["call_number"] < 0):
                raise ValueError(f"invalid call number: {spec['id']}")
            if step["kind"] == "set_batch_result" and not isinstance(step.get("allowed"), bool):
                raise ValueError(f"batch mutation needs boolean allowed: {spec['id']}")
            if step["kind"] in ("set_decision", "set_evaluations_decision") and not isinstance(step.get("decision"), bool):
                raise ValueError(f"AuthZEN mutation needs boolean decision: {spec['id']}")
            if step["kind"] == "set_evaluations_decision" and (not isinstance(step.get("index"), int) or step["index"] < 0):
                raise ValueError(f"AuthZEN batch mutation needs index: {spec['id']}")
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


def matches(step: dict, number: int, method: str, path: str, response: object) -> bool:
    if method != step["method"] or ("call_number" in step and number != step["call_number"]):
        return False
    if "exact" in step and path != step["exact"]:
        return False
    if "prefix" in step and not path.startswith(step["prefix"]):
        return False
    if "suffix" in step and not path.endswith(step["suffix"]):
        return False
    if step.get("when_allowed_false") and not (isinstance(response, dict) and response.get("allowed") is False):
        return False
    return True


def changed_response(step: dict, code: int, response: object) -> tuple[int, object]:
    kind = step["kind"]
    if kind == "force_allow":
        return 200, {"allowed": True}
    if kind == "force_deny":
        return 200, {"allowed": False}
    if kind == "force_success":
        return 200, {}
    if kind == "force_forbidden":
        return 403, {"code": "forbidden", "message": "HTTP adapter mutation"}
    if kind == "force_no_content":
        return 204, {}
    if kind == "force_stream":
        return 200, [{"result": {"object": step.get("object", "document:d1")}}]
    if kind == "replace_store_list":
        stores = copy.deepcopy(step.get("stores", [{"id": "mutant-store", "name": "audit-s2"}]))
        return 200, {"stores": stores, "continuation_token": ""}
    if kind == "force_assertion":
        return 200, {"assertions": [{"tuple_key": {"user": "user:alice", "relation": "viewer",
                                                     "object": "document:d1"}, "expectation": True}]}
    if kind == "force_tuples":
        return 200, {"tuples": [{"key": {"user": step.get("user", "user:bob"),
                                         "relation": "viewer", "object": step.get("object", "document:d2")}}]}
    if kind == "append_stream_object":
        changed = copy.deepcopy(response)
        rows = changed if isinstance(changed, list) else [changed]
        rows.append({"result": {"object": step.get("object", "document:d3")}})
        return code, rows
    changed = copy.deepcopy(response)
    if not isinstance(changed, dict):
        raise ValueError(f"{kind} requires an object response")
    if kind == "append_object":
        changed["objects"].append(step.get("object", "document:d3"))
    elif kind == "append_user":
        changed["users"].append({"object": {"type": "user", "id": step.get("user_id", "eve")}})
    elif kind == "set_batch_result":
        changed["result"][step["correlation_id"]]["allowed"] = step["allowed"]
    elif kind == "append_tuple":
        changed["tuples"].append({"key": {"user": step.get("user", "user:alice"),
                                           "relation": step.get("relation", "viewer"),
                                           "object": step.get("object", "document:d1")}})
    elif kind == "replace_id":
        changed["id"] = step.get("id", "mutant-store")
    elif kind == "set_decision":
        changed["decision"] = step["decision"]
    elif kind == "set_evaluations_decision":
        changed["evaluations"][step["index"]]["decision"] = step["decision"]
    else:
        raise ValueError(kind)
    return code, changed


def run_mutant(spec: dict, output_dir: Path) -> tuple[list[dict], list[bool], list[str]]:
    original_scenario = core.scenario
    original_call = core.Client.call
    fired = [False] * len(spec["steps"])
    errors: list[str] = []

    def wrapped(client, scenario_id, action):
        if scenario_id != spec["scenario_id"]:
            return original_scenario(client, scenario_id, action)
        number = 0

        def faulty_call(self, method, path, body=None, headers=None):
            nonlocal number
            current = number
            number += 1
            code, response = original_call(self, method, path, body, headers)
            for index, step in enumerate(spec["steps"]):
                if fired[index] or not matches(step, current, method, path, response):
                    continue
                try:
                    changed_code, changed = changed_response(step, code, response)
                except (KeyError, TypeError, ValueError) as error:
                    errors.append(f"step {index + 1}: {error}")
                    continue
                fired[index] = True
                if self.trace:
                    self.trace[-1]["status"] = changed_code
                    self.trace[-1]["response"] = changed
                    self.trace[-1]["mutation_id"] = spec["id"]
                    self.trace[-1]["mutation_step"] = index + 1
                return changed_code, changed
            return code, response

        core.Client.call = faulty_call
        try:
            return original_scenario(client, scenario_id, action)
        finally:
            core.Client.call = original_call

    core.scenario = wrapped
    try:
        return run_group(spec["group"], output_dir), fired, errors
    finally:
        core.scenario = original_scenario
        core.Client.call = original_call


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
        specs = [s for s in specs if s["matrix_id"] == args.matrix or s["id"] == args.matrix]
        if not specs:
            parser.error(f"unknown matrix or mutation {args.matrix}")
    baseline: dict[str, dict[str, str]] = {}
    output_root = args.out.parent / "sensitivity-evidence"
    results = []
    for spec in specs:
        group = spec["group"]
        if group not in baseline:
            base_results = run_group(group, output_root / f"baseline-{group}")
            baseline[group] = {r["scenario_id"]: r["verdict"] for r in base_results}
        target = spec["scenario_id"]
        mutant_results, fired, errors = run_mutant(spec, output_root / spec["id"])
        mutant = {r["scenario_id"]: r for r in mutant_results}.get(target)
        base_status = baseline[group].get(target)
        mutant_status = mutant["verdict"] if mutant else None
        if base_status != "PASS":
            status = "BASELINE_FAIL"
        elif errors or not all(fired) or not mutant:
            status = "NOT_EXERCISED"
        elif mutant_status == "FAIL" and not mutant["reason"].startswith("harness error:"):
            status = "KILLED"
        else:
            status = "SURVIVED"
        results.append({"id": spec["id"], "matrix_id": spec["matrix_id"],
                        "scenario_id": target, "type": spec.get("type", "single"),
                        "layer": "test HTTP adapter", "fault": spec["fault"],
                        "baseline": base_status, "steps_fired": fired,
                        "injection_errors": errors, "mutated": mutant_status,
                        "mutated_reason": mutant["reason"] if mutant else None,
                        "result": status})
        print(spec["id"], spec["matrix_id"], status, flush=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({"layer": "test HTTP adapter; upstream source unchanged",
                                    "mutations": results}, ensure_ascii=False, indent=2) + "\n")
    return 0 if all(r["result"] == "KILLED" for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
