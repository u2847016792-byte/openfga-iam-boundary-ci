#!/usr/bin/env python3
"""Validate the existing OpenFGA matrices, review source hashes, and join live evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "security/matrices/catalog.json"
EVIDENCE_FILES = (
    "core_http_results.json",
    "identity_acl_results.json",
    "psk_results.json",
    "sql_atomicity_results.json",
)
SCENARIO_PATTERN = re.compile(r'(?:core\.)?scenario\([^,]+,\s*["\'](FGA-[^"\']+)["\']')
SHA_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def load_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def scenario_index(catalog: dict) -> dict[str, str]:
    found: dict[str, str] = {}
    for matrix in catalog["matrices"]:
        for scenario in matrix["scenarios"]:
            sid = scenario["id"]
            if sid in found:
                raise ValueError(f"duplicate scenario ID {sid}")
            found[sid] = matrix["id"]
    return found


def matrix_sha256(matrix: dict) -> str:
    raw = json.dumps(matrix, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def validate(catalog: dict, source: Path | None = None) -> dict:
    pinned = (ROOT / "security/openfga-revision.txt").read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", pinned) or catalog["project"]["commit"] != pinned:
        raise ValueError("catalog project commit and pinned OpenFGA revision differ")
    matrices = catalog["matrices"]
    ids = [m["id"] for m in matrices]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate matrix ID")
    scenarios = scenario_index(catalog)
    counts = catalog["counts"]
    if (len(matrices), len(scenarios)) != (counts["matrices"], counts["scenarios"]):
        raise ValueError("catalog counts do not match definitions")
    for matrix in matrices:
        if not matrix["source_refs"] or not matrix["obligation"]:
            raise ValueError(f"missing source binding or obligation: {matrix['id']}")
        for ref in matrix["source_refs"]:
            if Path(ref).is_absolute() or ".." in Path(ref).parts:
                raise ValueError(f"invalid source ref {ref}")
            if source and not (source / ref).is_file():
                raise ValueError(f"missing source ref {ref}")
        for s in matrix["scenarios"]:
            if s["kind"] not in ("positive", "negative"):
                raise ValueError(f"invalid scenario kind: {s['id']}")
            for key in ("preconditions", "action", "expected_response", "oracle"):
                if not s.get(key):
                    raise ValueError(f"missing {key}: {s['id']}")
            if "status" in s or "runtime_evidence" in s:
                raise ValueError(f"historical result embedded in catalog: {s['id']}")
    wired: list[str] = []
    for runner in ("run_core_http.py", "run_identity_acl.py", "run_psk.py", "run_sql_atomicity.py"):
        wired.extend(SCENARIO_PATTERN.findall((ROOT / "scripts" / runner).read_text()))
    if Counter(wired) != Counter(scenarios.keys()):
        raise ValueError(f"runner mismatch: missing={sorted(set(scenarios)-set(wired))}; extra={sorted(set(wired)-set(scenarios))}; duplicates={[x for x,c in Counter(wired).items() if c>1]}")
    mutations = load_json(ROOT / "security/matrices/mutations.json")
    probes = mutations.get("mutations", [])
    if mutations.get("schema_version") != "2.0" or len(probes) != 60:
        raise ValueError("mutation catalog must contain 60 probes")
    by_id = {m["id"]: m for m in matrices}
    if set(p["matrix_id"] for p in probes) != set(by_id) or len({p["id"] for p in probes}) != len(probes):
        raise ValueError("every matrix needs a uniquely identified mutation probe")
    for probe in probes:
        mid, sid = probe["matrix_id"], probe["scenario_id"]
        if scenarios.get(sid) != mid or probe.get("matrix_sha256") != matrix_sha256(by_id[mid]):
            raise ValueError(f"stale mutation probe for {mid}")
    return {"matrices": len(matrices), "scenarios": len(scenarios), "wired": len(wired),
            "mutation_probes": len(probes)}


def source_files(directory: Path) -> dict[str, str]:
    proc = subprocess.run(["git", "-C", str(directory), "ls-files", "-z"],
                          check=True, stdout=subprocess.PIPE)
    result: dict[str, str] = {}
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        name = raw.decode("utf-8")
        path = Path(name)
        if name not in ("go.mod", "go.sum") and (
            path.suffix != ".go" or path.name.endswith("_test.go")
            or path.name.endswith(".pb.go") or "mocks" in path.parts
        ):
            continue
        result[name] = hashlib.sha256((directory / name).read_bytes()).hexdigest()
    return result


def review(args: argparse.Namespace) -> dict:
    catalog = load_json(CATALOG)
    base_catalog = load_json(Path(args.base_catalog))
    decisions_doc = load_json(Path(args.decisions))
    if decisions_doc.get("schema_version") != "1.0":
        raise ValueError("unsupported decision schema")
    matrix_scenarios = scenario_index(catalog)
    base_ids = set(scenario_index(base_catalog))
    base_matrix_ids = {m["id"] for m in base_catalog["matrices"]}
    matrix_refs = {m["id"]: set(m["source_refs"]) for m in catalog["matrices"]}
    decisions = {}
    for d in decisions_doc["decisions"]:
        key = (d["path"], d["kind"], d.get("before_sha256"), d.get("after_sha256"))
        if key in decisions:
            raise ValueError(f"duplicate decision for {key}")
        decisions[key] = d
    before = source_files(Path(args.base_source))
    after = source_files(Path(args.head_source))
    changes = []
    for name in sorted(before.keys() | after.keys()):
        b, a = before.get(name), after.get(name)
        if b == a:
            continue
        kind = "added" if b is None else "deleted" if a is None else "modified"
        global_source = name in ("go.mod", "go.sum")
        candidates = sorted(matrix_refs if global_source else
                            (mid for mid, refs in matrix_refs.items() if name in refs))
        item = {"path": name, "kind": kind, "before_sha256": b,
                "after_sha256": a, "candidate_matrix_ids": candidates,
                "status": "REVIEW_REQUIRED"}
        d = decisions.get((name, kind, b, a))
        if d:
            resolution = d.get("resolution")
            rationale = d.get("rationale", "").strip()
            mids = d.get("matrix_ids", [])
            sids = d.get("scenario_ids", [])
            reason = None
            if resolution not in ("existing_rule", "add_variant", "new_matrix", "not_security"):
                reason = "invalid resolution"
            elif len(rationale) < 15:
                reason = "rationale too short"
            elif len(mids) != len(set(mids)) or len(sids) != len(set(sids)):
                reason = "duplicate matrix or scenario ID in decision"
            elif (b is not None and not SHA_PATTERN.fullmatch(d.get("before_sha256", ""))) or (
                a is not None and not SHA_PATTERN.fullmatch(d.get("after_sha256", ""))
            ):
                reason = "invalid SHA-256"
            elif resolution == "not_security" and (mids or sids):
                reason = "not_security must not claim matrix coverage"
            elif resolution != "not_security":
                if not mids or not sids or any(m not in matrix_refs or (not global_source and name not in matrix_refs[m]) for m in mids):
                    reason = "decision lacks source-bound matrices"
                elif global_source and set(mids) != set(matrix_refs):
                    reason = "dependency change requires all matrix IDs"
                elif any(s not in matrix_scenarios or matrix_scenarios[s] not in mids for s in sids):
                    reason = "decision lacks valid scenario IDs"
                elif resolution == "existing_rule" and any(s not in base_ids for s in sids):
                    reason = "existing_rule cannot cite a new scenario"
                elif resolution == "add_variant" and not any(s not in base_ids for s in sids):
                    reason = "add_variant has no new scenario"
                elif resolution == "new_matrix" and not any(m not in base_matrix_ids for m in mids):
                    reason = "new_matrix has no new matrix"
                elif resolution == "new_matrix" and not any(s not in base_ids for s in sids):
                    reason = "new_matrix has no new scenario"
            if reason:
                item["reason"] = reason
            else:
                item["status"] = "ACCEPTED"
                item["decision"] = d
        else:
            item["reason"] = "no decision for this exact before/after SHA-256 pair"
        changes.append(item)
    report = {"base_revision": args.base_revision, "head_revision": args.head_revision,
              "granularity": "tracked production Go files and go.mod/go.sum; exact bytes",
              "changes": changes, "changed_count": len(changes),
              "review_required_count": sum(x["status"] == "REVIEW_REQUIRED" for x in changes)}
    report["complete"] = report["review_required_count"] == 0
    write_json(Path(args.out), report)
    return report


def aggregate(args: argparse.Namespace) -> dict:
    catalog = load_json(CATALOG)
    if args.revision != catalog["project"]["commit"]:
        raise ValueError("report revision differs from catalog project commit")
    expected = scenario_index(catalog)
    outcomes: dict[str, dict] = {}
    errors = []
    for filename in EVIDENCE_FILES:
        path = Path(args.evidence_dir) / filename
        if not path.is_file():
            errors.append(f"missing evidence file: {filename}")
            continue
        doc = load_json(path)
        if doc.get("commit", doc.get("target_commit")) != args.revision:
            errors.append(f"wrong revision in {filename}")
        for item in doc.get("results", []):
            sid = item.get("scenario_id")
            if sid in outcomes:
                errors.append(f"duplicate result: {sid}")
            else:
                outcomes[sid] = {"scenario_id": sid, "matrix_id": expected.get(sid),
                                 "status": item.get("verdict"), "reason": item.get("reason"),
                                 "evidence": filename}
    missing = sorted(expected.keys() - outcomes.keys())
    extra = sorted(outcomes.keys() - expected.keys())
    if missing:
        errors.append(f"missing scenarios: {', '.join(missing)}")
    if extra:
        errors.append(f"unknown scenarios: {', '.join(extra)}")
    if any(x["status"] not in ("PASS", "FAIL", "SKIP") for x in outcomes.values()):
        errors.append("invalid scenario status")
    counts = Counter(x["status"] for x in outcomes.values())
    complete = not errors and counts["SKIP"] == 0
    passed = complete and counts["PASS"] == len(expected)
    matrix_results = []
    for m in catalog["matrices"]:
        vals = [outcomes[s["id"]]["status"] for s in m["scenarios"] if s["id"] in outcomes]
        status = "PASS" if len(vals) == len(m["scenarios"]) and all(v == "PASS" for v in vals) else "FAIL"
        matrix_results.append({"id": m["id"], "status": status,
                               "passed": vals.count("PASS"), "total": len(m["scenarios"])})
    report = {"revision": args.revision, "matrix_count": len(matrix_results),
              "scenario_count": len(expected), "counts": dict(counts), "complete": complete,
              "passed": passed, "errors": errors, "matrices": matrix_results,
              "scenarios": [outcomes[sid] for sid in sorted(outcomes)]}
    write_json(Path(args.out), report)
    rows = "\n".join(f"| `{x['id']}` | {x['passed']}/{x['total']} | {x['status']} |" for x in matrix_results)
    Path(args.markdown).write_text(
        f"# OpenFGA IAM boundary CI\n\nRevision: `{args.revision}`\n\n"
        f"Scenarios: {counts['PASS']} PASS, {counts['FAIL']} FAIL, {counts['SKIP']} SKIP; "
        f"complete={str(complete).lower()}; passed={str(passed).lower()}\n\n"
        f"| Matrix | PASS | Status |\n|---|---:|---|\n{rows}\n\n"
        + ("Errors: " + "; ".join(errors) + "\n" if errors else ""), encoding="utf-8")
    return report


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("validate")
    check.add_argument("--source", type=Path)
    rev = sub.add_parser("review")
    for name in ("base-source", "head-source", "base-revision", "head-revision",
                 "base-catalog", "decisions", "out"):
        rev.add_argument("--" + name, required=True)
    agg = sub.add_parser("report")
    for name in ("evidence-dir", "revision", "out", "markdown"):
        agg.add_argument("--" + name, required=True)
    args = parser.parse_args()
    try:
        if args.command == "validate":
            result = validate(load_json(CATALOG), args.source)
        elif args.command == "review":
            result = review(args)
        else:
            result = aggregate(args)
        print(json.dumps({k: v for k, v in result.items() if k not in ("changes", "scenarios", "matrices")}, ensure_ascii=False))
        return 0 if args.command != "report" or result["passed"] else 1
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        print(f"matrix_ci: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
