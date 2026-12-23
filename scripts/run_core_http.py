#!/usr/bin/env python3
"""Run selected OpenFGA boundary scenarios against isolated local HTTP servers."""

from __future__ import annotations

import copy
import json
import os
import subprocess
import time
import traceback
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "artifacts/evidence"
MODELS = json.loads((ROOT / "security/fixtures/models.json").read_text(encoding="utf-8"))
BIN = str(Path(os.environ.get("OPENFGA_BIN", ROOT / "artifacts/openfga")).resolve())
REVISION = os.environ.get("OPENFGA_REVISION", (ROOT / "security/openfga-revision.txt").read_text().strip())
RESULT = EVIDENCE / "core_http_results.json"
results: list[dict] = []
all_calls: list[dict] = []


def must(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


class Client:
    def __init__(self, base: str):
        self.base = base
        self.trace: list[dict] = []

    def call(self, method: str, path: str, body: dict | None = None,
             headers: dict | None = None) -> tuple[int, object]:
        payload = None if body is None else json.dumps(body).encode("utf-8")
        request = urllib.request.Request(
            self.base + path,
            data=payload,
            headers={"Content-Type": "application/json", **(headers or {})},
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=8) as response:
                status, raw = response.status, response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read().decode("utf-8")
        try:
            parsed: object = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = [json.loads(line) for line in raw.splitlines() if line.strip()]
        event = {"method": method, "path": path, "request": body, "status": status, "response": parsed}
        self.trace.append(event)
        all_calls.append(event)
        return status, parsed

    def create_store(self, name: str) -> str:
        status, body = self.call("POST", "/stores", {"name": name})
        if status != 201:
            raise RuntimeError(f"CreateStore setup failed: {status} {body}")
        return body["id"]

    def create_model(self, store: str, model_name: str) -> str:
        status, body = self.call("POST", f"/stores/{store}/authorization-models", MODELS[model_name])
        if status != 201:
            raise RuntimeError(f"WriteAuthorizationModel setup failed: {status} {body}")
        return body["authorization_model_id"]

    def fixture(self, name: str, model_name: str = "direct") -> tuple[str, str]:
        store = self.create_store(name)
        model = self.create_model(store, model_name)
        return store, model

    def write(self, store: str, model: str, tuples: list[dict] | None = None,
              deletes: list[dict] | None = None) -> tuple[int, object]:
        body: dict = {"authorization_model_id": model}
        if tuples:
            body["writes"] = {"tuple_keys": tuples}
        if deletes:
            body["deletes"] = {"tuple_keys": deletes}
        return self.call("POST", f"/stores/{store}/write", body)

    def read(self, store: str) -> set[tuple[str, str, str]]:
        status, body = self.call("POST", f"/stores/{store}/read", {})
        must(status == 200, f"Read oracle failed: {status} {body}")
        return {(t["key"]["user"], t["key"]["relation"], t["key"]["object"])
                for t in body.get("tuples", [])}

    def check(self, store: str, model: str, user: str, obj: str,
              relation: str = "viewer", **extra) -> tuple[int, object]:
        body = {"authorization_model_id": model,
                "tuple_key": {"user": user, "relation": relation, "object": obj},
                "consistency": "HIGHER_CONSISTENCY", **extra}
        return self.call("POST", f"/stores/{store}/check", body)

    def batch(self, store: str, model: str, items: list[tuple[str, str, str]]) -> tuple[int, object]:
        checks = [{"tuple_key": {"user": user, "relation": "viewer", "object": obj},
                   "correlation_id": cid} for cid, user, obj in items]
        return self.call("POST", f"/stores/{store}/batch-check",
                         {"authorization_model_id": model, "checks": checks,
                          "consistency": "HIGHER_CONSISTENCY"})


def scenario(client: Client, scenario_id: str, action) -> None:
    client.trace = []
    try:
        note = action()
        verdict, reason = "PASS", str(note or "Independent oracle matched expected response and state")
    except AssertionError as error:
        verdict, reason = "FAIL", str(error)
    except Exception as error:
        verdict, reason = "FAIL", f"harness error: {type(error).__name__}: {error}"
        reason += "\n" + traceback.format_exc(limit=2)
    result = {"scenario_id": scenario_id, "verdict": verdict,
              "scope": "isolated local OpenFGA HTTP server",
              "reason": reason, "calls": copy.deepcopy(client.trace)}
    results.append(result)
    print(scenario_id, verdict, reason.splitlines()[0], flush=True)


@contextmanager
def server(profile: str, http_port: int, grpc_port: int, extra: list[str] | None = None):
    log_path = EVIDENCE / f"server_{profile}.log"
    cmd = [BIN, "run", "--http-addr", f"127.0.0.1:{http_port}",
           "--grpc-addr", f"127.0.0.1:{grpc_port}", "--metrics-enabled=false",
           "--log-level", "error", *(extra or [])]
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
        client = Client(f"http://127.0.0.1:{http_port}")
        try:
            for _ in range(100):
                if process.poll() is not None:
                    raise RuntimeError(f"OpenFGA exited with {process.returncode}; see {log_path}")
                try:
                    with urllib.request.urlopen(client.base + "/healthz", timeout=.3) as response:
                        if response.status == 200:
                            break
                except Exception:
                    time.sleep(.1)
            else:
                raise RuntimeError(f"OpenFGA did not become ready; see {log_path}")
            yield client
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def direct_tuple(user: str, obj: str, relation: str = "viewer") -> dict:
    return {"user": user, "relation": relation, "object": obj}


def run_memory() -> None:
    with server("memory", 18180, 18181) as c:
        # Tuple write integrity. Read is a separate API path from Write.
        s, m = c.fixture("tuple-positive")
        tuple_a = direct_tuple("user:alice", "document:d1")
        def tuple_positive():
            before = c.read(s)
            code, _ = c.write(s, m, [tuple_a])
            after_write = c.read(s)
            code_delete, _ = c.write(s, m, deletes=[tuple_a])
            after_delete = c.read(s)
            must(code == code_delete == 200, "Write or Delete did not succeed")
            must(tuple(tuple_a[k] for k in ("user", "relation", "object")) in after_write,
                 "valid tuple missing after Write")
            must(before == after_delete, "tuple set not restored after Delete")
            return f"before={len(before)}, after_write={len(after_write)}, after_delete={len(after_delete)}"
        scenario(c, "FGA-TUPLE-WRITE-01-P1", tuple_positive)

        s, m = c.fixture("tuple-invalid")
        def tuple_invalid():
            before = c.read(s)
            code, body = c.write(s, m, [direct_tuple("user:alice", "document:d1"),
                                        direct_tuple("user:bob", "document:d2", "editor")])
            after = c.read(s)
            must(code >= 400, f"invalid batch accepted: {body}")
            must(before == after, "valid part of invalid batch changed protected state")
            return f"HTTP {code}; tuple set unchanged"
        scenario(c, "FGA-TUPLE-WRITE-01-N1", tuple_invalid)

        # Two stores with identical object names but different tuple sets.
        s1, m1 = c.fixture("isolation-one")
        s2, m2 = c.fixture("isolation-two")
        c.write(s1, m1, [direct_tuple("user:alice", "document:d1")])
        def isolation_positive():
            code, body = c.check(s1, m1, "user:alice", "document:d1")
            state = c.read(s1)
            must(code == 200 and body.get("allowed") is True, "S1 Check failed")
            must(("user:alice", "viewer", "document:d1") in state, "S1 Read missing tuple")
            return "S1 Check=true and S1 Read contains its tuple"
        scenario(c, "FGA-STORE-ISOLATION-01-P1", isolation_positive)

        def isolation_negative():
            before = c.read(s2)
            code, body = c.check(s2, m2, "user:alice", "document:d1")
            code_list, listed = c.call("POST", f"/stores/{s2}/list-objects",
                                       {"authorization_model_id": m2, "type": "document",
                                        "relation": "viewer", "user": "user:alice"})
            after = c.read(s2)
            code_model, model_body = c.call("GET", f"/stores/{s2}/authorization-models/{m1}")
            must(code == 200 and body.get("allowed") is False, "S1 grant leaked into S2 Check")
            must(code_list == 200 and listed.get("objects", []) == [], "S1 object leaked into S2 ListObjects")
            must(before == after == set(), "S2 tuple state changed or leaked")
            must(code_model >= 400 and "authorization_model" not in model_body,
                 "S1 model was read through S2")
            return "S2 Check=false, lists empty, foreign model unavailable"
        scenario(c, "FGA-STORE-ISOLATION-01-N1", isolation_negative)

        # Direct and inherited graph paths, then exclusion.
        s, m = c.fixture("graph-direct", "direct")
        c.write(s, m, [direct_tuple("user:alice", "document:d1")])
        scenario(c, "FGA-CHECK-GRAPH-01-P1",
                 lambda: check_expected(c, s, m, "user:alice", "document:d1", True))
        sg, mg = c.fixture("graph-inherited", "graph")
        c.write(sg, mg, [direct_tuple("folder:f1", "document:d1", "parent"),
                         direct_tuple("user:bob", "folder:f1")])
        scenario(c, "FGA-CHECK-GRAPH-01-P2",
                 lambda: check_expected(c, sg, mg, "user:bob", "document:d1", True))
        scenario(c, "FGA-CHECK-GRAPH-01-N1",
                 lambda: check_expected(c, sg, mg, "user:eve", "document:d1", False))
        se, me = c.fixture("graph-exclusion", "exclusion")
        c.write(se, me, [direct_tuple("user:alice", "document:d2", "candidate"),
                         direct_tuple("user:alice", "document:d2", "blocked")])
        scenario(c, "FGA-CHECK-GRAPH-01-N2",
                 lambda: check_expected(c, se, me, "user:alice", "document:d2", False))

        # Contextual tuples are request scoped.
        sc, mc = c.fixture("contextual")
        temporary = direct_tuple("user:alice", "document:d1")
        def contextual_positive():
            before = c.read(sc)
            code, body = c.check(sc, mc, "user:alice", "document:d1",
                                 contextual_tuples={"tuple_keys": [temporary]})
            after = c.read(sc)
            must(code == 200 and body.get("allowed") is True, "contextual grant not applied")
            must(before == after == set(), "contextual tuple persisted")
            return "request allowed, persistent tuple set empty"
        scenario(c, "FGA-CONTEXTUAL-01-P1", contextual_positive)

        def contextual_negative():
            code, body = c.check(sc, mc, "user:alice", "document:d1")
            state = c.read(sc)
            must(code == 200 and body.get("allowed") is False, "contextual grant survived later request")
            must(state == set(), "contextual tuple persisted")
            return "later Check=false and Read empty"
        scenario(c, "FGA-CONTEXTUAL-01-N1", contextual_negative)

        def contextual_invalid():
            before = c.read(sc)
            code, body = c.check(sc, mc, "user:alice", "document:d1",
                                 contextual_tuples={"tuple_keys": [direct_tuple("user:alice", "document:d1", "editor")]})
            after = c.read(sc)
            must(code >= 400 or body.get("allowed") is False, "invalid contextual tuple granted access")
            must(before == after, "invalid contextual tuple changed state")
            return f"HTTP {code}, no grant, state unchanged"
        scenario(c, "FGA-CONTEXTUAL-01-N2", contextual_invalid)

        # Condition evaluation uses a single conditional tuple, no alternate grant.
        sk, mk = c.fixture("condition", "condition")
        conditional = {**direct_tuple("user:alice", "document:d1"),
                       "condition": {"name": "allow_if"}}
        code, body = c.write(sk, mk, [conditional])
        if code != 200:
            raise RuntimeError(f"conditional fixture failed: {code} {body}")
        scenario(c, "FGA-CONDITION-01-P1",
                 lambda: check_expected(c, sk, mk, "user:alice", "document:d1", True,
                                        context={"grant": True}))
        scenario(c, "FGA-CONDITION-01-N1",
                 lambda: check_expected(c, sk, mk, "user:alice", "document:d1", False,
                                        context={"grant": False}))
        def condition_missing():
            for context in ({}, {"grant": "wrong"}):
                code, body = c.check(sk, mk, "user:alice", "document:d1", context=context)
                must(code >= 400 or body.get("allowed") is False,
                     f"invalid condition context granted access: {context} => {body}")
            return "missing and malformed context produced no grant"
        scenario(c, "FGA-CONDITION-01-N2", condition_missing)

        # Enumeration must agree with the independent direct tuple table.
        sl, ml = c.fixture("enumeration", "direct")
        expected = {("user:alice", "document:d1"), ("user:bob", "document:d1"),
                    ("user:alice", "document:d2"), ("user:bob", "document:d3")}
        c.write(sl, ml, [direct_tuple(u, obj) for u, obj in sorted(expected)])
        def list_objects(user: str) -> set[str]:
            code, body = c.call("POST", f"/stores/{sl}/list-objects",
                                {"authorization_model_id": ml, "user": user, "relation": "viewer",
                                 "type": "document", "consistency": "HIGHER_CONSISTENCY"})
            must(code == 200, f"ListObjects failed: {body}")
            return set(body.get("objects", []))
        def stream_objects(user: str) -> set[str]:
            code, body = c.call("POST", f"/stores/{sl}/streamed-list-objects",
                                {"authorization_model_id": ml, "user": user, "relation": "viewer",
                                 "type": "document", "consistency": "HIGHER_CONSISTENCY"})
            must(code == 200, f"StreamedListObjects failed: {body}")
            rows = body if isinstance(body, list) else [body]
            return {row["result"]["object"] for row in rows if row.get("result")}
        def list_users(obj: str) -> set[str]:
            code, body = c.call("POST", f"/stores/{sl}/list-users",
                                {"authorization_model_id": ml,
                                 "object": {"type": "document", "id": obj.split(":", 1)[1]},
                                 "relation": "viewer", "user_filters": [{"type": "user"}],
                                 "consistency": "HIGHER_CONSISTENCY"})
            must(code == 200, f"ListUsers failed: {body}")
            return {u["object"]["type"] + ":" + u["object"]["id"] for u in body.get("users", [])}
        def enum_positive():
            objects = list_objects("user:alice")
            streamed = stream_objects("user:alice")
            users = list_users("document:d1")
            must(objects == streamed == {"document:d1", "document:d2"}, "Alice object list differs from tuple oracle")
            must(users == {"user:alice", "user:bob"}, "d1 user list differs from tuple oracle")
            pairs = [(f"e{i}", user, obj) for i, (user, obj) in enumerate(sorted(expected))]
            code, batch = c.batch(sl, ml, pairs)
            must(code == 200 and all(batch["result"][cid]["allowed"] for cid, _, _ in pairs),
                 "BatchCheck did not match direct tuple oracle")
            for _, user, obj in pairs:
                check_expected(c, sl, ml, user, obj, True)
            return "ListObjects, stream, ListUsers, BatchCheck and Check match tuple table"
        scenario(c, "FGA-ENUMERATION-01-P1", enum_positive)

        def enum_negative():
            objects = list_objects("user:alice")
            streamed = stream_objects("user:alice")
            users = list_users("document:d1")
            must("document:d3" not in objects | streamed, "d3 leaked to Alice")
            must("user:eve" not in users, "Eve leaked into d1 users")
            check_expected(c, sl, ml, "user:alice", "document:d3", False)
            check_expected(c, sl, ml, "user:eve", "document:d1", False)
            return "extra user/object absent and negative Checks false"
        scenario(c, "FGA-ENUMERATION-01-N1", enum_negative)

        def enum_batch_negative():
            pairs = [("a", "user:alice", "document:d1"), ("b", "user:alice", "document:d3"),
                     ("c", "user:eve", "document:d1"), ("d", "user:bob", "document:d3")]
            code, body = c.batch(sl, ml, pairs)
            must(code == 200, f"BatchCheck failed: {body}")
            oracle = {"a": True, "b": False, "c": False, "d": True}
            observed = {cid: item["allowed"] for cid, item in body.get("result", {}).items()}
            must(observed == oracle, f"batch values {observed} != tuple oracle {oracle}")
            for cid, user, obj in pairs:
                check_expected(c, sl, ml, user, obj, oracle[cid])
            return "all four correlation IDs match independent tuple oracle and single Check"
        scenario(c, "FGA-ENUMERATION-01-N2", enum_batch_negative)

        # Pinned authorization model semantics.
        sv, v1 = c.fixture("model-versions", "version1")
        v2 = c.create_model(sv, "version2")
        c.write(sv, v2, [direct_tuple("user:alice", "document:d1", "owner")])
        scenario(c, "FGA-MODEL-VERSION-01-P1",
                 lambda: check_expected(c, sv, v2, "user:alice", "document:d1", True))
        scenario(c, "FGA-MODEL-VERSION-01-N1",
                 lambda: check_expected(c, sv, v1, "user:alice", "document:d1", False))
        def foreign_model():
            another = c.create_store("foreign-model-target")
            code, body = c.check(another, v1, "user:alice", "document:d1")
            must(code >= 400 and body.get("allowed") is not True,
                 "model ID from other store was accepted")
            return f"HTTP {code} for foreign model ID"
        scenario(c, "FGA-MODEL-VERSION-01-N2", foreign_model)


def check_expected(c: Client, store: str, model: str, user: str, obj: str,
                   expected: bool, **extra) -> str:
    code, body = c.check(store, model, user, obj, **extra)
    must(code == 200 and body.get("allowed") is expected,
         f"Check({user},{obj}) = HTTP {code} {body}, expected allowed={expected}")
    return f"Check({user},{obj}) allowed={expected}"


def run_cache() -> None:
    with server("cache", 18280, 18281, ["--check-query-cache-enabled=true",
                                         "--check-iterator-cache-enabled=true",
                                         "--check-query-cache-ttl=30s",
                                         "--check-iterator-cache-ttl=30s"]) as c:
        store, model = c.fixture("cache-revocation")
        grant = direct_tuple("user:alice", "document:d1")
        def add_grant():
            code, body = c.write(store, model, [grant])
            must(code == 200, f"Write failed: {body}")
            state = c.read(store)
            must((grant["user"], grant["relation"], grant["object"]) in state, "backend Read missing grant")
            return check_expected(c, store, model, "user:alice", "document:d1", True)
        scenario(c, "FGA-REVOCATION-01-P1", add_grant)

        def remove_grant():
            code, before = c.call("POST", f"/stores/{store}/check",
                                  {"authorization_model_id": model,
                                   "tuple_key": grant})
            must(code == 200 and before.get("allowed") is True, "cache priming control failed")
            code, body = c.write(store, model, deletes=[grant])
            must(code == 200, f"Delete failed: {body}")
            state = c.read(store)
            must((grant["user"], grant["relation"], grant["object"]) not in state,
                 "backend still has revoked grant")
            return check_expected(c, store, model, "user:alice", "document:d1", False)
        scenario(c, "FGA-REVOCATION-01-N1", remove_grant)


def run_batch_limit() -> None:
    with server("batch_limit", 18380, 18381, ["--max-checks-per-batch-check=3"]) as c:
        store, model = c.fixture("batch-limit")
        c.write(store, model, [direct_tuple("user:alice", "document:d1")])
        def at_limit():
            items = [("a", "user:alice", "document:d1"), ("b", "user:bob", "document:d1"),
                     ("c", "user:eve", "document:d1")]
            code, body = c.batch(store, model, items)
            observed = {cid: item["allowed"] for cid, item in body.get("result", {}).items()}
            must(code == 200 and observed == {"a": True, "b": False, "c": False},
                 f"at-limit batch wrong: HTTP {code} {body}")
            return "three responses match prepared tuple table"
        scenario(c, "FGA-BATCH-LIMIT-01-P1", at_limit)
        def over_limit():
            items = [(str(i), "user:alice", f"document:d{i}") for i in range(4)]
            code, body = c.batch(store, model, items)
            must(code >= 400 and not body.get("result"), f"over-limit batch returned decisions: {body}")
            return f"HTTP {code}, no partial decision map"
        scenario(c, "FGA-BATCH-LIMIT-01-N1", over_limit)


def main() -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    try:
        run_memory()
        run_cache()
        run_batch_limit()
    finally:
        RESULT.write_text(json.dumps({
            "target_commit": REVISION,
            "method": "real local OpenFGA HTTP + independent tuple fixture/Read oracle",
            "results": results,
            "setup_calls": all_calls,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        print("saved", RESULT, "scenarios", len(results), flush=True)


if __name__ == "__main__":
    main()
