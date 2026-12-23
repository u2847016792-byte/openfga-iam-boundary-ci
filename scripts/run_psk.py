#!/usr/bin/env python3
"""Run PSK authentication boundary checks over HTTP and gRPC."""

import json
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import run_core_http as core
from run_identity_acl import AuditClient, grpc_probe, record_grpc

ROOT = Path(__file__).resolve().parents[1]
core.results.clear()
core.all_calls.clear()


def run() -> None:
    key = secrets.token_urlsafe(32)
    wrong = secrets.token_urlsafe(32)
    with core.server("psk", 18680, 18681,
                     ["--authn-method", "preshared", "--authn-preshared-keys", key]) as bare:
        valid = AuditClient(bare.base, "valid-psk", key)
        invalid = AuditClient(bare.base, "wrong-psk", wrong)
        missing = core.Client(bare.base)
        store, model = valid.fixture("audit-psk", "direct")
        code, response = valid.write(store, model,
                                     [core.direct_tuple("user:alice", "document:d1")])
        core.must(code == 200, f"PSK fixture write failed: {code} {response}")
        before = valid.read(store)
        stream_body = {"authorization_model_id": model, "type": "document",
                       "relation": "viewer", "user": "user:alice"}

        def positive():
            code, check = valid.check(store, model, "user:alice", "document:d1")
            code_stream, stream = valid.call("POST", f"/stores/{store}/streamed-list-objects",
                                             stream_body)
            core.must(code == code_stream == 200 and check.get("allowed") is True and
                      "document:d1" in str(stream),
                      f"PSK HTTP control failed: {code} {check}; {code_stream} {stream}")
            grpc = grpc_probe("127.0.0.1:18681", store, model, key)
            record_grpc(valid, grpc, "valid-psk")
            core.must(grpc["check"]["code"] == grpc["stream"]["code"] == "OK" and
                      grpc["check"]["allowed"] is True and
                      grpc["stream"]["objects"] == ["document:d1"],
                      f"PSK gRPC control failed: {grpc}")
            core.must(valid.read(store) == before, "PSK Check/stream changed tuple state")
            return "valid PSK Check=true and stream=d1 over HTTP and gRPC; state unchanged"
        core.scenario(valid, "FGA-AUTHN-01-P1", positive)

        def negative():
            for label, client, token in (("missing", missing, ""),
                                         ("wrong", invalid, wrong)):
                code, check = client.check(store, model, "user:alice", "document:d1")
                code_stream, stream = client.call("POST", f"/stores/{store}/streamed-list-objects",
                                                   stream_body)
                grpc = grpc_probe("127.0.0.1:18681", store, model, token)
                if client is not invalid:
                    invalid.trace.extend(client.trace)
                record_grpc(invalid, grpc, label + "-psk")
                core.must(code in (400, 401, 403) and code_stream in (400, 401, 403) and
                          not check.get("allowed") and "document:d1" not in str(stream),
                          f"{label} PSK HTTP data leak: {code} {check}; {code_stream} {stream}")
                core.must(grpc["check"]["code"] != "OK" and
                          grpc["stream"]["code"] != "OK" and
                          not grpc["check"].get("allowed") and
                          not grpc["stream"].get("objects"),
                          f"{label} PSK gRPC data leak: {grpc}")
            core.must(valid.read(store) == before, "invalid PSK changed tuple state")
            return "missing and wrong PSK rejected on Check and stream, HTTP and gRPC"
        core.scenario(invalid, "FGA-AUTHN-01-N1", negative)

    (core.EVIDENCE / "psk_results.json").write_text(json.dumps({
        "commit": core.REVISION,
        "profile": "isolated local preshared-key server, HTTP and gRPC",
        "results": core.results,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    run()
