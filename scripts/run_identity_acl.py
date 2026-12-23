#!/usr/bin/env python3
"""Exercise the OpenFGA catalog's identity and ACL boundaries on local SQLite.

This uses a loopback OIDC issuer and disposable SQLite database. Tokens and
private keys are generated in memory and are never written to evidence files.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

sys.path.insert(0, str(Path(__file__).parent))
import run_core_http as core


ROOT = Path(__file__).resolve().parents[1]
RESULT = core.EVIDENCE / "identity_acl_results.json"
ISSUER = "http://127.0.0.1:19090"
AUDIENCE = "audit-openfga"
DB = os.path.join(os.environ.get("OPENFGA_RUN_DIR", "/tmp"), "openfga-ci-identity.db")
core.results.clear()
core.all_calls.clear()


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class Issuer:
    def __init__(self) -> None:
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = self.key.public_key().public_numbers()
        self.jwk = {"kty": "RSA", "kid": "audit-key", "use": "sig", "alg": "RS256",
                    "n": b64(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
                    "e": b64(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big"))}
        issuer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/.well-known/openid-configuration":
                    payload = {"issuer": ISSUER, "jwks_uri": ISSUER + "/jwks"}
                elif self.path == "/jwks":
                    payload = {"keys": [issuer.jwk]}
                else:
                    self.send_error(404)
                    return
                raw = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, fmt, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 19090), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def token(self, client_id: str, *, exp: int | None = None, aud: str = AUDIENCE,
              iss: str = ISSUER, wrong_signature: bool = False) -> str:
        now = int(time.time())
        claims = {"iss": iss, "aud": aud, "iat": now - 60,
                  "exp": now + 3600 if exp is None else exp,
                  "azp": client_id, "sub": client_id}
        header = {"alg": "RS256", "typ": "JWT", "kid": "audit-key"}
        signed = b64(json.dumps(header, separators=(",", ":")).encode()) + "." + b64(json.dumps(claims, separators=(",", ":")).encode())
        key = self.wrong_key if wrong_signature else self.key
        sig = key.sign(signed.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
        return signed + "." + b64(sig)


class AuditClient(core.Client):
    def __init__(self, base: str, principal: str, token: str):
        super().__init__(base)
        self.principal = principal
        self.token = token

    def call(self, method: str, path: str, body: dict | None = None, headers: dict | None = None):
        result = super().call(method, path, body,
                              {"Authorization": "Bearer " + self.token, **(headers or {})})
        self.trace[-1]["principal"] = self.principal
        return result


def grant(relation: str, obj: str, principal: str) -> dict:
    return {"user": "application:" + principal, "relation": relation, "object": obj}


def module_model() -> dict:
    def module_type(name: str) -> dict:
        return {"type": name, "relations": {"member": {"this": {}}},
                "metadata": {"module": name, "relations": {
                    "member": {"directly_related_user_types": [{"type": "user"}]}}}}
    return {"schema_version": "1.1", "type_definitions": [
        {"type": "user"}, module_type("module1"), module_type("module2")
    ]}


def assertion(user: str, obj: str, expectation: bool) -> dict:
    return {"tuple_key": {"user": user, "relation": "viewer", "object": obj},
            "expectation": expectation}


def bootstrap() -> dict:
    Path(DB).unlink(missing_ok=True)
    migration = subprocess.run([core.BIN, "migrate", "--datastore-engine", "sqlite",
                                "--datastore-uri", "file:" + DB, "--log-level", "error"],
                               text=True, capture_output=True, timeout=30)
    core.must(migration.returncode == 0, "SQLite migration failed: " + migration.stderr)
    with core.server("identity_bootstrap", 18280, 18281,
                     ["--datastore-engine", "sqlite", "--datastore-uri", "file:" + DB,
                      "--changelog-horizon-offset", "0"]) as c:
        root, acl_model = c.fixture("audit-root-acl", "acl")
        s1, m1 = c.fixture("audit-s1", "direct")
        s2, m2 = c.fixture("audit-s2", "direct")
        s3, m3 = c.fixture("audit-s3", "direct")
        sm = c.create_store("audit-modules")
        status, response = c.call("POST", f"/stores/{sm}/authorization-models", module_model())
        core.must(status == 201, f"module model setup failed: {status} {response}")
        mm = response["authorization_model_id"]
        status, response = c.write(s1, m1, [core.direct_tuple("user:alice", "document:d1")])
        core.must(status == 200, f"S1 tuple setup failed: {status} {response}")
        status, response = c.write(s2, m2, [core.direct_tuple("user:bob", "document:d2")])
        core.must(status == 200, f"S2 tuple setup failed: {status} {response}")
        status, response = c.call("PUT", f"/stores/{s1}/assertions/{m1}",
                                  {"assertions": [assertion("user:alice", "document:d1", True)]})
        core.must(status == 204, f"S1 assertions setup failed: {status} {response}")
        status, response = c.call("PUT", f"/stores/{s2}/assertions/{m2}",
                                  {"assertions": [assertion("user:bob", "document:d2", True)]})
        core.must(status == 204, f"S2 assertions setup failed: {status} {response}")
        grants = []
        for sid in (root, s1, s2, s3, sm):
            grants.append(grant("admin", "store:" + sid, "admin"))
        grants += [grant("can_call_create_stores", "system:fga", "admin"),
                   grant("can_call_list_stores", "system:fga", "admin")]
        for client, relation in [
            ("checker", "can_call_check"),
            ("fullreader", "can_call_check"),
            ("fullreader", "can_call_read"),
            ("fullreader", "can_call_read_changes"),
            ("fullreader", "can_call_read_assertions"),
            ("fullreader", "can_call_read_authorization_models"),
            ("fullreader", "can_call_expand"),
            ("fullreader", "can_call_list_objects"),
            ("fullreader", "can_call_list_users"),
            ("assertreader", "can_call_read_assertions"),
            ("modelwriter", "can_call_write_authorization_models"),
            ("modelreader", "can_call_read_authorization_models"),
            ("readonly", "can_call_get_store"),
            ("listviewer", "can_call_get_store"),
            ("getonly", "can_call_get_store"),
        ]:
            grants.append(grant(relation, "store:" + s1, client))
        for client in ("listviewer", "listonly"):
            grants.append(grant("can_call_list_stores", "system:fga", client))
        grants.append(grant("can_call_write", f"module:{sm}|module1", "modulewriter"))
        status, response = c.write(root, acl_model, grants)
        core.must(status == 200, f"ACL grants setup failed: {status} {response}")
        return {"root": root, "acl_model": acl_model,
                "s1": s1, "m1": m1, "s2": s2, "m2": m2,
                "s3": s3, "m3": m3, "sm": sm, "mm": mm,
                "grant_count": len(grants)}


def sqlite_store_ids() -> set[str]:
    with sqlite3.connect(DB) as db:
        return {row[0] for row in db.execute("SELECT id FROM store WHERE deleted_at IS NULL")}


def sql_rows(table: str, store: str) -> list[tuple]:
    if table not in ("tuple", "authorization_model", "assertion", "changelog"):
        raise ValueError(table)
    with sqlite3.connect(DB) as db:
        return db.execute(f"SELECT * FROM {table} WHERE store=? ORDER BY rowid", (store,)).fetchall()


def forbidden(code: int, body: object) -> bool:
    return code in (401, 403) and not (isinstance(body, dict) and "allowed" in body)


def denied_call(client: AuditClient, method: str, path: str, body: dict | None = None) -> str:
    code, response = client.call(method, path, body)
    core.must(forbidden(code, response), f"expected forbidden: {method} {path}: {code} {response}")
    return f"HTTP {code}; no protected data returned"


def grpc_probe(address: str, store: str, model: str, token: str = "") -> dict:
    process = subprocess.run([os.environ.get("OPENFGA_GRPC_PROBE_BIN", str(ROOT / "artifacts/grpc-probe"))],
                             input=json.dumps({"address": address, "store": store,
                                               "model": model, "token": token}),
                             text=True, capture_output=True, timeout=15)
    core.must(process.returncode == 0, f"gRPC probe failed: {process.stderr}")
    return json.loads(process.stdout)


def record_grpc(client: core.Client, response: dict, label: str) -> None:
    event = {"transport": "grpc", "calls": ["Check", "StreamedListObjects"],
             "principal": label, "response": response}
    client.trace.append(event)
    core.all_calls.append(event)


def run() -> None:
    fixture = bootstrap()
    with Issuer() as issuer:
        extra = ["--datastore-engine", "sqlite", "--datastore-uri", "file:" + DB,
                 "--changelog-horizon-offset", "0", "--authn-method", "oidc",
                 "--authn-oidc-issuer", ISSUER, "--authn-oidc-audience", AUDIENCE,
                 "--access-control-enabled", "--access-control-store-id", fixture["root"],
                 "--access-control-model-id", fixture["acl_model"],
                 "--experimentals", "enable-access-control,authzen"]
        with core.server("identity_oidc_acl", 18380, 18381, extra) as bare:
            base = bare.base
            def principal(name: str, **token_options) -> AuditClient:
                return AuditClient(base, name, issuer.token(name, **token_options))
            admin = principal("admin")
            checker = principal("checker")
            outsider = principal("outsider")
            s1, m1, s2, m2 = [fixture[k] for k in ("s1", "m1", "s2", "m2")]
            def smoke():
                code, body = checker.check(s1, m1, "user:alice", "document:d1")
                core.must(code == 200 and body.get("allowed") is True,
                          f"OIDC/ACL smoke Check failed: {code} {body}")
                grpc = grpc_probe("127.0.0.1:18381", s1, m1, checker.token)
                record_grpc(checker, grpc, "checker")
                core.must(grpc["check"]["code"] == "OK" and grpc["check"]["allowed"] is True,
                          f"OIDC/ACL gRPC Check failed: {grpc}")
                return "valid RS256 token and can_call_check permit Check=true over HTTP and gRPC"
            core.scenario(checker, "FGA-AUTHN-01-P2", smoke)
            core.scenario(checker, "FGA-API-ACL-01-P1", smoke)

            def no_write():
                before = sql_rows("tuple", s1)
                code, body = checker.write(s1, m1, [core.direct_tuple("user:eve", "document:blocked")])
                core.must(forbidden(code, body), f"Write accepted or wrong response: {code} {body}")
                core.must(sql_rows("tuple", s1) == before, "unauthorized Write changed tuple state")
                return f"HTTP {code}; SQLite tuple snapshot unchanged"
            core.scenario(checker, "FGA-API-ACL-01-N1", no_write)

            def cross_store_acl():
                before = {table: sql_rows(table, s2) for table in ("tuple", "authorization_model")}
                operations = [
                    checker.check(s2, m2, "user:bob", "document:d2"),
                    checker.call("POST", f"/stores/{s2}/read", {}),
                    checker.call("GET", f"/stores/{s2}/authorization-models/{m2}"),
                ]
                core.must(all(forbidden(code, body) for code, body in operations),
                          f"S2 call escaped ACL: {operations}")
                core.must(all(sql_rows(table, s2) == rows for table, rows in before.items()),
                          "S2 state changed")
                return "Check, Read, ReadAuthorizationModel on S2 all forbidden"
            core.scenario(checker, "FGA-API-ACL-01-N2", cross_store_acl)

            full = principal("fullreader")
            def method_positive():
                before = {table: sql_rows(table, s1) for table in
                          ("tuple", "authorization_model", "assertion", "changelog")}
                cases = [
                    ("POST", f"/stores/{s1}/read", {}, lambda b: any(t["key"]["user"] == "user:alice" for t in b.get("tuples", []))),
                    ("GET", f"/stores/{s1}/changes", None, lambda b: any(x["tuple_key"]["user"] == "user:alice" for x in b.get("changes", []))),
                    ("GET", f"/stores/{s1}/assertions/{m1}", None, lambda b: b.get("assertions", [])[0]["expectation"] is True),
                    ("GET", f"/stores/{s1}/authorization-models/{m1}", None, lambda b: b.get("authorization_model", {}).get("id") == m1),
                    ("GET", f"/stores/{s1}/authorization-models", None, lambda b: any(x["id"] == m1 for x in b.get("authorization_models", []))),
                    ("POST", f"/stores/{s1}/expand", {"authorization_model_id": m1, "tuple_key": {"object": "document:d1", "relation": "viewer"}},
                     lambda b: "user:alice" in str(b)),
                    ("POST", f"/stores/{s1}/list-objects", {"authorization_model_id": m1, "type": "document", "relation": "viewer", "user": "user:alice"},
                     lambda b: b.get("objects") == ["document:d1"]),
                    ("POST", f"/stores/{s1}/streamed-list-objects", {"authorization_model_id": m1, "type": "document", "relation": "viewer", "user": "user:alice"},
                     lambda b: any(x.get("result", {}).get("object") == "document:d1" for x in (b if isinstance(b, list) else [b]))),
                    ("POST", f"/stores/{s1}/list-users", {"authorization_model_id": m1, "object": {"type": "document", "id": "d1"}, "relation": "viewer", "user_filters": [{"type": "user"}]},
                     lambda b: b.get("users") == [{"object": {"type": "user", "id": "alice"}}]),
                    ("POST", f"/stores/{s1}/batch-check", {"authorization_model_id": m1, "checks": [{"tuple_key": {"user": "user:alice", "relation": "viewer", "object": "document:d1"}, "correlation_id": "allowed"}]},
                     lambda b: b.get("result", {}).get("allowed", {}).get("allowed") is True),
                ]
                for method, path, body, oracle in cases:
                    code, response = full.call(method, path, body)
                    core.must(code == 200 and oracle(response),
                              f"method {path} unexpected: {code} {response}")
                core.must(all(sql_rows(table, s1) == rows for table, rows in before.items()),
                          "read methods changed S1")
                return f"{len(cases)} read/enumeration routes matched SQLite fixture"
            core.scenario(full, "FGA-API-ACL-01-P2", method_positive)

            # The original N3 catalog assumed Check and BatchCheck have separate
            # ACL grants. They share can_call_check in this version. We test the
            # intended all-denied boundary with a principal that has no rights.
            def method_negative():
                before = {table: sql_rows(table, s1) for table in
                          ("tuple", "authorization_model", "assertion", "changelog")}
                routes = [
                    ("POST", f"/stores/{s1}/read", {}),
                    ("GET", f"/stores/{s1}/changes", None),
                    ("GET", f"/stores/{s1}/assertions/{m1}", None),
                    ("GET", f"/stores/{s1}/authorization-models/{m1}", None),
                    ("GET", f"/stores/{s1}/authorization-models", None),
                    ("POST", f"/stores/{s1}/expand", {"authorization_model_id": m1, "tuple_key": {"object": "document:d1", "relation": "viewer"}}),
                    ("POST", f"/stores/{s1}/list-objects", {"authorization_model_id": m1, "type": "document", "relation": "viewer", "user": "user:alice"}),
                    ("POST", f"/stores/{s1}/streamed-list-objects", {"authorization_model_id": m1, "type": "document", "relation": "viewer", "user": "user:alice"}),
                    ("POST", f"/stores/{s1}/list-users", {"authorization_model_id": m1, "object": {"type": "document", "id": "d1"}, "relation": "viewer", "user_filters": [{"type": "user"}]}),
                    ("POST", f"/stores/{s1}/batch-check", {"authorization_model_id": m1, "checks": [{"tuple_key": {"user": "user:alice", "relation": "viewer", "object": "document:d1"}, "correlation_id": "denied"}]}),
                ]
                for method, path, body in routes:
                    code, response = outsider.call(method, path, body)
                    core.must(forbidden(code, response), f"route leaked to outsider: {path} {code} {response}")
                core.must(all(sql_rows(table, s1) == rows for table, rows in before.items()),
                          "denied methods changed S1")
                return f"{len(routes)} read/enumeration routes forbidden to no-rights principal; corrected N3 fixture"
            core.scenario(outsider, "FGA-API-ACL-01-N3", method_negative)

            assertreader = principal("assertreader")
            def assertions_negative():
                before = sql_rows("assertion", s1)
                code, body = assertreader.call("PUT", f"/stores/{s1}/assertions/{m1}",
                                               {"assertions": [assertion("user:eve", "document:d1", False)]})
                core.must(forbidden(code, body), f"WriteAssertions accepted: {code} {body}")
                core.must(sql_rows("assertion", s1) == before, "assertions changed")
                return f"HTTP {code}; SQLite assertion snapshot unchanged"
            core.scenario(assertreader, "FGA-API-ACL-01-N4", assertions_negative)

            listviewer = principal("listviewer")
            def list_positive():
                found = []
                token = ""
                for _ in range(10):
                    path = "/stores?page_size=1" + ("&continuation_token=" + quote(token) if token else "")
                    code, body = listviewer.call("GET", path)
                    core.must(code == 200, f"ListStores denied: {code} {body}")
                    found.extend(x["id"] for x in body.get("stores", []))
                    token = body.get("continuation_token", "")
                    if not token:
                        break
                else:
                    raise AssertionError("ListStores pages did not terminate")
                code, filtered = listviewer.call("GET", "/stores?page_size=1&name=audit-s2")
                core.must(code == 200 and filtered.get("stores", []) == [],
                          f"name filter revealed S2: {code} {filtered}")
                core.must(found == [s1], f"visible stores {found} differ from sole ACL grant {s1}")
                return "only S1 visible through pagination; Name filter does not reveal S2"
            core.scenario(listviewer, "FGA-LIST-STORES-01-P1", list_positive)

            listonly = principal("listonly")
            def list_no_get():
                leaked = []
                token = ""
                for _ in range(10):
                    path = "/stores?page_size=1" + ("&continuation_token=" + quote(token) if token else "")
                    code, body = listonly.call("GET", path)
                    core.must(code == 200, f"unexpected status: {code} {body}")
                    leaked.extend(body.get("stores", []))
                    token = body.get("continuation_token", "")
                    if not token:
                        break
                else:
                    raise AssertionError("ListStores pages did not terminate")
                core.must(leaked == [],
                          f"list-only principal enumerated {len(leaked)} of {len(sqlite_store_ids())} active stores: "
                          f"{[{'id': x['id'], 'name': x['name']} for x in leaked]}")
                return "empty list"
            core.scenario(listonly, "FGA-LIST-STORES-01-N1", list_no_get)

            getonly = principal("getonly")
            core.scenario(getonly, "FGA-LIST-STORES-01-N2",
                          lambda: denied_call(getonly, "GET", "/stores?page_size=1"))

            def lifecycle_positive():
                before = sqlite_store_ids()
                code, created = admin.call("POST", "/stores", {"name": "audit-lifecycle"})
                core.must(code == 201 and created.get("id"), f"CreateStore failed: {code} {created}")
                sid = created["id"]
                core.must(sqlite_store_ids() == before | {sid}, "created store absent in SQLite")
                code, response = admin.write(fixture["root"], fixture["acl_model"],
                                              [grant("admin", "store:" + sid, "admin")])
                core.must(code == 200, f"grant admin on new store failed: {code} {response}")
                code, got = admin.call("GET", "/stores/" + sid)
                core.must(code == 200 and got.get("id") == sid, f"GetStore failed: {code} {got}")
                code, response = admin.call("DELETE", "/stores/" + sid)
                core.must(code == 204, f"DeleteStore failed: {code} {response}")
                core.must(sqlite_store_ids() == before, "deleted store still active in SQLite")
                return "created, read, deleted; SQLite active-store set restored"
            core.scenario(admin, "FGA-STORE-LIFECYCLE-01-P1", lifecycle_positive)

            def create_negative():
                before = sqlite_store_ids()
                result = denied_call(outsider, "POST", "/stores", {"name": "audit-forbidden-create"})
                core.must(sqlite_store_ids() == before, "unauthorized CreateStore changed SQLite")
                return result + "; active-store set unchanged"
            core.scenario(outsider, "FGA-STORE-LIFECYCLE-01-N1", create_negative)

            readonly = principal("readonly")
            def delete_negative():
                before = sqlite_store_ids()
                result = denied_call(readonly, "DELETE", "/stores/" + s1)
                core.must(sqlite_store_ids() == before and s1 in before,
                          "unauthorized DeleteStore changed SQLite")
                return result + "; S1 remains active"
            core.scenario(readonly, "FGA-STORE-LIFECYCLE-01-N2", delete_negative)

            modulewriter = principal("modulewriter")
            sm, mm = fixture["sm"], fixture["mm"]
            m1tuple = {"user": "user:alice", "relation": "member", "object": "module1:1"}
            m2tuple = {"user": "user:alice", "relation": "member", "object": "module2:1"}
            def module_positive():
                before = sql_rows("tuple", sm)
                code, body = modulewriter.write(sm, mm, [m1tuple])
                after = sql_rows("tuple", sm)
                core.must(code == 200 and len(after) == len(before) + 1,
                          f"M1 Write not persisted: {code} {body}")
                return "M1 Write succeeded; SQLite tuple count +1"
            core.scenario(modulewriter, "FGA-MODULE-WRITE-01-P1", module_positive)

            def module_negative():
                before = sql_rows("tuple", sm)
                code, body = modulewriter.write(sm, mm, [m2tuple])
                core.must(forbidden(code, body), f"M2 Write accepted: {code} {body}")
                core.must(sql_rows("tuple", sm) == before, "M2 tuple written")
                return f"HTTP {code}; SQLite tuple set unchanged"
            core.scenario(modulewriter, "FGA-MODULE-WRITE-01-N1", module_negative)

            def module_mixed():
                before = sql_rows("tuple", sm)
                code, body = modulewriter.write(sm, mm,
                                                [{**m1tuple, "object": "module1:2"}, m2tuple])
                core.must(forbidden(code, body), f"mixed module Write accepted: {code} {body}")
                core.must(sql_rows("tuple", sm) == before, "partial mixed-module Write")
                return f"HTTP {code}; no partial tuple write"
            core.scenario(modulewriter, "FGA-MODULE-WRITE-01-N2", module_mixed)

            modelwriter = principal("modelwriter")
            def model_positive():
                before = sql_rows("authorization_model", s1)
                code, response = modelwriter.call("POST", f"/stores/{s1}/authorization-models",
                                                   core.MODELS["direct"])
                after = sql_rows("authorization_model", s1)
                core.must(code == 201 and response.get("authorization_model_id") and
                          len(after) == len(before) + 1,
                          f"valid model not stored: {code} {response}")
                return "valid schema 1.1 model persisted; SQLite model count +1"
            core.scenario(modelwriter, "FGA-MODEL-WRITE-01-P1", model_positive)

            def model_invalid():
                bad = copy.deepcopy(core.MODELS["version2"])
                bad["type_definitions"][1]["relations"]["viewer"]["union"]["child"][1]["computed_userset"]["relation"] = "ghost"
                before = sql_rows("authorization_model", s1)
                code, response = modelwriter.call("POST", f"/stores/{s1}/authorization-models", bad)
                core.must(code >= 400 and not response.get("authorization_model_id"),
                          f"invalid model accepted: {code} {response}")
                core.must(sql_rows("authorization_model", s1) == before,
                          "invalid model changed SQLite")
                return f"HTTP {code}; invalid reference rejected, model snapshot unchanged"
            core.scenario(modelwriter, "FGA-MODEL-WRITE-01-N1", model_invalid)

            modelreader = principal("modelreader")
            def model_no_write():
                before = sql_rows("authorization_model", s1)
                result = denied_call(modelreader, "POST", f"/stores/{s1}/authorization-models",
                                     core.MODELS["direct"])
                core.must(sql_rows("authorization_model", s1) == before,
                          "unauthorized model stored")
                return result + "; model snapshot unchanged"
            core.scenario(modelreader, "FGA-MODEL-WRITE-01-N2", model_no_write)

            def cross_assertion():
                code, foreign = admin.call("GET", f"/stores/{s2}/assertions/{m1}")
                core.must(code >= 400 or foreign.get("assertions", []) == [],
                          f"S1 assertions leaked through S2: {code} {foreign}")
                code2, own = admin.call("GET", f"/stores/{s2}/assertions/{m2}")
                core.must(code2 == 200 and any(x["tuple_key"]["user"] == "user:bob"
                                                   for x in own.get("assertions", [])),
                          f"S2 assertion control failed: {code2} {own}")
                return f"foreign model response HTTP {code} empty/error; own S2 assertions present"
            core.scenario(admin, "FGA-STORE-ISOLATION-01-N2", cross_assertion)

            eval_base = f"/stores/{s1}/access/v1"
            def evaluation(obj: str) -> dict:
                return {"subject": {"type": "user", "id": "alice"},
                        "resource": {"type": "document", "id": obj},
                        "action": {"name": "viewer"}}
            def authzen_positive():
                for obj, expected in (("d1", True), ("d2", False)):
                    code, check = full.check(s1, m1, "user:alice", "document:" + obj)
                    eval_code, evaluated = full.call("POST", eval_base + "/evaluation",
                                                     evaluation(obj),
                                                     {"Openfga-Authorization-Model-Id": m1})
                    core.must(code == eval_code == 200 and check.get("allowed") is expected and
                              evaluated.get("decision") is expected,
                              f"AuthZEN/OpenFGA mismatch {obj}: {check} {evaluated}")
                code, body = full.call("POST", eval_base + "/evaluations",
                                       {"evaluations": [evaluation("d1"), evaluation("d2")]},
                                       {"Openfga-Authorization-Model-Id": m1})
                core.must(code == 200 and [x["decision"] for x in body.get("evaluations", [])] == [True, False],
                          f"AuthZEN batch mismatch: {code} {body}")
                return "Evaluation and Evaluations decisions [true,false] match Check"
            core.scenario(full, "FGA-AUTHZEN-01-P1", authzen_positive)

            def authzen_no_check():
                code, body = outsider.call("POST", eval_base + "/evaluation", evaluation("d1"),
                                           {"Openfga-Authorization-Model-Id": m1})
                core.must(forbidden(code, body), f"AuthZEN bypassed ACL: {code} {body}")
                return f"HTTP {code}; no decision returned"
            core.scenario(outsider, "FGA-AUTHZEN-01-N2", authzen_no_check)

            invalid = [
                ("expired", {"exp": int(time.time()) - 10}),
                ("wrong_audience", {"aud": "unrelated-audience"}),
                ("wrong_issuer", {"iss": "http://wrong-issuer.invalid"}),
                ("wrong_signature", {"wrong_signature": True}),
            ]
            def invalid_tokens():
                for label, options in invalid:
                    bad = principal(label, **options)
                    code, body = bad.check(s1, m1, "user:alice", "document:d1")
                    checker.trace.extend(bad.trace)
                    core.must(code in (400, 401, 403) and not body.get("allowed"),
                              f"{label} token accepted: {code} {body}")
                return "expired, wrong aud, wrong iss, wrong signature all rejected"
            core.scenario(checker, "FGA-AUTHN-01-N2", invalid_tokens)

        # Same OIDC/ACL fixture with AuthZEN intentionally disabled.
        no_zen = [arg for arg in extra]
        no_zen[-1] = "enable-access-control"
        with core.server("identity_no_authzen", 18580, 18581, no_zen) as bare:
            checker_no_zen = AuditClient(bare.base, "checker", issuer.token("checker"))
            def authzen_disabled():
                code, control = checker_no_zen.check(s1, m1, "user:alice", "document:d1")
                core.must(code == 200 and control.get("allowed") is True,
                          f"baseline Check failed: {code} {control}")
                routes = [("/evaluation", evaluation("d1")),
                          ("/search/subject", {"resource": {"type": "document", "id": "d1"},
                                                "action": {"name": "viewer"},
                                                "subject": {"type": "user"}})]
                for route, body in routes:
                    code, response = checker_no_zen.call("POST", eval_base + route, body)
                    core.must(code in (404, 501) and not response.get("decision"),
                              f"AuthZEN route enabled unexpectedly: {route} {code} {response}")
                return "baseline Check=true; AuthZEN Evaluation and SubjectSearch unavailable"
            core.scenario(checker_no_zen, "FGA-AUTHZEN-01-N1", authzen_disabled)

    RESULT.write_text(json.dumps({"commit": core.REVISION,
                                  "profile": "local SQLite + loopback OIDC + ACL",
                                  "fixture": fixture, "results": core.results},
                                 ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {RESULT}; scenarios={len(core.results)}")


if __name__ == "__main__":
    run()
