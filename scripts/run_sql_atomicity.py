#!/usr/bin/env python3
"""Inject a SQLite changelog failure after tuple operations and verify rollback."""

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import run_core_http as core

ROOT = Path(__file__).resolve().parents[1]
DB = os.path.join(os.environ.get("OPENFGA_RUN_DIR", "/tmp"), "openfga-ci-atomicity.db")
core.results.clear()
core.all_calls.clear()


def rows(table: str, store: str):
    with sqlite3.connect(DB) as db:
        return db.execute(f"SELECT * FROM {table} WHERE store=? ORDER BY rowid", (store,)).fetchall()


def run() -> None:
    Path(DB).unlink(missing_ok=True)
    result = subprocess.run([core.BIN, "migrate", "--datastore-engine", "sqlite",
                             "--datastore-uri", "file:" + DB, "--log-level", "error"],
                            capture_output=True, text=True, timeout=30)
    core.must(result.returncode == 0, f"migration failed: {result.stderr}")
    with core.server("sqlite_atomicity", 18780, 18781,
                     ["--datastore-engine", "sqlite", "--datastore-uri", "file:" + DB]) as c:
        store, model = c.fixture("audit-atomicity", "direct")
        old = core.direct_tuple("user:alice", "document:old")
        new = core.direct_tuple("user:bob", "document:new")
        code, response = c.write(store, model, [old])
        core.must(code == 200, f"fixture Write failed: {code} {response}")

        def rollback():
            before_tuples = rows("tuple", store)
            before_changes = rows("changelog", store)
            before_read = c.read(store)
            with sqlite3.connect(DB) as db:
                db.execute("""CREATE TRIGGER audit_fail_changelog
                    BEFORE INSERT ON changelog BEGIN
                    SELECT RAISE(FAIL, 'audit changelog injection'); END""")
            try:
                code, response = c.write(store, model, [new], [old])
            finally:
                with sqlite3.connect(DB) as db:
                    db.execute("DROP TRIGGER audit_fail_changelog")
            after_tuples = rows("tuple", store)
            after_changes = rows("changelog", store)
            after_read = c.read(store)
            core.must(code >= 400, f"faulted Write returned success: {code} {response}")
            core.must(after_tuples == before_tuples, "tuple delete/insert partially committed")
            core.must(after_changes == before_changes, "changelog partially committed")
            core.must(after_read == before_read, "OpenFGA Read differs after rollback")
            return f"HTTP {code}; SQLite tuple/changelog snapshots and OpenFGA Read unchanged"

        core.scenario(c, "FGA-TUPLE-WRITE-01-N2", rollback)

    (core.EVIDENCE / "sql_atomicity_results.json").write_text(json.dumps({
        "commit": core.REVISION,
        "profile": "isolated local SQLite with BEFORE INSERT changelog failure trigger",
        "results": core.results,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    run()
