"""Shared vectors: the same files the JavaScript SDK and the engine repository run.

  data/egress_authority_conformance.json  TSC v2 decisions (production-observed + engine-derived)
  data/receipt_vectors.json               receipt verification (v1/v2, keys, tampering)
"""
import json
import os
import subprocess
import sys

import pytest

import quesen_sdk
from quesen_sdk import reference, verify_receipt
from quesen_sdk.conformance import main

DATA = os.path.join(os.path.dirname(quesen_sdk.__file__), "data")
KIT = json.load(open(os.path.join(DATA, "egress_authority_conformance.json"), encoding="utf-8"))
VEC = json.load(open(os.path.join(DATA, "receipt_vectors.json"), encoding="utf-8"))


@pytest.mark.parametrize("case", KIT["cases"], ids=[f"{c['family']}:{c['label']}"[:80] for c in KIT["cases"]])
def test_decision_kit_case(case):
    ok, res = reference.evaluate(case["request"], registry=KIT["registries"][case.get("registry", "empty")],
                                 now_ts=case.get("now_ts", KIT["evaluation"]["now_ts"]))
    exp = case["expect"]
    if "error" in exp:
        assert not ok and {k: res["error"][k] for k in ("code", "pointer")} == exp["error"]
    else:
        assert ok, res
        assert {k: res.get(k) for k in exp} == exp


def test_kit_covers_production_and_is_not_trivial():
    assert len(KIT["cases"]) >= 75
    assert sum(1 for c in KIT["cases"] if c["family"] == "live_matrix") == 42
    assert reference.ruleset_identity() == KIT["ruleset"]


def _run(case):
    opts = dict(case["options"])
    if "keys" in opts:
        opts["keys"] = VEC["key_sets"][opts["keys"]]
    return verify_receipt(case["receipt"], recompute_request=case.get("request"), **opts)


@pytest.mark.parametrize("case", VEC["cases"], ids=[c["name"] for c in VEC["cases"]])
def test_receipt_vector(case):
    got = _run(case).to_dict()
    assert {k: got[k] for k in case["expect"]} == case["expect"], got["reason"]
    assert case.get("failure_contains", "") in got["reason"]


@pytest.mark.parametrize("case", VEC["cases"], ids=[c["name"] for c in VEC["cases"]])
def test_require_never_accepts_an_unauthenticated_or_failed_receipt(case):
    v = _run(case)
    accepted = True
    try:
        v.require()
    except ValueError:
        accepted = False
    assert accepted == (v.ok and v.authenticated)


def test_stdlib_verifier_gives_the_same_answers_without_cryptography(monkeypatch):
    """Block `cryptography` and re-run every vector on the standard-library Ed25519 path."""
    import builtins
    real = builtins.__import__

    def no_crypto(name, *a, **k):
        if name.startswith("cryptography"):
            raise ImportError("blocked for test")
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_crypto)
    for case in VEC["cases"]:
        got = _run(case).to_dict()
        assert {k: got[k] for k in case["expect"]} == case["expect"], case["name"]


def _files(tmp_path, case):
    r = tmp_path / "receipt.json"
    r.write_text(json.dumps(case["receipt"]), encoding="utf-8")
    k = tmp_path / "keys.json"
    k.write_text(json.dumps(VEC["key_sets"]["production"]), encoding="utf-8")
    q = tmp_path / "request.json"
    q.write_text(json.dumps(case.get("request", {})), encoding="utf-8")
    return str(r), str(k), str(q)


def test_cli_exit_codes(tmp_path, capsys):
    by = {c["name"]: c for c in VEC["cases"]}
    superseded = by.get("production_receipt_superseded_ruleset_not_recomputed")
    if superseded is None:
        r, k, q = _files(tmp_path, by["production_receipt_engine_1_11_0"])
        assert main(["verify", r, "--keys", k, "--request", q, "--require-version", "2"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["authenticated"] and out["input_integrity"] and out["decision_reproducible"]
        assert out["policy_provenance"] == "signed"
    else:
        # The committed production capture predates the current ruleset. Its signature
        # verifies; recomputing its decision must be refused, not guessed.
        r, k, q = _files(tmp_path, superseded)
        assert main(["verify", r, "--keys", k, "--require-version", "2"]) == 0
        out = json.loads(capsys.readouterr().out)
        assert out["authenticated"] and out["policy_provenance"] == "signed"
        assert main(["verify", r, "--keys", k, "--request", q, "--require-version", "2"]) == 1
        out = json.loads(capsys.readouterr().out)
        assert out["authenticated"] and out["input_integrity"] and out["decision_reproducible"] is False
    assert main(["verify", r]) == 1                                   # signed, but no key given
    assert json.loads(capsys.readouterr().out)["authenticated"] is False
    assert main(["verify", r, "--keys", k, "--key-id", "someone-else"]) == 1
    capsys.readouterr()
    r, k, _ = _files(tmp_path, by["production_receipt_decision_tampered"])
    assert main(["verify", r, "--keys", k]) == 1
    assert main(["verify", r, "--keys", k, "--allow-unsigned"]) == 1  # opt-out never rescues a bad signature
    capsys.readouterr()
    assert main(["verify", str(tmp_path / "missing.json")]) == 2


def test_cli_as_a_subprocess_returns_nonzero_for_unsigned(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"decision": "PASS", "input_snapshot_hash": "a" * 64, "commit_sha": "x", "reasons": []}))
    proc = subprocess.run([sys.executable, "-m", "quesen_sdk.conformance", "verify", str(p)], capture_output=True, text=True)
    assert proc.returncode == 1 and json.loads(proc.stdout)["authenticated"] is False
