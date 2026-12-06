"""
`quesen` CLI — publisher/integration conformance (Quesen Upgrade P2, Directive §16/§17).

Any party shipping a Quesen-compatible integration can run:

    quesen conformance          # prove THIS install speaks the exact evidence contract
    quesen verify receipt.json --keys keys.json   # verify a decision receipt
    quesen version              # SDK + contract versions

`verify` exits 0 only when the receipt carries a signature that VERIFIED against a key you
supplied (`--public-key`, `--keys FILE`, or `--keys-url https://...`). An unsigned receipt,
or a signed one with no key to check it, exits 1 unless `--allow-unsigned` is given, and
the output always states `"authenticated": false` in that case. `--request FILE` adds the
input-integrity and decision-reproducibility checks. Exit 2 = usage error.

`conformance` recomputes canonical byte encodings with the SDK's OWN functions and
compares them to embedded, language-neutral golden vectors (the same values the
engine and the JS SDK are tested against). A clean run proves the install is
contract-conformant: canonical_receipt_bytes (Rule-B) and action_hash (Rule-A) are
byte-identical to the Quesen specification. Deterministic exit code: 0 = conformant,
1 = drift, 2 = usage error.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import List

import os

from .receipt import canonical_receipt_bytes, fetch_key_set, verify_receipt
from .reference import evaluate as _reference_evaluate, ruleset_identity
from .execution import action_hash
from .admissibility import check_admissibility, grant_hash

# --- Embedded golden vectors (must match conformance/vectors/* and the engine) ----------
# Rule-B: signed receipt preimage {decision,input_snapshot_hash,commit_sha,reasons}, fixed order.
_RECEIPT_VECTORS = [
    {
        "name": "pass_with_reasons",
        "receipt": {
            "decision": "PASS",
            "input_snapshot_hash": "a" * 64,
            "commit_sha": "deadbeef",
            "reasons": [{"code": "OK_LOW_RISK", "severity": "info"}],
            "latency_ms": 12,  # non-signed field MUST be excluded
        },
        "canonical_bytes_utf8": (
            '{"decision":"PASS","input_snapshot_hash":"' + "a" * 64 +
            '","commit_sha":"deadbeef","reasons":[{"code":"OK_LOW_RISK","severity":"info"}]}'
        ),
    },
]
# Rule-A: canonical action hash of {subject,action,target,parameters}.
_ACTION_VECTORS = [
    {
        "name": "buy_order",
        "action": {
            "subject": {"agent_id": "agent-7", "principal": "acme"},
            "action": "payment.execute",
            "target": "https://vendor.example/api",
            "parameters": {"amount": "4812.00", "currency": "USDC", "qty": 17, "vendor": "X"},
        },
        "action_hash": "sha256:fbb2813732aee4cb16896ecd2b16923e8ff0750d1b1418f2fff1b796ae1ed392",
    },
    {
        "name": "send_data",
        "action": {
            "subject": "svc-a",
            "action": "egress.send",
            "target": "https://sink.example",
            "parameters": {"data_class": "secret", "bytes": 2048},
        },
        "action_hash": "sha256:f39e36b3cecfcd047f536542e158469afe35876ffc4d260b9beff8beade4c123",
    },
]

CONTRACT_VERSION = "evidence-contract/v1"

# Rule-A: admissibility (ADR-052) — bounded authority -> is THIS action within scope?
_GRANT_A = {
    "allowed_actions": ["payment.execute"],
    "allowed_targets": ["https://vendor-a.example/api"],
    "allowed_currencies": ["USDC"],
    "max_amount": "5000.00",
}
_ADMISSIBILITY_VECTORS = [
    {
        "name": "within_bounds",
        "grant": _GRANT_A,
        "action": {"action": "payment.execute", "target": "https://vendor-a.example/api",
                   "parameters": {"amount": "4999.99", "currency": "USDC"}},
        "grant_hash": "sha256:54020f407615c26e701d0da64b4464007b620bd3da8d7935633f95fb7d7fd498",
        "admissible": True,
        "violations": [],
    },
    {
        "name": "operator_example_vendor_b_over",
        "grant": _GRANT_A,
        "action": {"action": "payment.execute", "target": "https://vendor-b.example/api",
                   "parameters": {"amount": "8000", "currency": "USDC"}},
        "grant_hash": "sha256:54020f407615c26e701d0da64b4464007b620bd3da8d7935633f95fb7d7fd498",
        "admissible": False,
        "violations": ["AMOUNT_EXCEEDS_MAX", "TARGET_NOT_ALLOWED"],
    },
]


def _cmd_conformance(_: argparse.Namespace) -> int:
    failures = 0
    print(f"Quesen conformance — {CONTRACT_VERSION}")
    print("Rule-B receipt canonicalization:")
    for v in _RECEIPT_VECTORS:
        got = canonical_receipt_bytes(v["receipt"]).decode("utf-8")
        ok = got == v["canonical_bytes_utf8"]
        failures += 0 if ok else 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {v['name']}")
        if not ok:
            print(f"        expected: {v['canonical_bytes_utf8']}")
            print(f"        got:      {got}")
    print("Rule-A action hashing:")
    for v in _ACTION_VECTORS:
        got = action_hash(v["action"])
        ok = got == v["action_hash"]
        failures += 0 if ok else 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {v['name']}")
        if not ok:
            print(f"        expected: {v['action_hash']}")
            print(f"        got:      {got}")
    print("Admissibility (ADR-052) — bounded-authority boundary:")
    for v in _ADMISSIBILITY_VECTORS:
        r = check_admissibility(v["grant"], v["action"])
        ok = (
            r.admissible == v["admissible"]
            and list(r.violations) == v["violations"]
            and grant_hash(v["grant"]) == v["grant_hash"]
        )
        failures += 0 if ok else 1
        print(f"  [{'PASS' if ok else 'FAIL'}] {v['name']}")
        if not ok:
            print(f"        expected: admissible={v['admissible']} violations={v['violations']}")
            print(f"        got:      admissible={r.admissible} violations={list(r.violations)}")
    failures += _run_decision_kit()
    failures += _run_receipt_vectors()
    if failures:
        print(f"\nNOT CONFORMANT — {failures} vector(s) drifted from the Quesen evidence contract.")
        return 1
    print("\nCONFORMANT — encodings, TSC v2 decisions and receipt verification match the shared vectors.")
    return 0


_DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")


def _load_data(name: str):
    with open(os.path.join(_DATA, name), encoding="utf-8") as f:
        return json.load(f)


def _run_decision_kit() -> int:
    """Recompute every case of the shared TSC v2 decision kit with the bundled reference."""
    kit = _load_data("egress_authority_conformance.json")
    print(f"TSC v2 decisions (kit v{kit.get('kit_version', 1)}, engine {kit['engine_version']}, "
          f"ruleset {kit['ruleset']['version']}):")
    bad = 0
    for c in kit["cases"]:
        ok, res = _reference_evaluate(c["request"], registry=kit["registries"][c.get("registry", "empty")],
                                      now_ts=c.get("now_ts", kit["evaluation"]["now_ts"]))
        exp = c["expect"]
        if "error" in exp:
            good = (not ok) and {k: res["error"][k] for k in ("code", "pointer")} == exp["error"]
        else:
            good = ok and all(res.get(k) == v for k, v in exp.items())
        if not good:
            bad += 1
            print(f"  [FAIL] [{c['family']}] {c['label']}")
    same = ruleset_identity() == kit["ruleset"]
    print(f"  [{'PASS' if not bad else 'FAIL'}] {len(kit['cases']) - bad}/{len(kit['cases'])} cases recomputed")
    print(f"  [{'PASS' if same else 'FAIL'}] ruleset identity {kit['ruleset']['hash'][:16]}… recomputed from the published manifest")
    return bad + (0 if same else 1)


def _run_receipt_vectors() -> int:
    """Run the shared receipt-verification vectors (same file the JavaScript SDK runs)."""
    doc = _load_data("receipt_vectors.json")
    print("Receipt verification (v1 + v2 signatures, key ids, tampering, required-signature mode):")
    bad = 0
    for c in doc["cases"]:
        opts = dict(c["options"])
        if "keys" in opts:
            opts["keys"] = doc["key_sets"][opts["keys"]]
        got = verify_receipt(c["receipt"], recompute_request=c.get("request"), **opts).to_dict()
        good = all(got[k] == v for k, v in c["expect"].items()) and c.get("failure_contains", "") in got["reason"]
        if not good:
            bad += 1
            print(f"  [FAIL] {c['name']}")
    print(f"  [{'PASS' if not bad else 'FAIL'}] {len(doc['cases']) - bad}/{len(doc['cases'])} vectors")
    return bad


def _read_json(path: str, what: str):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:  # noqa: BLE001
        print(f"error: cannot read {what} JSON: {e}", file=sys.stderr)
        return None


def _cmd_verify(args: argparse.Namespace) -> int:
    receipt = _read_json(args.receipt, "receipt")
    if receipt is None:
        return 2
    keys = None
    if args.keys and args.keys_url:
        print("error: use --keys or --keys-url, not both", file=sys.stderr)
        return 2
    if args.keys:
        keys = _read_json(args.keys, "key set")
        if keys is None:
            return 2
    elif args.keys_url:
        try:
            keys = fetch_key_set(args.keys_url)
        except Exception as e:  # noqa: BLE001
            print(f"error: cannot fetch verification keys: {e}", file=sys.stderr)
            return 2
    request = None
    if args.request:
        request = _read_json(args.request, "request")
        if request is None:
            return 2
    result = verify_receipt(
        receipt, public_key_hex=args.public_key, keys=keys, expected_key_id=args.key_id,
        require_signature=not args.allow_unsigned, require_version=args.require_version,
        recompute_request=request,
    )
    print(json.dumps(result.to_dict(), indent=2))
    return 0 if result.ok else 1


def _cmd_version(_: argparse.Namespace) -> int:
    from . import __version__
    print(json.dumps({"sdk_version": __version__, "contract": CONTRACT_VERSION}))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="quesen", description="Quesen SDK conformance & verification CLI.")
    sub = p.add_subparsers(dest="command")
    sub.add_parser("conformance", help="prove this install speaks the exact Quesen evidence contract").set_defaults(func=_cmd_conformance)
    pv = sub.add_parser("verify", help="independently verify a decision receipt JSON file")
    pv.add_argument("receipt", help="path to a receipt JSON file")
    pv.add_argument("--public-key", dest="public_key", default=None, help="engine Ed25519 public key (hex) to check the signature")
    pv.add_argument("--keys", default=None, help="path to a key set JSON file (as served at /.well-known/quesen-keys.json)")
    pv.add_argument("--keys-url", dest="keys_url", default=None, help="https base URL of the engine; fetches /.well-known/quesen-keys.json")
    pv.add_argument("--key-id", dest="key_id", default=None, help="require the receipt to be signed by exactly this key id")
    pv.add_argument("--require-version", dest="require_version", type=int, default=None, choices=(1, 2),
                    help="require at least this receipt version (2 = full-coverage envelope)")
    pv.add_argument("--request", default=None, help="path to the original request JSON; adds input-integrity and reproducibility checks")
    pv.add_argument("--require-signature", action="store_true", help="(default) fail unless a signature verified")
    pv.add_argument("--allow-unsigned", dest="allow_unsigned", action="store_true",
                    help="exit 0 for a receipt that is not cryptographically authenticated (reported as authenticated=false)")
    pv.set_defaults(func=_cmd_verify)
    sub.add_parser("version", help="print SDK + contract versions").set_defaults(func=_cmd_version)
    return p


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
