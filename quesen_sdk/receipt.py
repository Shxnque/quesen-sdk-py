"""
Receipt verification, run entirely on the caller's side.

A receipt can be checked along five separate dimensions. They are reported separately
because each one answers a different question and none implies another:

  structural_valid        the receipt has the fields needed to check anything at all
  signature_authentic     an Ed25519 signature verified against a key YOU supplied or
                          discovered: this issuer produced these bytes
  input_integrity         the receipt's `input_snapshot_hash` is the hash of the request
                          you hold (needs `recompute_request`)
  decision_reproducible   the public reference evaluator reaches the same decision, reason
                          codes, scores and trust assessment for that request
  policy_provenance       how far the ruleset named in the receipt can be relied on:
                          "signed" (covered by a verified v2 signature), "unsigned_claim",
                          or "absent"

An unsigned receipt, or a signed receipt checked without a key, is NOT cryptographically
authenticated. `authenticated` is True only when a signature actually verified.

Two receipt formats exist and both are supported:

  v1  `signature` over the four fields {decision, input_snapshot_hash, commit_sha, reasons}
      (fixed order, compact JSON). Deterministic for identical input. Does not cover
      scores, tags, trust assessment, ruleset, request id or issue time.
  v2  `envelope` = {version, alg, key_id, payload_b64, signature}. The signature is over the
      exact payload bytes, which carry every security-relevant field plus `request_id` and
      `issued_at`. After the signature verifies, each top-level field of the receipt is
      compared with the signed payload, so a receipt whose visible fields were edited while
      the envelope was left intact is rejected.

Signature verification uses `cryptography` when it is installed and otherwise a
standard-library Ed25519 verifier, so it works with no extra dependency.
"""
from __future__ import annotations

import base64
import binascii
import calendar
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional

__all__ = [
    "ReceiptVerification", "ReceiptVerificationError", "canonical_receipt_bytes",
    "verify_receipt", "parse_key_set", "fetch_key_set", "ENVELOPE_FIELDS",
]

# v1: the canonical field order the engine signs over.
_SIGNED_FIELDS = ("decision", "input_snapshot_hash", "commit_sha", "reasons")

# v2: fields the engine places in the signed envelope payload.
ENVELOPE_FIELDS = (
    "tsc_version", "decision", "risk_score", "confidence", "reasons", "tags",
    "input_snapshot_hash", "engine_version", "commit_sha", "ruleset", "effective_policy",
    "policy", "provenance_summary", "trust_assessment", "request_id", "issued_at",
)
_ALG = "ed25519"
_B64URL = re.compile(r"^[A-Za-z0-9_-]+$")


class ReceiptVerificationError(ValueError):
    """Raised by `ReceiptVerification.require()`."""


@dataclass(frozen=True)
class ReceiptVerification:
    """Result of an independent, client-side receipt check."""
    ok: bool                              # nothing that was checked failed, and every requirement asked for was met
    signed: bool                          # the receipt carries a signature (v1 and/or v2)
    signature_valid: Optional[bool]       # True verified / False failed / None not checked
    reason: str                           # human-readable explanation
    recomputed: Optional[bool] = None     # None if no recompute requested
    # ---- the five dimensions ----
    structural_valid: bool = False
    signature_authentic: Optional[bool] = None
    input_integrity: Optional[bool] = None
    decision_reproducible: Optional[bool] = None
    policy_provenance: str = "absent"
    # ---- detail ----
    receipt_version: Optional[int] = None  # 2 if a v2 envelope is present, 1 if only a v1 signature, else None
    key_id: Optional[str] = None
    key_status: Optional[str] = None       # "active" | "retired" | "supplied" | "unknown"
    failures: tuple = ()

    @property
    def authenticated(self) -> bool:
        """True only when a signature was actually verified against a key."""
        return self.signature_valid is True

    def require(self, *, signature: bool = True) -> "ReceiptVerification":
        """Fail closed. Raises unless the receipt passed every check that was run AND
        (by default) carries a signature that verified. Pass ``signature=False`` only if
        you knowingly accept receipts that are not cryptographically authenticated."""
        if not self.ok:
            raise ReceiptVerificationError(f"receipt verification failed: {self.reason}")
        if self.signed and self.signature_valid is not True:
            raise ReceiptVerificationError(f"receipt signature was not verified: {self.reason}")
        if signature and self.signature_valid is not True:
            raise ReceiptVerificationError(
                "receipt is not cryptographically authenticated (unsigned, or no key supplied): " + self.reason)
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok, "authenticated": self.authenticated,
            "structural_valid": self.structural_valid, "signature_authentic": self.signature_authentic,
            "input_integrity": self.input_integrity, "decision_reproducible": self.decision_reproducible,
            "policy_provenance": self.policy_provenance, "receipt_version": self.receipt_version,
            "signed": self.signed, "signature_valid": self.signature_valid,
            "key_id": self.key_id, "key_status": self.key_status,
            "failures": list(self.failures), "reason": self.reason,
        }


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #

def _as_dict(receipt: Any) -> Mapping[str, Any]:
    if isinstance(receipt, Mapping):
        return receipt
    for attr in ("raw", "to_dict"):
        v = getattr(receipt, attr, None)
        if callable(v):
            v = v()
        if isinstance(v, Mapping) and v:
            return v
    out = {}
    for f in ("decision", "input_snapshot_hash", "commit_sha", "reasons",
              "signature", "signature_alg", "key_id", "envelope"):
        if hasattr(receipt, f):
            out[f] = getattr(receipt, f)
    return out


def canonical_receipt_bytes(receipt: Any) -> bytes:
    """v1 signature preimage: the signed subset, key order fixed by `_SIGNED_FIELDS`,
    compact separators, UTF-8."""
    d = _as_dict(receipt)
    payload = {k: d.get(k) for k in _SIGNED_FIELDS if k in d}
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False,
                      sort_keys=False).encode("utf-8")


def _hex32(value: Any) -> Optional[bytes]:
    if not isinstance(value, str):
        return None
    try:
        b = bytes.fromhex(value.strip())
    except ValueError:
        return None
    return b if len(b) == 32 else None


def parse_key_set(key_set: Any) -> List[Dict[str, Any]]:
    """Validate a published key set (`GET /tsc/keys` or `/.well-known/quesen-keys.json`).

    Accepts ``{"keys": [...]}`` or a bare list. Raises ValueError on anything that is not a
    well-formed Ed25519 key entry or on a duplicated key id; a key set is trust material,
    so it is never partially accepted."""
    keys = key_set.get("keys") if isinstance(key_set, Mapping) else key_set
    if not isinstance(keys, list) or not keys:
        raise ValueError("key set must contain a non-empty `keys` list")
    out, seen = [], set()
    for i, k in enumerate(keys):
        if not isinstance(k, Mapping):
            raise ValueError(f"keys[{i}] is not an object")
        kid, alg, status = k.get("key_id"), k.get("alg"), k.get("status", "active")
        if not isinstance(kid, str) or not kid:
            raise ValueError(f"keys[{i}].key_id missing")
        if kid in seen:
            raise ValueError(f"duplicate key_id {kid!r} in key set")
        if alg != _ALG:
            raise ValueError(f"keys[{i}].alg must be {_ALG!r}, got {alg!r}")
        if _hex32(k.get("public_key_hex")) is None:
            raise ValueError(f"keys[{i}].public_key_hex must be 64 hex characters")
        if status not in ("active", "retired"):
            raise ValueError(f"keys[{i}].status must be 'active' or 'retired', got {status!r}")
        seen.add(kid)
        out.append({"key_id": kid, "alg": alg, "public_key_hex": k["public_key_hex"].strip().lower(),
                    "status": status, "retired_at": k.get("retired_at")})
    return out


def fetch_key_set(base_url: str, *, timeout: float = 10.0) -> List[Dict[str, Any]]:
    """Fetch and validate the engine's published verification keys over HTTPS.

    Fetching keys from the same host that issued a receipt only shows the receipt and the
    key agree. To detect a substituted key, pin the key id / public key you expect
    (``expected_key_id=``, or compare ``public_key_hex`` with a value obtained out of band)."""
    if not base_url.lower().startswith("https://"):
        raise ValueError("verification keys must be fetched over https")
    import httpx
    r = httpx.get(base_url.rstrip("/") + "/.well-known/quesen-keys.json", timeout=timeout)
    r.raise_for_status()
    return parse_key_set(r.json())


def _ed25519_ok(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except Exception:  # optional dependency absent: use the standard-library verifier
        from .reference import ed25519_verify
        return ed25519_verify(public_key, message, signature)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def _sig_bytes(value: Any) -> Optional[bytes]:
    if not isinstance(value, str):
        return None
    try:
        b = bytes.fromhex(value)
    except ValueError:
        return None
    return b if len(b) == 64 else None


def _parse_time(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    if isinstance(value, str):
        try:
            return calendar.timegm(time.strptime(value.strip().replace("+00:00", "Z"), "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            return None
    return None


class _Keys:
    """Resolves a receipt's key id to a public key. Never guesses."""

    def __init__(self, public_key_hex: Optional[str], keys: Any, expected_key_id: Optional[str]):
        self.single = None
        self.table: Dict[str, Dict[str, Any]] = {}
        self.expected = expected_key_id
        self.error: Optional[str] = None
        if public_key_hex is not None:
            self.single = _hex32(public_key_hex)
            if self.single is None:
                self.error = "public_key_hex must be 64 hex characters"
        if keys is not None:
            try:
                self.table = {k["key_id"]: k for k in parse_key_set(keys)}
            except ValueError as e:
                self.error = f"invalid key set: {e}"

    @property
    def available(self) -> bool:
        return self.single is not None or bool(self.table)

    def resolve(self, kid: Optional[str]):
        """-> (public_key_bytes | None, status, problem | None)"""
        if self.expected is not None and kid != self.expected:
            return None, "unknown", f"receipt key id {kid!r} is not the expected key id {self.expected!r}"
        if self.table:
            if not kid:
                return None, "unknown", "receipt names no key id; cannot select a key from the key set"
            entry = self.table.get(kid)
            if entry is None:
                return None, "unknown", f"unknown key id {kid!r}: not in the supplied key set"
            pk = bytes.fromhex(entry["public_key_hex"])
            if self.single is not None and self.single != pk:
                return None, "unknown", f"key set entry {kid!r} does not match the supplied public_key_hex"
            return pk, entry["status"], None
        return self.single, "supplied", None


# --------------------------------------------------------------------------- #
# verification
# --------------------------------------------------------------------------- #

def verify_receipt(
    receipt: Any,
    *,
    public_key_hex: Optional[str] = None,
    keys: Any = None,
    expected_key_id: Optional[str] = None,
    require_signature: bool = False,
    require_version: Optional[int] = None,
    recompute_request: Any = None,
    registry: Optional[Dict[str, Any]] = None,
    now_ts: Optional[int] = None,
) -> ReceiptVerification:
    """Independently verify a Quesen decision receipt.

    receipt            a ``TscDecision``, a raw response dict, or an object with
                       ``.raw`` / ``.to_dict()``.
    public_key_hex     a single Ed25519 public key you trust (64 hex chars).
    keys               a published key set (``{"keys": [...]}`` or a list); the receipt's
                       key id selects the key. An id that is not in the set is a failure.
    expected_key_id    require the receipt to name exactly this key id.
    require_signature  fail unless a signature is present AND verified. Without this an
                       unsigned receipt returns ``ok=True, authenticated=False``; with it a
                       receipt whose signature was stripped is rejected.
    require_version    require at least this receipt version (use 2 to refuse a receipt whose
                       v2 envelope was removed, leaving only the narrower v1 signature).
    recompute_request  the original request (``TscContext`` or dict). Enables the
                       ``input_integrity`` and ``decision_reproducible`` checks.
    registry, now_ts   attester registry and evaluation time for the recompute. Only
                       needed when the request carries an attestation token; ``now_ts``
                       defaults to the receipt's ``issued_at``.

    Nothing here contacts the network.
    """
    d = _as_dict(receipt)
    failures: List[str] = []
    notes: List[str] = []

    # ---- 1. structure ----
    decision, snap = d.get("decision"), d.get("input_snapshot_hash")
    envelope, v1_sig = d.get("envelope"), d.get("signature")
    has_v2 = envelope is not None
    has_v1 = bool(v1_sig)
    signed = has_v1 or has_v2
    version = 2 if has_v2 else (1 if has_v1 else None)
    structural = True
    if not isinstance(decision, str) or not decision:
        structural = False
        failures.append("no decision field on receipt")
    if not isinstance(snap, str) or not snap:
        structural = False
        failures.append("receipt carries no input_snapshot_hash; it cannot be pinned to a request")
    if has_v2 and not (isinstance(envelope, Mapping) and isinstance(envelope.get("payload_b64"), str)
                       and isinstance(envelope.get("signature"), str)):
        structural = False
        failures.append("envelope is malformed")

    keyring = _Keys(public_key_hex, keys, expected_key_id)
    if keyring.error:
        failures.append(keyring.error)

    signature_valid: Optional[bool] = None
    kid: Optional[str] = None
    key_status: Optional[str] = None
    payload: Optional[Dict[str, Any]] = None
    provenance = "unsigned_claim" if (d.get("ruleset") or d.get("commit_sha")) else "absent"

    def check_sig(label: str, key_id: Optional[str], message: bytes, sig_hex: Any, alg: Any) -> bool:
        nonlocal key_status
        if alg not in (None, _ALG):
            failures.append(f"{label}: unsupported signature algorithm {alg!r}")
            return False
        sig = _sig_bytes(sig_hex)
        if sig is None:
            failures.append(f"{label}: signature is not 64 bytes of hex")
            return False
        pk, status, problem = keyring.resolve(key_id)
        key_status = status
        if problem or pk is None:
            failures.append(f"{label}: {problem or 'no key available'}")
            return False
        if not _ed25519_ok(pk, message, sig):
            failures.append(f"{label}: signature INVALID; receipt is not authentic")
            return False
        return True

    # ---- 2. signature ----
    if signed and structural and not keyring.error:
        if not keyring.available:
            notes.append("signature present but no key supplied; NOT cryptographically authenticated")
        else:
            results = []
            if has_v2:
                kid = envelope.get("key_id")
                try:
                    p64 = envelope["payload_b64"]
                    if not p64 or not _B64URL.match(p64):
                        raise ValueError("not base64url")
                    payload_bytes = base64.urlsafe_b64decode(p64 + "=" * (-len(p64) % 4))
                except (binascii.Error, ValueError):
                    payload_bytes = None
                    failures.append("v2 envelope: payload_b64 is not valid base64url")
                    results.append(False)
                if payload_bytes is not None:
                    if envelope.get("version") != 2:
                        failures.append(f"v2 envelope: unsupported version {envelope.get('version')!r}")
                        results.append(False)
                    else:
                        ok2 = check_sig("v2 envelope", kid, payload_bytes, envelope.get("signature"), envelope.get("alg"))
                        if ok2:
                            # The bytes are authentic. Now the visible receipt must say the same thing.
                            try:
                                payload = json.loads(payload_bytes.decode("utf-8"))
                            except ValueError:
                                payload = None
                            if not isinstance(payload, dict):
                                failures.append("v2 envelope: signed payload is not a JSON object")
                                ok2 = False
                            else:
                                if payload.get("receipt_version") != 2 or payload.get("key_id") != kid \
                                        or payload.get("signature_alg") != _ALG:
                                    failures.append("v2 envelope: header does not match the signed payload")
                                    ok2 = False
                                diff = sorted(f for f in ENVELOPE_FIELDS
                                              if (f in payload or f in d) and payload.get(f) != d.get(f))
                                if diff:
                                    failures.append("v2 envelope: receipt fields differ from the signed payload: "
                                                    + ", ".join(diff))
                                    ok2 = False
                                if "decision" not in payload or "input_snapshot_hash" not in payload:
                                    failures.append("v2 envelope: signed payload lacks decision/input_snapshot_hash")
                                    ok2 = False
                                if ok2 and key_status == "retired":
                                    issued = _parse_time(payload.get("issued_at"))
                                    retired = _parse_time((keyring.table.get(kid) or {}).get("retired_at"))
                                    if issued is None or retired is None:
                                        failures.append("v2 envelope: signed by a retired key and the issue/retirement "
                                                        "time cannot be compared")
                                        ok2 = False
                                    elif issued > retired:
                                        failures.append("v2 envelope: issued after its signing key was retired")
                                        ok2 = False
                        results.append(ok2)
            if has_v1:
                v1_kid = d.get("key_id")
                if has_v2 and v1_kid != kid:
                    failures.append("v1 signature and v2 envelope name different key ids")
                    results.append(False)
                else:
                    kid = v1_kid if kid is None else kid
                    results.append(check_sig("v1 signature", v1_kid, canonical_receipt_bytes(d), v1_sig,
                                             d.get("signature_alg")))
            signature_valid = bool(results) and all(results)
            if signature_valid:
                if has_v2:
                    provenance = "signed" if (payload or {}).get("ruleset") else "unsigned_claim"
                    notes.append(f"v2 signature valid (Ed25519, key {kid}); all signed fields match the receipt")
                else:
                    notes.append(f"v1 signature valid (Ed25519, key {kid}); covers decision, input hash, "
                                 "commit and reasons only")
                if key_status == "retired":
                    notes.append("signing key is RETIRED: acceptable for historical receipts only")
    elif not signed and structural:
        notes.append("unsigned receipt; NOT cryptographically authenticated")

    if require_signature and signature_valid is not True:
        failures.append("a verified signature is required: " + (
            "the receipt is unsigned" if not signed else
            "no verification key was supplied" if not keyring.available else "the signature did not verify"))

    if require_version is not None and (version or 0) < require_version:
        failures.append(f"receipt version {require_version} is required; this receipt is "
                        + (f"version {version}" if version else "unsigned"))

    # ---- 3/4. input integrity + reproducibility ----
    input_integrity: Optional[bool] = None
    reproducible: Optional[bool] = None
    if recompute_request is not None:
        from .reference import evaluate  # local import keeps the import graph light

        ctx = recompute_request.to_dict() if hasattr(recompute_request, "to_dict") else recompute_request
        when = now_ts if now_ts is not None else _parse_time(d.get("issued_at"))
        ok, ref = evaluate(ctx, registry=registry, now_ts=when)
        if not ok:
            input_integrity = reproducible = False
            failures.append("recompute FAILED: the reference evaluator rejected the request "
                            f"({ref.get('error', {}).get('code', 'unknown')})")
        else:
            input_integrity = ref["input_snapshot_hash"] == snap
            if not input_integrity:
                failures.append("input integrity FAILED: input_snapshot_hash is not the hash of the supplied request")
            got_codes = [r.get("code") if isinstance(r, Mapping) else r for r in (d.get("reasons") or [])]
            diff = []
            if ref["decision"] != decision:
                diff.append(f"decision (local {ref['decision']})")
            if ref["reason_codes"] != got_codes:
                diff.append(f"reasons (local {ref['reason_codes']})")
            for f in ("risk_score", "confidence", "tags", "trust_assessment"):
                if f in d and d[f] != ref[f]:
                    diff.append(f)
            if d.get("ruleset") and ref["ruleset"].get("hash") and d["ruleset"] != ref["ruleset"]:
                diff.append("ruleset (receipt names a ruleset this SDK's reference does not implement)")
            reproducible = input_integrity and not diff
            if diff:
                failures.append("recompute MISMATCH: not reproducible from the public reference: " + "; ".join(diff))
            elif reproducible:
                notes.append("decision independently recomputed offline (decision, reasons, input hash"
                             + (", scores, trust assessment" if "trust_assessment" in d else "") + " match)")

    ok_all = structural and not failures
    if structural and not failures and not notes:
        notes.append("structurally sound")
    return ReceiptVerification(
        ok=ok_all, signed=signed, signature_valid=signature_valid,
        reason="; ".join(failures + notes), recomputed=reproducible,
        structural_valid=structural, signature_authentic=signature_valid,
        input_integrity=input_integrity, decision_reproducible=reproducible,
        policy_provenance=provenance, receipt_version=version, key_id=kid if signed else None,
        key_status=key_status, failures=tuple(failures),
    )


# Backwards-compatible alias used by older code paths.
def _verify_integrity(receipt: Any, *, public_key_hex: Optional[str] = None) -> ReceiptVerification:
    return verify_receipt(receipt, public_key_hex=public_key_hex)


