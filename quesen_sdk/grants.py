"""Execution grants: request, consume, and an executor-side guard.

A decision is advice. A grant is a signed, single-use permission for one exact action and
one executor, issued by the engine only when its own decision is PASS. The executor must
consume it before acting and must not act on anything but a successful consumption.

    agent     grant = request_grant(agent_client, context, action, audience)
    executor  run_with_grant(executor_client, grant, action, fn, *args)

Every failure raises. Nothing here returns a falsy value that could be mistaken for
permission: a timeout, a transport error and a refusal all stop the action.
"""

from __future__ import annotations

import base64
import functools
import hashlib
import json
from typing import Any, Callable, Dict, List, Mapping, Optional

from .errors import QuesenError

# Refusal codes documented in docs/execution-grants.md.
ISSUE_CODES = frozenset({
    "grant_refused", "binding_mismatch", "binding_incomplete", "audience_required",
    "ttl_invalid", "grants_unavailable",
})
CONSUME_CODES = frozenset({
    "grant_already_consumed", "grant_expired", "grant_not_yet_valid", "grant_revoked",
    "grant_unknown", "audience_mismatch", "action_mismatch", "grant_signature_invalid",
    "grant_malformed", "assurance_insufficient",
})
SANDBOX_ASSURANCE = "sandbox_self_attested"


class GrantError(QuesenError):
    """A grant was not issued or not consumed. The action must not run."""

    def __init__(self, message: str, *, code: str = "grant_error",
                 status_code: Optional[int] = None, payload: Optional[Any] = None) -> None:
        super().__init__(message, status_code=status_code, payload=payload)
        self.code = code


class GrantRefused(GrantError):
    """The engine's decision was not PASS. `decision` carries the signed decision."""

    def __init__(self, message: str, *, decision: Optional[Mapping[str, Any]] = None,
                 status_code: Optional[int] = 403, payload: Optional[Any] = None) -> None:
        super().__init__(message, code="grant_refused", status_code=status_code, payload=payload)
        self.decision = dict(decision) if decision else None


class GrantNotConsumed(GrantError):
    """Consumption failed or could not be confirmed. The action must not run."""


def audience_for(api_key: str) -> str:
    """The audience value naming an executor account: SHA-256 hex of its API key."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def _code(payload: Any) -> str:
    if isinstance(payload, Mapping):
        for holder in (payload.get("error"), payload.get("detail"), payload):
            if isinstance(holder, Mapping):
                inner = holder.get("error") if isinstance(holder.get("error"), Mapping) else holder
                if isinstance(inner.get("code"), str):
                    return inner["code"]
    return "grant_error"


def _decision(payload: Any) -> Optional[Mapping[str, Any]]:
    if isinstance(payload, Mapping):
        for holder in (payload, payload.get("detail"), payload.get("error")):
            if isinstance(holder, Mapping) and isinstance(holder.get("decision"), Mapping):
                return holder["decision"]
    return None


def _as_dict(context: Any) -> Dict[str, Any]:
    if hasattr(context, "to_dict"):
        return dict(context.to_dict())
    return dict(context)


def _issue_body(context: Any, action: Mapping[str, Any], audience: str,
                ttl_seconds: Optional[int]) -> Dict[str, Any]:
    body: Dict[str, Any] = {"context": _as_dict(context), "action": dict(action), "audience": audience}
    if ttl_seconds is not None:
        body["ttl_seconds"] = int(ttl_seconds)
    return body


def _issue_error(exc: QuesenError) -> GrantError:
    code = _code(exc.payload)
    if code == "grant_refused":
        return GrantRefused(f"grant refused: {exc}", decision=_decision(exc.payload),
                            status_code=exc.status_code, payload=exc.payload)
    return GrantError(f"grant not issued ({code}): {exc}", code=code,
                      status_code=exc.status_code, payload=exc.payload)


def _checked_issue(data: Any) -> Dict[str, Any]:
    if not (isinstance(data, Mapping) and data.get("granted") is True
            and isinstance(data.get("grant"), Mapping)):
        raise GrantError("grant response did not carry a grant", payload=data)
    return dict(data)


def _checked_consume(data: Any) -> Dict[str, Any]:
    if not (isinstance(data, Mapping) and data.get("consumed") is True):
        raise GrantNotConsumed("consume response did not confirm consumption", payload=data)
    return dict(data)


def _consume_error(exc: Exception) -> GrantNotConsumed:
    payload = getattr(exc, "payload", None)
    code = _code(payload) if payload is not None else type(exc).__name__
    return GrantNotConsumed(f"grant not consumed ({code}): {exc}", code=code,
                            status_code=getattr(exc, "status_code", None), payload=payload)


def _check_assurance(grant: Mapping[str, Any], allow_sandbox_self_attested: bool) -> None:
    """Refuse, before any network call, a grant that rests on sandbox self-attestation.

    Such a grant is evaluation evidence, not independent authority. The label is inside the
    signed payload, so removing it invalidates the signature at consume. An executor that is
    itself an evaluation fixture passes `allow_sandbox_self_attested=True`.
    """
    if allow_sandbox_self_attested:
        return
    try:
        assurance = grant_payload(grant).get("assurance")
    except Exception as exc:  # noqa: BLE001 - an unreadable grant is not permission
        raise GrantNotConsumed("grant payload is not readable", code="grant_malformed") from exc
    if assurance == SANDBOX_ASSURANCE:
        raise GrantNotConsumed(
            "grant rests on sandbox self-attestation; refused (pass "
            "allow_sandbox_self_attested=True only in an evaluation executor)",
            code="assurance_insufficient")


def request_grant(client: Any, context: Any, action: Mapping[str, Any], audience: str,
                  *, ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
    """Agent side. Returns the issue response (`grant`, `grant_id`, `expires_at`, ...).

    Raises :class:`GrantRefused` when the decision is not PASS and :class:`GrantError` for
    every other refusal. `client` is a :class:`~quesen_sdk.QuesenClient`.
    """
    try:
        data = client._request("POST", "/tsc/grants",
                               json_body=_issue_body(context, action, audience, ttl_seconds))
    except GrantError:
        raise
    except QuesenError as exc:
        raise _issue_error(exc) from exc
    return _checked_issue(data)


def consume_grant(client: Any, grant: Mapping[str, Any], action: Mapping[str, Any],
                  *, allow_sandbox_self_attested: bool = False) -> Dict[str, Any]:
    """Executor side. Returns the consumption receipt, or raises :class:`GrantNotConsumed`.

    Any failure, including a timeout or a network error, raises: fail closed.
    A grant labelled `sandbox_self_attested` is refused unless explicitly allowed.
    """
    _check_assurance(grant, allow_sandbox_self_attested)
    try:
        data = client._request("POST", "/tsc/grants/consume",
                               json_body={"grant": dict(grant), "action": dict(action)})
    except Exception as exc:  # noqa: BLE001 - every failure means "do not run"
        raise _consume_error(exc) from exc
    return _checked_consume(data)


async def request_grant_async(client: Any, context: Any, action: Mapping[str, Any], audience: str,
                              *, ttl_seconds: Optional[int] = None) -> Dict[str, Any]:
    try:
        data = await client._request("POST", "/tsc/grants",
                                     json_body=_issue_body(context, action, audience, ttl_seconds))
    except GrantError:
        raise
    except QuesenError as exc:
        raise _issue_error(exc) from exc
    return _checked_issue(data)


async def consume_grant_async(client: Any, grant: Mapping[str, Any],
                              action: Mapping[str, Any],
                              *, allow_sandbox_self_attested: bool = False) -> Dict[str, Any]:
    _check_assurance(grant, allow_sandbox_self_attested)
    try:
        data = await client._request("POST", "/tsc/grants/consume",
                                     json_body={"grant": dict(grant), "action": dict(action)})
    except Exception as exc:  # noqa: BLE001
        raise _consume_error(exc) from exc
    return _checked_consume(data)


def run_with_grant(client: Any, grant: Mapping[str, Any], action: Mapping[str, Any],
                   fn: Callable[..., Any], *args: Any,
                   allow_sandbox_self_attested: bool = False, **kwargs: Any) -> Any:
    """Consume the grant, then run `fn`. `fn` is never called unless consumption succeeded."""
    consume_grant(client, grant, action, allow_sandbox_self_attested=allow_sandbox_self_attested)
    return fn(*args, **kwargs)


def grant_required(client: Any, action_of: Callable[..., Mapping[str, Any]],
                   *, allow_sandbox_self_attested: bool = False) -> Callable:
    """Decorator for an executor function. The wrapped function takes a keyword-only
    `grant=`; `action_of(*args, **kwargs)` builds the action from the call's own arguments,
    so the grant is checked against what is actually about to run.

        @grant_required(executor_client, lambda url, page: {
            "subject": "agent-7", "action": "catalog.read", "target": url,
            "parameters": {"page": page}})
        def read_catalog(url, page): ...

        read_catalog(url, 1, grant=grant)
    """
    def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
        @functools.wraps(fn)
        def wrapper(*args: Any, grant: Optional[Mapping[str, Any]] = None, **kwargs: Any) -> Any:
            if not grant:
                raise GrantNotConsumed("no grant supplied", code="grant_missing")
            consume_grant(client, grant, action_of(*args, **kwargs),
                          allow_sandbox_self_attested=allow_sandbox_self_attested)
            return fn(*args, **kwargs)
        return wrapper
    return decorate


def grant_payload(grant: Mapping[str, Any]) -> Dict[str, Any]:
    """Decode the signed payload of a grant envelope. Does not verify anything."""
    b64 = grant["payload_b64"]
    return json.loads(base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)))


def verify_grant_signature(grant: Mapping[str, Any], key_set: Any) -> bool:
    """Offline check of a grant envelope against `GET /tsc/grants/keys`.

    True means the grant was issued by a published grant key. It does NOT mean the grant is
    unused, unexpired or unrevoked. An executor must still consume it before acting.
    """
    from .receipt import _ed25519_ok, _hex32, _sig_bytes

    keys: List[Mapping[str, Any]] = list(key_set.get("keys", [])) if isinstance(key_set, Mapping) else list(key_set)
    try:
        if grant.get("alg") != "ed25519":
            return False
        b64 = grant["payload_b64"]
        raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
        sig = _sig_bytes(grant.get("signature"))
        if sig is None:
            return False
        for key in keys:
            if key.get("key_id") != grant.get("key_id") or key.get("use") != "execution-grant":
                continue
            if key.get("status") not in (None, "active", "retired"):
                continue
            pub = _hex32(key.get("public_key_hex"))
            if pub is not None and _ed25519_ok(pub, raw, sig):
                return json.loads(raw).get("grant_type") == "execution-grant"
    except Exception:  # noqa: BLE001 - malformed input is "not verified"
        return False
    return False
