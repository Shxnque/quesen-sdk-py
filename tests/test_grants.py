"""Execution-grant helpers: typed refusals, fail-closed consumption, the executor guard.

Unit tests use a mock transport and run in the standalone SDK repository. The engine-backed
tests run only where the `quesen` engine package is importable.
"""
import hashlib
import importlib
import json
import os

import httpx
import pytest

from quesen_sdk import QuesenClient
from quesen_sdk.grants import (
    CONSUME_CODES, GrantError, GrantNotConsumed, GrantRefused, audience_for, consume_grant,
    grant_payload, grant_required, request_grant, run_with_grant, verify_grant_signature,
)

TARGET = "https://api.partner.example/catalog"
CTX = {"tsc_version": "2.0", "subject": {"kind": "agent", "id": "agent-7"},
       "action": {"kind": "http_request", "operation": "catalog.read"},
       "target": {"kind": "endpoint", "identifier": TARGET},
       "provenance": {"source": "adapter_derived"}}
ACTION = {"subject": "agent-7", "action": "catalog.read", "target": TARGET, "parameters": {"page": 1}}
GRANT = {"version": 1, "alg": "ed25519", "key_id": "grant-ed25519-1", "payload_b64": "e30", "signature": "00" * 64}


def mock_client(handler) -> QuesenClient:
    return QuesenClient(base_url="http://quesen.test", api_key="sk_x", retries=0,
                        transport=httpx.MockTransport(handler))


def err(status, code, **extra):
    return httpx.Response(status, json={"error": {"code": code, "message": code, "pointer": ""}, **extra})


def test_audience_is_the_sha256_of_the_executor_key():
    assert audience_for("sk_executor") == hashlib.sha256(b"sk_executor").hexdigest()


def test_request_grant_returns_the_issue_response():
    c = mock_client(lambda r: httpx.Response(200, json={"granted": True, "grant_id": "grt_1", "grant": GRANT}))
    assert request_grant(c, CTX, ACTION, "a" * 64)["grant"] == GRANT


def test_a_non_pass_decision_raises_grant_refused_with_the_signed_decision():
    c = mock_client(lambda r: err(403, "grant_refused", granted=False, decision={"decision": "REVIEW"}))
    with pytest.raises(GrantRefused) as e:
        request_grant(c, CTX, ACTION, "a" * 64)
    assert e.value.code == "grant_refused" and e.value.decision == {"decision": "REVIEW"}


@pytest.mark.parametrize("status,code", [(403, "binding_mismatch"), (422, "binding_incomplete"),
                                         (422, "audience_required"), (422, "ttl_invalid"),
                                         (503, "grants_unavailable")])
def test_issue_refusals_carry_their_code(status, code):
    c = mock_client(lambda r: err(status, code))
    with pytest.raises(GrantError) as e:
        request_grant(c, CTX, ACTION, "a" * 64)
    assert e.value.code == code and not isinstance(e.value, GrantRefused)


def test_a_200_without_a_grant_is_not_a_grant():
    c = mock_client(lambda r: httpx.Response(200, json={"granted": False}))
    with pytest.raises(GrantError):
        request_grant(c, CTX, ACTION, "a" * 64)


@pytest.mark.parametrize("code", sorted(CONSUME_CODES))
def test_every_consume_refusal_raises_and_names_its_code(code):
    status = 409 if code == "grant_already_consumed" else 422 if code == "grant_malformed" else 403
    c = mock_client(lambda r: err(status, code))
    with pytest.raises(GrantNotConsumed) as e:
        consume_grant(c, GRANT, ACTION)
    assert e.value.code == code


def boom(_request):
    raise httpx.ConnectError("network down")


@pytest.mark.parametrize("handler", [
    boom,
    lambda r: httpx.Response(500, json={"error": "x"}),
    lambda r: httpx.Response(200, json={"consumed": False}),
    lambda r: httpx.Response(200, json={}),
], ids=["network", "server_error", "consumed_false", "empty_200"])
def test_the_guard_never_runs_the_action_unless_consumption_is_confirmed(handler):
    ran = []
    with pytest.raises(GrantNotConsumed):
        run_with_grant(mock_client(handler), GRANT, ACTION, lambda: ran.append(1))
    assert ran == []


def test_the_guard_runs_the_action_once_after_a_confirmed_consumption():
    seen = []

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json={"consumed": True, "grant_id": "grt_1"})

    assert run_with_grant(mock_client(handler), GRANT, ACTION, lambda x: x * 2, 21) == 42
    assert seen == [{"grant": GRANT, "action": ACTION}]


def test_the_decorator_builds_the_action_from_the_call_and_requires_a_grant():
    sent = []

    def handler(request):
        sent.append(json.loads(request.content)["action"])
        return httpx.Response(200, json={"consumed": True})

    @grant_required(mock_client(handler), lambda url, page: {**ACTION, "target": url, "parameters": {"page": page}})
    def read_catalog(url, page):
        return (url, page)

    with pytest.raises(GrantNotConsumed) as e:
        read_catalog(TARGET, 1)
    assert e.value.code == "grant_missing" and sent == []
    assert read_catalog(TARGET, 2, grant=GRANT) == (TARGET, 2)
    assert sent == [{**ACTION, "parameters": {"page": 2}}]


def test_a_forged_envelope_does_not_verify():
    assert verify_grant_signature(GRANT, {"keys": [{"key_id": "grant-ed25519-1", "use": "execution-grant",
                                                    "public_key_hex": "11" * 32, "status": "active"}]}) is False
    assert verify_grant_signature({}, []) is False


# ------------------------------------------------------------------ engine-backed

ENV = {"QUESEN_TSC_V2_ENABLED": "true", "QUESEN_EXECUTION_GRANTS_ENABLED": "true",
       "QUESEN_TSC_SIGNING_KEY": "33" * 32, "QUESEN_ADMIN_KEY": "sk_admin",
       "QUESEN_API_KEYS": json.dumps({k: {"owner": k, "rate_limit_per_min": 100000}
                                      for k in ("sk_agent", "sk_executor", "sk_other")})}


@pytest.fixture()
def engine(tmp_path):
    try:
        from quesen import config as cfg, keys as keys_mod, telegram as tg_mod, api as api_module
        from quesen.asp import receipt_signing as rs
        from quesen.tsc import attestation, grants, signing
        from fastapi.testclient import TestClient
    except ImportError:
        pytest.skip("engine package 'quesen' not available in standalone SDK repo")
    saved = {k: v for k, v in os.environ.items() if k.startswith("QUESEN_")}

    def reload():
        for mod in (cfg, keys_mod, tg_mod):
            importlib.reload(mod)
        signing._load.cache_clear(); rs._load.cache_clear(); attestation.reload_registry()
        grants._load.cache_clear()
        importlib.reload(api_module)
        return api_module

    for k in saved:
        del os.environ[k]
    os.environ.update(ENV, QUESEN_STATE_DB_PATH=str(tmp_path / "state.db"))
    app = reload().app

    def client(key):
        c = QuesenClient(base_url="http://testserver", api_key=key, retries=0)
        c._client = TestClient(app)
        return c

    yield client
    for k in [k for k in os.environ if k.startswith("QUESEN_")]:
        del os.environ[k]
    os.environ.update(saved)
    reload()


def test_engine_grant_is_issued_verified_consumed_once_and_bound(engine):
    agent, executor, other = engine("sk_agent"), engine("sk_executor"), engine("sk_other")
    issued = request_grant(agent, CTX, ACTION, audience_for("sk_executor"))
    grant = issued["grant"]
    keys = agent._request("GET", "/tsc/grants/keys")
    assert verify_grant_signature(grant, keys) is True
    assert grant_payload(grant)["decision"] == "PASS"
    tampered = {**grant, "signature": "00" * 64}
    assert verify_grant_signature(tampered, keys) is False

    with pytest.raises(GrantNotConsumed) as e:                       # another account
        consume_grant(other, grant, ACTION)
    assert e.value.code == "audience_mismatch"
    with pytest.raises(GrantNotConsumed) as e:                       # a different action
        consume_grant(executor, grant, {**ACTION, "parameters": {"page": 2}})
    assert e.value.code == "action_mismatch"

    ran = []
    run_with_grant(executor, grant, ACTION, lambda: ran.append("ran"))
    assert ran == ["ran"]
    with pytest.raises(GrantNotConsumed) as e:                       # single use
        run_with_grant(executor, grant, ACTION, lambda: ran.append("again"))
    assert e.value.code == "grant_already_consumed" and ran == ["ran"]


def test_engine_refuses_a_grant_for_a_sensitive_unattested_action(engine):
    ctx = {"tsc_version": "2.0", "subject": {"kind": "agent", "id": "agent-7"},
           "action": {"kind": "payment", "operation": "pay"},
           "target": {"kind": "endpoint", "identifier": "https://pay.example/x"},
           "permissions": {"granted": ["payments:send"]},
           "provenance": {"source": "client_asserted", "attestation": {"method": "signed", "verified": True}}}
    action = {"subject": "agent-7", "action": "pay", "target": "https://pay.example/x"}
    with pytest.raises(GrantRefused) as e:
        request_grant(engine("sk_agent"), ctx, action, audience_for("sk_executor"))
    assert e.value.decision and e.value.decision["decision"] != "PASS"


# ------------------------------------------------------------------ shared vector (also run by the JS SDK)

import quesen_sdk  # noqa: E402

VECTOR = json.load(open(os.path.join(os.path.dirname(quesen_sdk.__file__), "data", "execution_grant.json"),
                        encoding="utf-8"))


def test_shared_vector_grant_verifies_and_binds_the_action():
    from quesen_sdk.execution import action_hash
    assert verify_grant_signature(VECTOR["grant"], VECTOR["key_set"]) is True
    payload = grant_payload(VECTOR["grant"])
    assert payload["decision"] == "PASS" and payload["max_uses"] == 1
    assert payload["audience"] == VECTOR["audience"] == audience_for(VECTOR["executor_api_key"])
    assert payload["action_hash"] == VECTOR["action_hash"] == action_hash(VECTOR["action"])


def test_shared_vector_rejects_tampering_and_a_key_of_another_use():
    assert verify_grant_signature(VECTOR["tampered_signature"], VECTOR["key_set"]) is False
    assert verify_grant_signature(VECTOR["grant"], VECTOR["wrong_use_key_set"]) is False
    assert verify_grant_signature(VECTOR["consumption_envelope"], VECTOR["key_set"]) is False


# ------------------------------------------------------------------ sandbox self-attested grants

def _labelled(assurance=None):
    import base64 as _b, json as _j
    p = {"grant_type": "execution-grant"}
    if assurance:
        p["assurance"] = assurance
    return dict(GRANT, payload_b64=_b.urlsafe_b64encode(_j.dumps(p).encode()).rstrip(b"=").decode())


class _Recorder:
    def __init__(self):
        self.calls = 0

    def _request(self, *a, **k):
        self.calls += 1
        return {"consumed": True}


def test_a_sandbox_self_attested_grant_is_refused_before_any_network_call():
    from quesen_sdk.grants import GrantNotConsumed, consume_grant, run_with_grant
    client, ran = _Recorder(), []
    with pytest.raises(GrantNotConsumed) as e:
        run_with_grant(client, _labelled("sandbox_self_attested"), {"a": 1}, lambda: ran.append(1))
    assert e.value.code == "assurance_insufficient" and client.calls == 0 and ran == []
    with pytest.raises(GrantNotConsumed):
        consume_grant(client, dict(GRANT, payload_b64="!!"), {"a": 1})
    assert client.calls == 0


def test_an_evaluation_executor_can_opt_in_and_unlabelled_grants_are_unaffected():
    from quesen_sdk.grants import consume_grant
    client = _Recorder()
    assert consume_grant(client, _labelled("sandbox_self_attested"), {"a": 1},
                         allow_sandbox_self_attested=True)["consumed"] is True
    assert consume_grant(client, _labelled(), {"a": 1})["consumed"] is True
    assert client.calls == 2
