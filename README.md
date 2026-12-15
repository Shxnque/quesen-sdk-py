# Quesen Python SDK

> Official typed Python client for [Quesen](https://senueren.co.za/quesen) — deterministic **AI agent authorization & governance** infrastructure: a portable decision + authority + evidence layer (runtime authorization for agent tool calls, MCP tool authorization and agent payment authorization) returning PASS/REVIEW/BLOCK/SKIP with machine reason codes and replayable audit receipts.

**Status:** v0.4.1 · tracks Quesen engine v1.10.0 (+ TSC v2 agent firewall) · backward compatible with v1.0.0+ deployments.
**Developer portal:** [`senueren.co.za/quesen`](https://senueren.co.za/quesen) — canonical docs, API reference, and integration guides. This SDK is a thin HTTP client; the hosted engine is served at `https://api.senueren.co.za`.

---

## Install

```bash
pip install quesen-sdk
```

Python 3.9+, single runtime dependency (`httpx`).

---

## Verifying the package

Releases are built by [`.github/workflows/release.yml`](.github/workflows/release.yml) on GitHub
Actions. The workflow records Sigstore-signed build provenance for the wheel and the sdist, and
publishes through PyPI Trusted Publishing, so no upload token exists to steal. Provenance binds
each file's SHA-256 to this repository, the workflow file and the commit it was built from.

Check a file you downloaded (needs the [GitHub CLI](https://cli.github.com)):

```bash
pip download quesen-sdk --no-deps -d ./dl
gh attestation verify ./dl/quesen_sdk-*.whl --repo Shxnque/quesen-sdk-py
```

A file with no attestation fails that command. Version 0.8.0 and earlier were uploaded by hand
and carry none; the release notes of each later version say whether it was built by the workflow.

---

## 30-second agent firewall (copy-paste, no signup)

The fastest path from install to a real deterministic decision. `QuesenFirewall.sandbox()`
self-serves a **free** sandbox key for you (no signup, no card), so this runs as-is:

```python
from quesen_sdk import QuesenFirewall, TscBlocked

# Zero-config: mints a free sandbox key against the hosted engine.
fw = QuesenFirewall.sandbox("https://api.senueren.co.za")

# Your agent is about to exfiltrate a secret to an untrusted host. Ask Quesen first.
try:
    fw.require_pass(
        agent="my-agent",
        action="send_data",
        target="https://paste.evil.example",
        data_class="secret",
    )
    send_the_data()            # only runs on an explicit PASS
except TscBlocked as e:
    print(e.decision.decision)      # 'BLOCK'
    print(e.decision.reason_codes)  # ['EGRESS_SECRET_UNTRUSTED']
    print(e.decision.tags)          # ['exfiltration']
    print(e.decision.commit_sha)    # 40-char audit-receipt ruleset pin
```

A safe action returns PASS instead:

```python
d = fw.check(agent="my-agent", action="tool_call", capability_class="read")
print(d.decision)          # 'PASS'
```

> **Getting a key manually.** `QuesenFirewall.sandbox(...)` and
> `QuesenClient.create_sandbox_key()` both call `POST /sandbox/keys` for a free,
> rate-limited sandbox key. For production volume, pass your own
> `api_key="sk_live_..."`. The hosted engine **requires** a key — there is no
> open mode — but the sandbox key above is issued instantly with no signup.

---

## Lower-level client (scam/A2A risk `/validate`)

```python
from quesen_sdk import QuesenClient

client = QuesenClient(base_url="https://api.senueren.co.za")
client.create_sandbox_key()   # free key, now authenticated

result = client.validate(
    domain_age_days=1,
    engagement_ratio=0.95,
    scam_keyword_count=4,
)

print(result.decision)              # 'SKIP'
print(result.risk_score)            # 1.0
print(result.request_id)            # UUID — pass to client.report() later
print(result.input_snapshot_hash)   # 64-char SHA-256 hex — self-contained replay primitive (v1.10+)
print(result.commit_sha)            # 40-char git SHA of the engine ruleset that produced the verdict (v1.10+)
```

---

## Agent Firewall (TSC v2) — one call before any high-risk action

TSC v2 turns Quesen into a deterministic **agent firewall**: describe what your
autonomous agent is *about to do* and get a `PASS` / `REVIEW` / `BLOCK` / `SKIP`
verdict plus a tamper-evident audit receipt — *before* the action crosses a trust
boundary. Secret/credential egress to an untrusted destination is deterministically
blocked; suspected prompt injection is sent to review; unauthorized privilege
grants are refused.

> Requires an engine running with `QUESEN_TSC_V2_ENABLED=true` (route `POST /tsc/validate`).

```python
from quesen_sdk import QuesenClient
from quesen_sdk.tsc import TscContext, TscBlocked

client = QuesenClient(base_url="https://api.senueren.co.za")
client.create_sandbox_key()   # free key (or pass api_key="sk_live_..." for production)

# Your agent is about to POST data somewhere. Ask Quesen first.
decision = client.validate_tsc(
    TscContext.data_egress(
        data_classes=["secret"],          # what's leaving
        to="https://paste.evil.example",  # where it's going
        destination_trust="unverified",
        framework="langchain",
    )
)

print(decision.decision)       # 'BLOCK'
print(decision.reason_codes)   # ['EGRESS_SECRET_UNTRUSTED']
print(decision.tags)           # ['exfiltration']
print(decision.commit_sha, decision.input_snapshot_hash)  # audit receipt

# Fail-closed gate: raise unless the engine explicitly returned PASS.
try:
    decision.require_pass()
    run_the_tool()             # only reached on PASS
except TscBlocked as e:
    log_and_stop(e.decision)   # BLOCK / REVIEW / SKIP never runs the tool
```

Scenario builders cover the common catastrophic actions:

| Builder | Agent is about to… |
|---|---|
| `TscContext.data_egress(...)` | send data OUT (exfiltration / PII / secret leakage) |
| `TscContext.tool_call(...)` | invoke a tool/capability (privilege + injection checks) |
| `TscContext.payment(...)` | move money / perform a financial action |

You can also pass a plain `dict` (or anything with `.to_dict()`) to
`client.validate_tsc(...)` for full control of the [Typed Security Context schema](https://github.com/Shxnque/quesen/tree/main/docs/security-context).

Runnable demos: [`examples/agent_firewall.py`](examples/agent_firewall.py) (pure SDK)
and [`examples/langchain_firewall.py`](examples/langchain_firewall.py) (LangChain tool wrapper).

Async is symmetric — `await AsyncQuesenClient(...).validate_tsc(ctx)`.

## Verifying a receipt (v0.9.0)

A receipt is checked along five separate dimensions. They are reported separately because
none implies another:

| Field | Question it answers | Needs |
| --- | --- | --- |
| `structural_valid` | Does the receipt carry a decision and an input hash at all? | nothing |
| `signature_authentic` | Did the holder of a key **you** trust produce these bytes? | a public key or key set |
| `input_integrity` | Is `input_snapshot_hash` the hash of the request you hold? | the original request |
| `decision_reproducible` | Does the public reference evaluator reach the same decision, reasons, scores and trust assessment? | the original request |
| `policy_provenance` | Is the ruleset named in the receipt covered by a verified signature (`signed`), merely stated (`unsigned_claim`), or missing (`absent`)? | — |

`authenticated` is `True` only when a signature actually verified. An unsigned receipt, or
a signed receipt checked without a key, is **not** cryptographically authenticated, and
`require()` refuses it.

```python
from quesen_sdk import fetch_key_set, verify_receipt

keys = fetch_key_set("https://api.senueren.co.za")      # /.well-known/quesen-keys.json, https only

v = verify_receipt(
    receipt,                         # TscDecision or the raw response dict
    keys=keys,
    expected_key_id="tsc-ed25519-prod-1",   # pin the key id you expect
    require_signature=True,          # a stripped signature is a failure, not "unsigned"
    require_version=2,               # refuse a receipt reduced to the narrower v1 signature
    recompute_request=request,       # optional: adds input_integrity + decision_reproducible
)
v.require()                          # raises unless everything checked passed AND a signature verified
```

Fetching keys from the host that issued the receipt only shows that the receipt and the
key agree. Pin `expected_key_id` (or compare `public_key_hex` with a value you obtained
another way) if you need to detect a substituted key.

Two receipt formats are verified:

- **v2** (`envelope`): the signature covers every security-relevant field plus `request_id`
  and `issued_at`. After the signature verifies, each top-level field is compared with the
  signed payload, so editing a visible field while leaving the envelope intact is detected.
- **v1** (`signature`): covers `decision`, `input_snapshot_hash`, `commit_sha`, `reasons`
  only. Kept for receipts issued before v2. Its preimage depends on the key order inside
  each `reasons` entry as received; verify the receipt as parsed, do not re-sort it first.

Signature checks use `cryptography` when installed (`pip install quesen-sdk[verify]`) and a
standard-library Ed25519 verifier otherwise; both paths run the same vectors in the tests.

From the command line (exit 0 only if a signature verified; 1 otherwise; 2 on usage errors):

```bash
quesen verify receipt.json --keys-url https://api.senueren.co.za --key-id tsc-ed25519-prod-1 \
    --require-version 2 --request request.json
quesen verify receipt.json --allow-unsigned   # exits 0 but still prints "authenticated": false
quesen conformance                            # runs the shared decision kit and receipt vectors offline
```

### Offline replay

```python
from quesen_sdk import replay

local = replay({
    "tsc_version": "2.0",
    "subject": {"kind": "agent"},
    "action": {"kind": "data_egress"},
    "provenance": {"source": "adapter_derived"},
    "data": {"classes": ["secret"], "egress": {"to": "https://x", "destination_trust": "unverified"}},
})
print(local["decision"], local["reason_codes"], local["input_snapshot_hash"])
# BLOCK ['EGRESS_SECRET_UNTRUSTED'] <sha256>
```

`quesen_sdk/reference.py` is generated from the public reference evaluator
(`Shxnque/quesen : evaluation/tsc_v2_poc.py`). Agreement with the engine is established by
the conformance kit shipped in `quesen_sdk/data/`: 84 cases, 42 of them requests sent to the
hosted engine (1.11.0) with the results it returned, the rest attestation, destination-trust
and canonicalization cases computed by the engine. `quesen conformance` re-runs all of them.

Limits:

- The request cannot grant itself authority. `attestation.verified: true`,
  `provenance.source: trusted_metadata` and `destination_trust: trusted` are caller claims
  and change nothing. Only an attestation token signed by an attester the operator
  registered is accepted.
- A request that carries such a token is reproducible only with the same attester registry
  and evaluation time (`replay(ctx, registry=..., now_ts=...)`). With no registry, nothing
  verifies, which is also the hosted engine's published default.
- Reproducing a decision does not show who issued a receipt. That is the signature check.

## Receipt provenance (v1.10, tracked in SDK v0.2.0)

Every `ValidateResult` and `SimulateResult.baseline` / `.simulated` now carries
two additional fields that make the verdict **self-contained-replayable**:

- **`input_snapshot_hash`** · lowercase 64-char SHA-256 hex over canonical-JSON
  of the received request payload, with `client_request_id` excluded from the
  hash material. Hash the same payload client-side and prove the engine
  evaluated the exact input you sent.
- **`commit_sha`** · 40-char lowercase git SHA of `Shxnque/quesen` HEAD live at
  build time, or the sentinel `"unknown"` when running detached HEAD or a
  locally-built artifact. Pins the exact ruleset that produced the verdict.

### Client-side hash reconstruction

```python
import hashlib, json

def input_snapshot_hash(payload: dict) -> str:
    to_hash = {k: v for k, v in payload.items()
               if v is not None and k != "client_request_id"}
    canonical = json.dumps(to_hash, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()

assert result.input_snapshot_hash == input_snapshot_hash({
    "domain_age_days": 1,
    "engagement_ratio": 0.95,
    "scam_keyword_count": 4,
})
```

### Replay recipe

```bash
git clone https://github.com/Shxnque/quesen && cd quesen
git checkout $COMMIT_SHA
pytest tests -q       # asserts engine state at decision time
# Re-issue the request; verify input_snapshot_hash matches.
```

**Backward compatibility.** Against a pre-v1.10 engine the two fields default
to the empty string. Callers who upgrade the SDK against an older engine
continue to work unchanged; callers who upgrade the engine start seeing
non-empty values automatically.

---

## Async usage

```python
import asyncio
from quesen_sdk import AsyncQuesenClient

async def main() -> None:
    async with AsyncQuesenClient(base_url="https://api.senueren.co.za") as q:
        await q.create_sandbox_key()   # free key (or pass api_key="sk_live_..." above)
        decision = await q.validate(domain_age_days=200, engagement_ratio=0.3)
        if decision.decision != "PROCEED":
            return  # act only on PROCEED: REVIEW and SKIP both stop here
        # ... execute the action ...
        await q.report(request_id=decision.request_id, outcome="OK", realized_pnl=0.42)

asyncio.run(main())
```

---

## What the client gives you

- **Typed request + response models** (dataclass-like, `__slots__`, IDE-friendly attrs).
- **Automatic retries** with exponential back-off on 5xx / network errors.
- **`request_id` propagation** — the UUID emitted by `/validate` is what you pass to `/report`.
- **`X-Request-ID` header** — set once, echoed everywhere, useful for tracing across your stack.
- **`/simulate` helper** for the free counterfactual sales asset.
- **Receipt provenance surfaced as typed fields** — `input_snapshot_hash` + `commit_sha` are first-class attributes on `ValidateResult` (v0.2.0+).
- **Fail-closed policy** — timeouts / network errors surface as `QuesenTimeout` and `QuesenTransportError` so the caller can decide (recommendation: treat as `SKIP`).
- **Zero heavy dependencies** — just `httpx`.

---

## API surface

Sync client: `QuesenClient(base_url, api_key=None, timeout=5.0, retries=2, retry_backoff=0.2, request_id_header="X-Request-ID", user_agent="quesen-sdk-py/0.4.1")`

| Method | Wraps | Purpose |
|---|---|---|
| `client.create_sandbox_key()` | `POST /sandbox/keys` | Self-serve a FREE sandbox key (no signup); auto-applied to the client. |
| `client.validate_tsc(ctx)` | `POST /tsc/validate` | **Agent firewall** — PASS/REVIEW/BLOCK/SKIP + audit receipt. |
| `client.health()` | `GET /health` | Liveness. |
| `client.version()` | `GET /version` | Engine + weights + thresholds. |
| `client.validate(...)` | `POST /validate` | Deterministic decision. Response carries `input_snapshot_hash` + `commit_sha` against v1.10+ engines. |
| `client.simulate(...)` | `POST /simulate` | Counterfactual with `weights_override` / `thresholds_override`. |
| `client.report(...)` | `POST /report` | Post-decision outcome feedback. v1.1.0 optional fields supported. |

Async client: `AsyncQuesenClient(...)` mirrors the sync surface with `async def` methods.

---

## Error hierarchy

```
QuesenError
├── QuesenAuthError        # 401 — invalid or missing X-API-Key
├── QuesenRateLimitError   # 429 — per-key quota exceeded, Retry-After surfaced
├── QuesenValidationError  # 422 — pydantic-side reject
├── QuesenServerError      # 5xx after retries exhausted
├── QuesenTimeout          # transport timeout
└── QuesenTransportError   # generic transport failure
```

---

## Environment variables

| Var | Meaning |
|---|---|
| `QUESEN_BASE_URL` | Optional default base URL if not passed to the client constructor. |
| `QUESEN_API_KEY` | Optional default API key if not passed to the client constructor. |

---

## Doctrine compliance

This SDK preserves Quesen doctrine end-to-end:

- **Determinism.** The SDK does not add ML, prompts, randomness, or state. Same input in → same input out.
- **Ecosystem neutrality.** No chain lock-in, no framework lock-in, no LLM lock-in. `httpx` only.
- **Fail-closed.** Timeouts and network errors surface as exceptions. Callers should treat them as `SKIP`.
- **Request-ID propagation.** Every call sets `X-Request-ID` so your `/report` calls are correlatable to the original `/validate`.
- **Receipt provenance forwarded.** `input_snapshot_hash` + `commit_sha` are exposed as typed fields (v0.2.0+), enabling client-side replay-verification and ruleset-pin discipline.

---

## License

MIT.

## Execution grants (enforcement)

A decision is advice. Where an action must not run without approval, the executor demands a
grant: a signed, single-use permission for one exact action, issued only on `PASS`.

```python
from quesen_sdk import QuesenClient, audience_for, request_grant, run_with_grant, GrantRefused

# Agent
agent = QuesenClient(base_url="https://api.senueren.co.za", api_key=AGENT_KEY)
try:
    grant = request_grant(agent, tsc_context, action, EXECUTOR_AUDIENCE)["grant"]
except GrantRefused as refused:          # REVIEW / BLOCK / SKIP: no grant
    raise

# Executor (EXECUTOR_AUDIENCE == audience_for(EXECUTOR_KEY))
executor = QuesenClient(base_url="https://api.senueren.co.za", api_key=EXECUTOR_KEY)
run_with_grant(executor, grant, action, do_the_action)   # consumes first; raises on any failure
```

`run_with_grant` and the `grant_required` decorator never call the function unless the engine
confirmed the consumption. A timeout or network error raises `GrantNotConsumed`. An offline
`verify_grant_signature` shows who issued a grant, not that it is unused: always consume.
The hosted engine supports grants; these helpers are in the repository and not yet in a
published release.
