# Changelog

All notable changes to `quesen-sdk` (Python) will be documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] · Execution grants

### Changed (2026-12-14)
- **Sandbox self-attested grants are refused by default.** `consume_grant`, `run_with_grant`
  and `grant_required` raise `GrantNotConsumed(code="assurance_insufficient")` before any
  network call when the grant's signed payload carries `assurance: "sandbox_self_attested"`.
  An evaluation executor opts in with `allow_sandbox_self_attested=True`.

### Added
- `quesen_sdk.grants`: `request_grant`, `consume_grant` (and `_async` variants), the executor
  guards `run_with_grant` and `grant_required`, `audience_for`, offline
  `verify_grant_signature` against `GET /tsc/grants/keys`, and typed errors `GrantRefused`,
  `GrantNotConsumed`, `GrantError` carrying the engine's refusal code. Every failure,
  including a timeout or network error, raises: the guarded function never runs without a
  confirmed consumption.
- Shared test vector `data/execution_grant.json` (TEST key), also run by the JavaScript SDK.

### Fixed
- A 5xx response now keeps its JSON body on the raised `QuesenServerError`.

## [0.9.0] — 2026-12-06 · Receipt authentication enforced; evaluator brought to engine 1.11.0

### Security
- **Reference evaluator implements ruleset 2026.12.2.** A request that declares `data.egress`
  is an egress whatever `action.kind` says, so a secret sent to an untrusted destination is
  `BLOCK` under every label (before, `tool_call` / `data_read` / `other` returned `PASS`).
  A receipt issued under an earlier ruleset still verifies by signature; recomputing its
  decision is refused with an explicit reason instead of being guessed.
- **`ReceiptVerification.require()` now refuses a receipt that is not cryptographically
  authenticated.** Before, an unsigned receipt passed `require()`, so removing the
  signature from a receipt was enough to get it accepted. Pass `require(signature=False)`
  to accept unauthenticated receipts knowingly. **Behaviour change.**
- **`quesen verify` exits 1 unless a signature verified.** Before, an unsigned receipt
  exited 0. `--allow-unsigned` restores exit 0 and the output still says
  `"authenticated": false`.
- **Receipt v2 (`envelope`) is verified**, including a field-by-field comparison of the
  visible receipt with the signed payload. Before, the SDK ignored the envelope and checked
  only the four v1 fields, so `risk_score`, `tags`, `trust_assessment`, `ruleset` and
  `issued_at` could be altered without detection.
- New options: `keys=` (published key set; unknown key id is a failure), `expected_key_id=`,
  `require_signature=`, `require_version=`. New helpers `parse_key_set`, `fetch_key_set`.
- A receipt signed by a retired key is accepted only if `issued_at` precedes `retired_at`.

### Changed
- **`reference.py` is generated from the public reference evaluator** and implements
  ruleset 2026.12.1. The previous hand-maintained copy agreed with the hosted engine on 12
  of 42 matrix cases: it still treated `attestation.verified: true` and
  `provenance.source: trusted_metadata` as proof. `replay()` results therefore change for
  any request that relied on a caller-declared attestation (PASS becomes REVIEW or BLOCK,
  as on the engine).
- `verify_receipt` reports `structural_valid`, `signature_authentic`, `input_integrity`,
  `decision_reproducible`, `policy_provenance`, `receipt_version`, `key_id`, `key_status`.
  The recompute now also compares `risk_score`, `confidence`, `tags`, `trust_assessment`
  and the ruleset identity when the receipt carries them.
- `quesen conformance` additionally runs the shared decision kit (84 cases) and the shared
  receipt vectors (42 cases) bundled in `quesen_sdk/data/`.
- Signature verification no longer needs `cryptography`; it is used when present.

## [0.8.0] — 2026-10-03 · Admissibility (constraint-bound authority · ADR-052)

### Added
- **`quesen_sdk.admissibility`** — client-side mirror of the engine admissibility
  primitive. `check_admissibility(grant, action)` deterministically decides whether a
  specific action is within a *bounded* authority grant (`allowed_actions`/`allowed_targets`/
  `allowed_currencies`/`max_amount`/`max_qty`), returning `admissible` + a sorted,
  de-duplicated set of violation codes. Fail-closed; **no floats in money comparison**
  (determinism). Also `grant_hash`, `canonical_grant_bytes`, `admissibility_evidence` (ties
  authorization receipt → grant → execution binding). Byte-identical to the engine and the
  JS SDK (shared conformance vectors).
- **`quesen conformance` CLI** now also proves admissibility conformance against embedded
  golden vectors (incl. the canonical `≤$5000 vendor-a` / `$8000 vendor-b` example).

### Notes
- Strictly additive; existing callers unchanged. Tracks engine `quesen.evidence.admissibility`.

## [0.6.0] — 2026-09-05 · Offline verdict replay (recomputability before adoption)

### Added
- **`replay(context)`** — recompute the TSC v2 egress/authority verdict
  `{decision, reason_codes, input_snapshot_hash}` **entirely offline, zero network,
  standard library only**, from a vendored copy of the public reference evaluator
  (`quesen_sdk/reference.py`). Accepts a `TscContext` or a raw dict; never raises on
  malformed input.
- **`verify_receipt(receipt, recompute_request=...)`** — third assurance level:
  independently REPLAY the verdict offline and assert it matches the receipt
  (decision + reasons + hash). A mismatch flips `ok` to `False`; `ReceiptVerification`
  gains a `recomputed` field (`None` when not requested).
- Directly answers the two prospect objections that had capped adoption
  (BEA criticism-ledger C-003 sequant / C-004 loopx): the hosted engine is now an
  *optimisation*, not a *trust dependency*, for this subset. An engine parity test
  (in the engine's own suite) + the public conformance kit bind the reference to the engine
  byte-for-byte, so drift is a red CI rather than a silent regression.

### Note
- Verified byte-for-byte against the live engine for BLOCK / REVIEW / PASS shapes;
  reproduces the *contract-level* decision/reasons/hash, NOT the production risk
  weighting/thresholds (honest boundary unchanged).

## [0.5.0] — 2026-09-03 · Enforcement + independently-verifiable receipts

### Added
- **`QuesenFirewall.guard(...)`** — fail-closed enforcement decorator: a wrapped
  callable executes ONLY on a PASS verdict (closes the advisory-only gap).
- **`verify_receipt` / `ReceiptVerification` / `canonical_receipt_bytes`** —
  client-side receipt verification: structural integrity plus optional Ed25519
  signature check (`pip install quesen-sdk[verify]`).

## [0.4.1] — 2026-08-27 · Frictionless onboarding (self-serve sandbox key)

### Added
- **`QuesenFirewall.sandbox(base_url)`** — zero-config entry point. Mints a FREE
  sandbox API key automatically so a fresh developer goes from `pip install` to a
  real deterministic BLOCK in one call, with no signup, no card, and no
  undocumented key-minting step.
- **`QuesenClient.create_sandbox_key()`** (sync + async) — wraps `POST /sandbox/keys`;
  by default configures the client to use the returned key for subsequent calls.

### Fixed
- **Onboarding blocker**: the documented quickstart previously implied `api_key`
  was optional against the hosted engine, but production requires a key. A fresh
  developer hit `401 unauthorized` on the first firewall call with no in-SDK way
  to obtain a key. The README now shows the true install → key → decision path.
- Corrected `User-Agent` (`quesen-sdk-py/0.3.0` → `0.4.1`) and stale version
  strings in docs.

## [0.4.0] — 2026-08-26 · QuesenFirewall ergonomic wrapper

### Added
- **`QuesenFirewall`** — one-call agent-firewall surface over `validate_tsc`:
  `fw.require_pass(agent=..., action="send_data", target=url, data_class="secret")`
  raises `TscBlocked` on anything but PASS. Friendly `action` aliases route to the
  right TSC builder (egress / payment / tool_call). Also `check()` (raw decision)
  and `allows()` (bool). No new decision logic — the engine stays the sole authority.
- `tests/test_firewall.py` (self-contained, httpx MockTransport).

### Changed
- `__version__` `0.3.0` → `0.4.0`.

### Backward compatibility
- Fully additive; `validate_tsc`, `TscContext`, and all v1 methods unchanged.

## [0.3.0] — 2026-08-26 · TSC v2 agent firewall (tracks engine v1.10.0 + ADR-042)

### Added
- **`client.validate_tsc(context)`** (sync + async) — calls the engine's
  `POST /tsc/validate` route and returns a typed **`TscDecision`**
  (`PASS` / `REVIEW` / `BLOCK` / `SKIP`) with the full audit receipt
  (`risk_score`, `confidence`, `reasons`, `tags`, `engine_version`,
  `commit_sha`, `input_snapshot_hash`, `request_id`).
- **`quesen_sdk.tsc` module**: `TscContext` fluent builder with scenario
  constructors (`data_egress`, `tool_call`, `payment`), `TscDecision` with
  fail-closed predicates (`allowed`, `blocked`, `needs_review`, `skipped`,
  `reason_codes`) and `require_pass()`, `TscReason`, and the `TscBlocked`
  exception carrying the decision.
- Canonical TSC vocabulary constants (decisions, enums) re-exported for
  autocomplete.
- Examples: `examples/agent_firewall.py` (pure SDK) and
  `examples/langchain_firewall.py` (LangChain tool wrapper).
- Self-contained `tests/test_tsc.py` (httpx MockTransport; no live engine).

### Changed
- `__version__` `0.2.0` → `0.3.0`; `DEFAULT_USER_AGENT` → `quesen-sdk-py/0.3.0`.
- README hosted-engine URL corrected from the retired `web-production-30ab5`
  domain to the live `web-production-aa5ba` domain.

### Backward compatibility
- Fully additive. All v1 methods (`validate`, `simulate`, `report`) and their
  return types are unchanged. `validate_tsc` is inert against engines without
  `QUESEN_TSC_V2_ENABLED` (route absent → fail-closed error).

### Cross-references
- Engine ADR: ADR-042 (Typed Security Context); public spec at https://github.com/Shxnque/quesen/tree/main/docs/security-context
- TSC schema: https://github.com/Shxnque/quesen/tree/main/docs/security-context

## [0.2.0] — 2026-07-31 · Receipt provenance (tracks engine v1.10.0)

### Added
- **`ValidateResult.input_snapshot_hash: str`** — lowercase 64-char SHA-256 hex
  over canonical-JSON of the received request payload (with `client_request_id`
  excluded from hash material). Empty string when talking to a pre-v1.10 engine.
- **`ValidateResult.commit_sha: str`** — 40-char lowercase git SHA of the engine
  ruleset live at decision time (or the sentinel `"unknown"`). Empty string
  when talking to a pre-v1.10 engine.
- Client-side hash reconstruction and replay recipe documented in README.

### Changed
- `__version__` bumped `0.1.0` → `0.2.0`.
- `DEFAULT_USER_AGENT` bumped `quesen-sdk-py/0.1.0` → `quesen-sdk-py/0.2.0`.
- README status line: tracks Quesen engine v1.9.0 → v1.10.0.

### Backward compatibility
- Fully additive. Existing callers that never reference the new fields keep
  working unchanged. Against an older engine the fields default to `""`.

### Cross-references
- Engine ADR: ADR-041 (receipt provenance); public docs at https://github.com/Shxnque/quesen
- Public API contract: https://github.com/Shxnque/quesen/blob/main/docs/api-reference.md#receipt-provenance-v110
- Engine tag: [`v1.10.0-rc1`](https://github.com/Shxnque/quesen)

## [0.1.0] — 2026-07-16 · Initial release
- Sync + async httpx clients.
- Typed response envelopes with `.raw` escape hatch.
- 15/15 tests green.

[0.2.0]: https://github.com/Shxnque/quesen-sdk-py/releases/tag/v0.2.0
[0.1.0]: https://github.com/Shxnque/quesen-sdk-py/releases/tag/v0.1.0
