"""
Quesen Python SDK — friction-reducing typed client for the Quesen HTTP API.

Public surface:
    QuesenClient        — synchronous httpx client
    AsyncQuesenClient   — asyncio-native client

    ValidateResult, SimulateResult, ReportResult — typed response objects
    QuesenError, QuesenAuthError, QuesenRateLimitError, QuesenValidationError,
    QuesenServerError, QuesenTimeout, QuesenTransportError — error hierarchy

Doctrine anchors (see https://senueren.co.za/quesen for public design principles):
    §1   Priority order: revenue > adoption > determinism > moat > infra.
    §2   Determinism preserved: this SDK does not add ML, prompts, randomness.
    §11  Ecosystem neutrality: single runtime dependency `httpx`.

v0.2.0 — tracks Quesen engine v1.10.0 (ADR-041 receipt provenance). Every
`ValidateResult` now carries `input_snapshot_hash` and `commit_sha` when the
engine is v1.10.0+. Both fields default to "" against older engines so
existing callers keep working unchanged.
"""

from .client import AsyncQuesenClient, QuesenClient
from .errors import (
    QuesenAuthError,
    QuesenError,
    QuesenRateLimitError,
    QuesenServerError,
    QuesenTimeout,
    QuesenTransportError,
    QuesenValidationError,
)
from .types import (
    ReportResult,
    ReportOutcomeCounters,
    SimulateDelta,
    SimulateResult,
    ValidateResult,
    WeightsSnapshot,
    ThresholdsSnapshot,
)
from .tsc import (
    TscContext,
    TscDecision,
    TscReason,
    TscBlocked,
)
from .firewall import QuesenFirewall
from .receipt import (
    ReceiptVerification,
    ReceiptVerificationError,
    canonical_receipt_bytes,
    fetch_key_set,
    parse_key_set,
    verify_receipt,
)
from .replay import replay
from .grants import (
    GrantError,
    GrantNotConsumed,
    GrantRefused,
    audience_for,
    consume_grant,
    consume_grant_async,
    grant_required,
    request_grant,
    request_grant_async,
    run_with_grant,
    verify_grant_signature,
)
from .execution import (
    BindingVerification,
    action_hash,
    canonical_action_bytes,
    verify_execution_binding,
)
from .admissibility import (
    AdmissibilityResult,
    GRANT_FIELDS,
    admissibility_evidence,
    canonical_grant_bytes,
    check_admissibility,
    grant_hash,
)

__version__ = "0.9.0"

__all__ = [
    "__version__",
    "QuesenClient",
    "AsyncQuesenClient",
    "ValidateResult",
    "SimulateResult",
    "SimulateDelta",
    "ReportResult",
    "ReportOutcomeCounters",
    "WeightsSnapshot",
    "ThresholdsSnapshot",
    "TscContext",
    "TscDecision",
    "TscReason",
    "TscBlocked",
    "QuesenFirewall",
    "ReceiptVerification",
    "ReceiptVerificationError",
    "verify_receipt",
    "parse_key_set",
    "fetch_key_set",
    "canonical_receipt_bytes",
    "replay",
    "canonical_action_bytes",
    "action_hash",
    "verify_execution_binding",
    "GrantError", "GrantNotConsumed", "GrantRefused", "audience_for", "consume_grant",
    "consume_grant_async", "grant_required", "request_grant", "request_grant_async",
    "run_with_grant", "verify_grant_signature",
    "BindingVerification",
    "AdmissibilityResult",
    "GRANT_FIELDS",
    "admissibility_evidence",
    "canonical_grant_bytes",
    "check_admissibility",
    "grant_hash",
    "QuesenError",
    "QuesenAuthError",
    "QuesenRateLimitError",
    "QuesenValidationError",
    "QuesenServerError",
    "QuesenTimeout",
    "QuesenTransportError",
]
