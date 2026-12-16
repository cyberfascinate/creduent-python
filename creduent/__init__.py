"""
Creduent Protocol SDK - Cryptographic identity verification for AI agents.
"""

__version__ = "2.8.2"

from creduent.sign import generate_keys, sign
from creduent.crypto import compute_next_key_hash, compute_tool_schema_hash
from creduent.verify import verify, verify_key_rotation, verify_tool_schema_pin, VerifyResult, clear_verification_cache, invalidate_agent_cache
from creduent.register import register, RegisterResult
from creduent.attest import attest, AttestResult
from creduent.discovery import (
    discover,
    discover_agents,
    DiscoveryResult,
    DiscoveryError,
    LeastDisclosureAgent,
    CapabilityDiscoveryResult,
)
from creduent.ephemeral import (
    create_ephemeral_pointer,
    verify_ephemeral_pointer,
    resolve_ephemeral_pointer,
    EphemeralVerifyResult,
    MAX_EPHEMERAL_TTL_SECONDS,
)
from creduent.facts import export_agent_facts
from creduent.renew import renew, RenewResult
from creduent.webhook import register_webhook, query_webhook, WebhookResult, verify_webhook_signature
from creduent.exceptions import (
    CreduentError,
    CreduEntError,
    VerificationError,
    RegistrationError,
    AttestationError,
)
from creduent import challenge

from creduent.provenance import ProvenanceGuard, normalize_reversibility_class, ReversibilityClass
from creduent.admission import evaluate_admission, AdmissionResult, AdmissionDecision
from creduent.sandbox import evaluate_sandbox_call, assert_safe_target_url, SandboxCallResult
from creduent.federation import (
    verify_federated_attestation,
    fetch_registry_metadata,
    FederatedVerifyResult,
    DEFAULT_ROOT_REGISTRY_ID,
    sign_third_party_attestation,
    verify_third_party_attestation,
    ThirdPartyAttestationResult,
)
from creduent.statuslist import (
    encode_status_list,
    check_status_list,
    StatusListResult,
)
from creduent.vc import (
    export_verifiable_credential,
    verify_verifiable_credential,
    VcVerifyResult,
    W3C_VC_V2_CONTEXT,
)
from creduent.ledger import LedgerChainVerifier, LedgerIntegrityError, LedgerClient
from creduent.did import agent_to_did, did_to_agent, agent_to_did_document
from creduent.ibrl import IdentityRateLimiter, IBRLMiddleware, rate_limit_by_agent, get_global_rate_limiter
from creduent.delegation import (
    sign_delegation,
    verify_delegation_chain,
    sign_pop_header,
    verify_pop_header,
    DelegationVerifyResult,
    DelegationError,
    issue_consent_grant,
    evaluate_effective_authority,
    verify_two_tier_delegation,
    TwoTierDelegationResult,
)
from creduent.http_signatures import (
    HttpSignatureResult,
    compute_content_digest,
    sign_http_request,
    verify_http_request,
)
from creduent.policy import (
    AgentPolicyObject,
    PolicyContext,
    PolicyDecision,
    PolicyRule,
    evaluate_policy,
)
from creduent.oauth_bridge import (
    EnterpriseJwtResult,
    build_actor_claim,
    build_token_exchange_request,
    export_cimd_metadata,
    issue_enterprise_jwt,
    verify_enterprise_jwt,
)

__all__ = [
    "generate_keys",
    "sign",
    "compute_next_key_hash",
    "compute_tool_schema_hash",
    "verify",
    "verify_key_rotation",
    "verify_tool_schema_pin",
    "VerifyResult",
    "clear_verification_cache",
    "invalidate_agent_cache",
    "register",
    "RegisterResult",
    "attest",
    "AttestResult",
    "discover",
    "discover_agents",
    "DiscoveryResult",
    "DiscoveryError",
    "LeastDisclosureAgent",
    "CapabilityDiscoveryResult",
    "create_ephemeral_pointer",
    "verify_ephemeral_pointer",
    "resolve_ephemeral_pointer",
    "EphemeralVerifyResult",
    "MAX_EPHEMERAL_TTL_SECONDS",
    "export_agent_facts",
    "renew",
    "RenewResult",
    "register_webhook",
    "query_webhook",
    "WebhookResult",
    "verify_webhook_signature",
    "CreduentError",
    "CreduEntError",
    "VerificationError",
    "RegistrationError",
    "AttestationError",
    "challenge",
    "ProvenanceGuard",
    "evaluate_admission",
    "AdmissionResult",
    "AdmissionDecision",
    "evaluate_sandbox_call",
    "assert_safe_target_url",
    "SandboxCallResult",
    "verify_federated_attestation",
    "fetch_registry_metadata",
    "FederatedVerifyResult",
    "DEFAULT_ROOT_REGISTRY_ID",
    "sign_third_party_attestation",
    "verify_third_party_attestation",
    "ThirdPartyAttestationResult",
    "encode_status_list",
    "check_status_list",
    "StatusListResult",
    "export_verifiable_credential",
    "verify_verifiable_credential",
    "VcVerifyResult",
    "W3C_VC_V2_CONTEXT",
    "normalize_reversibility_class",
    "ReversibilityClass",
    "LedgerChainVerifier",
    "LedgerIntegrityError",
    "LedgerClient",
    "agent_to_did",
    "did_to_agent",
    "agent_to_did_document",
    "IdentityRateLimiter",
    "IBRLMiddleware",
    "rate_limit_by_agent",
    "get_global_rate_limiter",
    "sign_delegation",
    "verify_delegation_chain",
    "sign_pop_header",
    "verify_pop_header",
    "DelegationVerifyResult",
    "DelegationError",
    "issue_consent_grant",
    "evaluate_effective_authority",
    "verify_two_tier_delegation",
    "TwoTierDelegationResult",
    "HttpSignatureResult",
    "compute_content_digest",
    "sign_http_request",
    "verify_http_request",
    "AgentPolicyObject",
    "PolicyContext",
    "PolicyDecision",
    "PolicyRule",
    "evaluate_policy",
    "EnterpriseJwtResult",
    "build_actor_claim",
    "build_token_exchange_request",
    "export_cimd_metadata",
    "issue_enterprise_jwt",
    "verify_enterprise_jwt",
]



