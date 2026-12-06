from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional, Union

from creduent.delegation import verify_delegation_chain
from creduent.provenance import ProvenanceGuard, ReversibilityClass
from creduent.verify import verify, verify_tool_schema_pin

AdmissionDecision = Literal["allow", "require_approval", "deny"]


@dataclass
class AdmissionResult:
    """Result returned by evaluate_admission."""

    decision: AdmissionDecision
    reasons: List[str] = field(default_factory=list)
    reversibility: str = ReversibilityClass.IRREVERSIBLE.value
    identity_valid: bool = False
    delegation_valid: Optional[bool] = None
    tool_schema_valid: Optional[bool] = None


def evaluate_admission(
    agent: Union[str, Dict[str, Any]],
    tool_metadata: Optional[Dict[str, Any]] = None,
    provenance_source: Optional[str] = None,
    is_registry_bound: bool = False,
    observed_tools: Optional[List[Any]] = None,
    require_tool_schema_pin: bool = False,
    require_dnssec: bool = False,
    require_approval_for_external: bool = False,
    delegation: Optional[Dict[str, Any]] = None,
    provenance_guard: Optional[ProvenanceGuard] = None,
) -> AdmissionResult:
    """Deterministic single-call Policy Enforcement Point combining identity, DNSSEC,
    tool-schema pinning, CDT delegation, and ProvenanceGuard reversibility.
    """
    reasons: List[str] = []
    guard = provenance_guard or ProvenanceGuard()

    verify_res = verify(agent, use_cache=False)
    if not verify_res.valid:
        return AdmissionResult(
            decision="deny",
            reasons=[f"Identity verification failed: {verify_res.error or 'invalid'}"],
            reversibility=ReversibilityClass.IRREVERSIBLE.value,
            identity_valid=False,
        )

    if require_dnssec and not verify_res.dnssec_verified:
        return AdmissionResult(
            decision="deny",
            reasons=["DNSSEC verification required but not present"],
            reversibility=ReversibilityClass.IRREVERSIBLE.value,
            identity_valid=True,
        )

    tool_schema_valid: Optional[bool] = None
    has_pinned_schema = bool(verify_res.tool_schema_hash)
    if observed_tools is not None and (has_pinned_schema or require_tool_schema_pin):
        if not isinstance(agent, dict):
            return AdmissionResult(
                decision="deny",
                reasons=["Tool schema pin verification requires a loaded agent manifest dict"],
                reversibility=ReversibilityClass.IRREVERSIBLE.value,
                identity_valid=True,
                tool_schema_valid=False,
            )
        pin_ok, pin_err = verify_tool_schema_pin(agent, observed_tools)
        tool_schema_valid = pin_ok
        if not pin_ok:
            return AdmissionResult(
                decision="deny",
                reasons=[pin_err or "Tool schema pin verification failed"],
                reversibility=ReversibilityClass.IRREVERSIBLE.value,
                identity_valid=True,
                tool_schema_valid=False,
            )
        reasons.append("Tool schema pin verified")

    delegation_valid: Optional[bool] = None
    if delegation is not None:
        del_res = verify_delegation_chain(**delegation)
        delegation_valid = del_res.valid
        if not del_res.valid:
            return AdmissionResult(
                decision="deny",
                reasons=[f"Delegation verification failed: {del_res.error or del_res.error_code or 'invalid'}"],
                reversibility=ReversibilityClass.IRREVERSIBLE.value,
                identity_valid=True,
                tool_schema_valid=tool_schema_valid,
                delegation_valid=False,
            )
        reasons.append("Delegation chain and PoP verified")

    reversibility = guard.normalize(
        tool_metadata=tool_metadata,
        provenance_source=provenance_source,
        is_registry_bound=is_registry_bound,
    )

    if reversibility == ReversibilityClass.IRREVERSIBLE.value or (
        require_approval_for_external and reversibility == ReversibilityClass.EXTERNALLY_REVERSIBLE.value
    ):
        reasons.append(f"Action classified as '{reversibility}' requires approval")
        return AdmissionResult(
            decision="require_approval",
            reasons=reasons,
            reversibility=reversibility,
            identity_valid=True,
            delegation_valid=delegation_valid,
            tool_schema_valid=tool_schema_valid,
        )

    reasons.append(f"Admitted under '{reversibility}' reversibility posture")
    return AdmissionResult(
        decision="allow",
        reasons=reasons,
        reversibility=reversibility,
        identity_valid=True,
        delegation_valid=delegation_valid,
        tool_schema_valid=tool_schema_valid,
    )
