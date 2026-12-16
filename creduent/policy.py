"""
Creduent Protocol SDK - In-Process Policy Enforcement (APO)
Compliant with CREDUENT-014 specification.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Literal, Optional

PolicyEffect = Literal["allow", "deny", "require_approval"]

TRUST_RANK: Dict[str, int] = {
    "unverified": 0,
    "verified": 1,
    "trusted": 2,
}

REVERSIBILITY_RANK: Dict[str, int] = {
    "read-only": 0,
    "reversible": 1,
    "external-reversible": 2,
    "irreversible": 3,
}


@dataclass
class PolicyRule:
    """Single ordered rule inside an AgentPolicyObject (APO)."""

    id: str
    effect: PolicyEffect
    actions: List[str]
    allowed_methods: List[str] = field(default_factory=list)
    required_capabilities: List[str] = field(default_factory=list)
    max_reversibility: Optional[str] = None


@dataclass
class AgentPolicyObject:
    """Pre-compiled in-process Agent Policy Object (APO, CREDUENT-014)."""

    policy_id: str
    version: str = "1.0"
    default_effect: Literal["allow", "deny"] = "deny"
    require_http_signature: bool = False
    require_delegation: bool = False
    min_trust_level: str = "unverified"
    allowed_namespaces: List[str] = field(default_factory=list)
    denied_agents: List[str] = field(default_factory=list)
    rules: List[PolicyRule] = field(default_factory=list)


@dataclass
class PolicyContext:
    """Pre-verified request context passed into evaluate_policy()."""

    agent_id: str
    action: str
    method: str = "POST"
    trust_level: str = "unverified"
    http_signature_valid: bool = False
    delegation_valid: bool = False
    effective_capabilities: List[str] = field(default_factory=list)
    reversibility: str = "read-only"


@dataclass
class PolicyDecision:
    """Deterministic sub-10us Policy Enforcement Point decision."""

    decision: PolicyEffect
    reason: str
    reason_code: str
    matched_rule_id: Optional[str] = None


def _extract_namespace(agent_id: str) -> str:
    if "://" in agent_id:
        rest = agent_id.split("://", 1)[1]
    else:
        rest = agent_id
    return rest.split("/", 1)[0].split("#", 1)[0].split("?", 1)[0].lower()


def _namespace_matches(ns: str, patterns: List[str]) -> bool:
    for pat in patterns:
        p = pat.strip().lower()
        if p == "*" or p == ns:
            return True
        if p.startswith("*.") and ns.endswith(p[1:]) and len(ns) > len(p[1:]):
            return True
    return False


def _action_matches(action: str, patterns: List[str]) -> bool:
    for pat in patterns:
        if pat == "*" or pat == action:
            return True
        if pat.endswith("*") and action.startswith(pat[:-1]):
            return True
    return False


def evaluate_policy(policy: AgentPolicyObject, context: PolicyContext) -> PolicyDecision:
    """Evaluate an AgentPolicyObject in-process with fail-closed deterministic semantics."""
    if context.agent_id in policy.denied_agents:
        return PolicyDecision(
            decision="deny",
            reason=f"Agent '{context.agent_id}' is explicitly denied.",
            reason_code="POLICY_AGENT_DENIED",
        )

    if policy.require_http_signature and not context.http_signature_valid:
        return PolicyDecision(
            decision="deny",
            reason="Verified CREDUENT-015 HTTP message signature is required.",
            reason_code="POLICY_HTTP_SIG_REQUIRED",
        )

    if policy.require_delegation and not context.delegation_valid:
        return PolicyDecision(
            decision="deny",
            reason="Verified CREDUENT-007 delegation or consent grant is required.",
            reason_code="POLICY_DELEGATION_REQUIRED",
        )

    agent_rank = TRUST_RANK.get(context.trust_level.lower(), -1)
    min_rank = TRUST_RANK.get(policy.min_trust_level.lower(), 99)
    if agent_rank < min_rank:
        return PolicyDecision(
            decision="deny",
            reason=f"Trust level '{context.trust_level}' below required '{policy.min_trust_level}'.",
            reason_code="POLICY_TRUST_LEVEL_INSUFFICIENT",
        )

    if policy.allowed_namespaces:
        ns = _extract_namespace(context.agent_id)
        if not _namespace_matches(ns, policy.allowed_namespaces):
            return PolicyDecision(
                decision="deny",
                reason=f"Namespace '{ns}' is not in allowed_namespaces.",
                reason_code="POLICY_NAMESPACE_DENIED",
            )

    req_method = context.method.upper()
    cap_set = set(context.effective_capabilities)
    ctx_rev_rank = REVERSIBILITY_RANK.get(context.reversibility.lower(), 3)

    for rule in policy.rules:
        if not _action_matches(context.action, rule.actions):
            continue
        if rule.allowed_methods and req_method not in (m.upper() for m in rule.allowed_methods):
            continue

        if rule.required_capabilities:
            missing = [c for c in rule.required_capabilities if c not in cap_set]
            if missing:
                return PolicyDecision(
                    decision="deny",
                    reason=f"Missing required capabilities: {', '.join(missing)}.",
                    reason_code="POLICY_CAPABILITY_MISSING",
                    matched_rule_id=rule.id,
                )

        if rule.max_reversibility is not None:
            max_rank = REVERSIBILITY_RANK.get(rule.max_reversibility.lower(), -1)
            if ctx_rev_rank > max_rank:
                return PolicyDecision(
                    decision="deny",
                    reason=f"Reversibility '{context.reversibility}' exceeds rule ceiling '{rule.max_reversibility}'.",
                    reason_code="POLICY_REVERSIBILITY_EXCEEDED",
                    matched_rule_id=rule.id,
                )

        return PolicyDecision(
            decision=rule.effect,
            reason=f"Matched rule '{rule.id}'.",
            reason_code=f"POLICY_RULE_{rule.effect.upper()}",
            matched_rule_id=rule.id,
        )

    if policy.default_effect == "allow":
        return PolicyDecision(
            decision="allow",
            reason="No rule matched; default_effect is allow.",
            reason_code="POLICY_DEFAULT_ALLOW",
        )
    return PolicyDecision(
        decision="deny",
        reason="No rule matched; default_effect is deny.",
        reason_code="POLICY_DEFAULT_DENY",
    )
