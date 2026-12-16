from creduent import (
    AgentPolicyObject,
    PolicyContext,
    PolicyRule,
    evaluate_policy,
)


def _sample_policy() -> AgentPolicyObject:
    return AgentPolicyObject(
        policy_id="gateway-apo-1",
        require_http_signature=True,
        require_delegation=True,
        min_trust_level="verified",
        allowed_namespaces=["acme.com", "*.partner.org"],
        denied_agents=["creduent://acme.com/rogue"],
        rules=[
            PolicyRule(
                id="allow-invoice-read",
                effect="allow",
                actions=["invoice.read", "health.*"],
                allowed_methods=["GET", "POST"],
                required_capabilities=["invoice.read"],
                max_reversibility="read-only",
            ),
            PolicyRule(
                id="approve-payment",
                effect="require_approval",
                actions=["payment.*"],
                allowed_methods=["POST"],
                required_capabilities=["payment.send"],
                max_reversibility="external-reversible",
            ),
        ],
    )


def test_policy_allow_require_approval_and_gates():
    policy = _sample_policy()

    ok = evaluate_policy(
        policy,
        PolicyContext(
            agent_id="creduent://acme.com/orchestrator",
            action="invoice.read",
            method="POST",
            trust_level="verified",
            http_signature_valid=True,
            delegation_valid=True,
            effective_capabilities=["invoice.read"],
            reversibility="read-only",
        ),
    )
    assert ok.decision == "allow"
    assert ok.matched_rule_id == "allow-invoice-read"

    approval = evaluate_policy(
        policy,
        PolicyContext(
            agent_id="creduent://sub.partner.org/worker",
            action="payment.transfer",
            method="POST",
            trust_level="trusted",
            http_signature_valid=True,
            delegation_valid=True,
            effective_capabilities=["payment.send"],
            reversibility="external-reversible",
        ),
    )
    assert approval.decision == "require_approval"
    assert approval.matched_rule_id == "approve-payment"

    denied = evaluate_policy(
        policy,
        PolicyContext(
            agent_id="creduent://acme.com/rogue",
            action="invoice.read",
            trust_level="trusted",
            http_signature_valid=True,
            delegation_valid=True,
            effective_capabilities=["invoice.read"],
        ),
    )
    assert denied.decision == "deny"
    assert denied.reason_code == "POLICY_AGENT_DENIED"

    missing_cap = evaluate_policy(
        policy,
        PolicyContext(
            agent_id="creduent://acme.com/orchestrator",
            action="invoice.read",
            trust_level="verified",
            http_signature_valid=True,
            delegation_valid=True,
            effective_capabilities=[],
        ),
    )
    assert missing_cap.decision == "deny"
    assert missing_cap.reason_code == "POLICY_CAPABILITY_MISSING"
