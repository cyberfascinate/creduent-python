"""
Host-side Code-Execution Sandbox Guard example using Creduent Python SDK (`creduent` v2.6.0).

Demonstrates enforcing identity verification, CDT delegation + Proof-of-Possession (PoP),
and deterministic admission gating around agent-generated sandbox code.
"""

from creduent import evaluate_admission, generate_keys, sign, verify
from creduent.delegation import sign_delegation, sign_pop_header


def main() -> None:
    root_priv, root_pub = generate_keys()
    worker_priv, worker_pub = generate_keys()

    worker_manifest = sign(
        {
            "version": "1.0",
            "agent_id": "creduent://example.com/sandbox-worker",
            "owner": "https://example.com",
            "public_key": worker_pub,
            "endpoint": "https://example.com/sandbox",
            "capabilities": ["http_fetch", "write_report"],
            "protocol": "mcp",
        },
        worker_priv,
    )

    verify_res = verify(worker_manifest, use_cache=False)
    assert verify_res.valid

    cdt = sign_delegation(
        delegator_private_key=root_priv,
        delegator_uri="creduent://example.com/orchestrator",
        delegate_uri="creduent://example.com/sandbox-worker",
        delegate_public_key=worker_pub,
        constraints={
            "allowed_capabilities": ["http_fetch"],
            "allowed_actions": ["fetch_public_api"],
        },
        ttl_seconds=300,
    )
    pop_sig, pop_ts = sign_pop_header(
        delegate_private_key=worker_priv,
        http_method="GET",
        uri_path="/v1/docs",
        token_id=cdt["token_id"],
    )

    # Read-only call delegated by CDT passes deterministically
    allow_res = evaluate_admission(
        agent=worker_manifest,
        tool_metadata={"name": "fetch_public_api", "reversibility_class": "read_only"},
        is_registry_bound=True,
        delegation={
            "cdt_chain": [cdt],
            "target_action": "fetch_public_api",
            "required_capability": "http_fetch",
            "pop_signature": pop_sig,
            "pop_timestamp": pop_ts,
            "http_method": "GET",
            "uri_path": "/v1/docs",
            "trusted_public_keys": {"creduent://example.com/orchestrator": root_pub},
        },
    )
    assert allow_res.decision == "allow"
    print("Sandbox outbound call decision:", allow_res.decision)

    # Irreversible action generated inside sandbox requires human/steward approval
    gate_res = evaluate_admission(
        agent=worker_manifest,
        tool_metadata={"name": "drop_production_table", "reversibility_class": "irreversible"},
        is_registry_bound=True,
    )
    assert gate_res.decision == "require_approval"
    print("Irreversible sandbox call decision:", gate_res.decision)


if __name__ == "__main__":
    main()
