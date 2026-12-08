from unittest.mock import patch
import pytest

from creduent import (
    create_ephemeral_pointer,
    generate_keys,
    resolve_ephemeral_pointer,
    verify_ephemeral_pointer,
)
from creduent.verify import VerifyResult


def test_ephemeral_pointer_round_trip_and_invariants():
    parent_priv, parent_pub = generate_keys()
    _, sub_pub = generate_keys()

    pointer = create_ephemeral_pointer(
        "creduent://acme.com/orchestrator",
        parent_priv,
        sub_pub,
        ["invoice.read"],
        ttl_seconds=600,
    )
    ok = verify_ephemeral_pointer(
        pointer,
        parent_pub,
        parent_capabilities=["invoice.read", "audit.log"],
        required_capability="invoice.read",
    )
    assert ok.valid, ok.reason
    assert ok.subagent_id.startswith("creduent://acme.com/orchestrator#ephemeral:")

    # Privilege escalation rejected
    esc = verify_ephemeral_pointer(
        pointer,
        parent_pub,
        parent_capabilities=["audit.log"],
    )
    assert not esc.valid
    assert "escalation" in esc.reason.lower()

    # Cascade parent revocation rejected
    rev = verify_ephemeral_pointer(pointer, parent_pub, parent_revoked=True)
    assert not rev.valid

    # DNSSEC requirement fail-closed
    dns_fail = verify_ephemeral_pointer(
        pointer, parent_pub, require_dnssec=True, parent_dnssec_verified=False
    )
    assert not dns_fail.valid
    assert "dnssec" in dns_fail.reason.lower()

    dns_ok = verify_ephemeral_pointer(
        pointer, parent_pub, require_dnssec=True, parent_dnssec_verified=True
    )
    assert dns_ok.valid

    # Tampered capabilities rejected
    bad = dict(pointer)
    bad["capabilities"] = ["admin.root"]
    assert not verify_ephemeral_pointer(bad, parent_pub).valid

    # Excessive TTL rejected on creation
    with pytest.raises(ValueError):
        create_ephemeral_pointer(
            "creduent://acme.com/orchestrator",
            parent_priv,
            sub_pub,
            ["invoice.read"],
            ttl_seconds=7200,
        )


def test_resolve_ephemeral_pointer_with_dnssec_parent():
    parent_priv, parent_pub = generate_keys()
    _, sub_pub = generate_keys()
    pointer = create_ephemeral_pointer(
        "creduent://acme.com/orchestrator",
        parent_priv,
        sub_pub,
        ["invoice.read"],
        ttl_seconds=300,
    )

    mocked_parent = VerifyResult(
        valid=True,
        agent_id="creduent://acme.com/orchestrator",
        public_key=parent_pub,
        endpoint="https://acme.com/mcp",
        capabilities=["invoice.read"],
        dnssec_verified=True,
    )
    with patch("creduent.verify.verify", return_value=mocked_parent):
        res = resolve_ephemeral_pointer(pointer, require_dnssec=True)
    assert res.valid, res.reason

