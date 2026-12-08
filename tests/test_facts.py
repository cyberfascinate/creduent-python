import pytest

from creduent import W3C_VC_V2_CONTEXT, export_agent_facts, generate_keys


def test_export_agent_facts_all_formats():
    priv, pub = generate_keys()
    att = {
        "agent_id": "creduent://acme.com/billing",
        "domain": "acme.com",
        "level": "verified",
        "public_key": pub,
        "endpoint": "https://agents.acme.com/billing",
        "protocol": "mcp",
        "capabilities": ["invoice.read", "audit.log"],
        "expires_at": "2027-01-01T00:00:00Z",
    }

    nanda = export_agent_facts(att, fmt="nanda", private_key=priv)
    assert nanda["schema"] == "nanda:AgentFacts/v1"
    assert nanda["did"] == "did:creduent:acme.com:billing"
    assert nanda["endpoints"] == [{"protocol": "mcp", "url": "https://agents.acme.com/billing"}]
    assert "signature" in nanda

    oasf = export_agent_facts(att, fmt="oasf")
    assert oasf["schema_version"] == "0.7.0"
    assert oasf["skills"] == [{"name": "invoice.read"}, {"name": "audit.log"}]
    assert oasf["extensions"]["creduent"]["trust_level"] == "verified"

    vc = export_agent_facts(att, fmt="vc_v2", private_key=priv)
    assert vc["@context"] == [W3C_VC_V2_CONTEXT]
    assert vc["proof"]["cryptosuite"] == "eddsa-jcs-2022"

    with pytest.raises(ValueError):
        export_agent_facts(att, fmt="unknown")

