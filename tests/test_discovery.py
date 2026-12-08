from unittest.mock import MagicMock, patch
import pytest

from creduent import (
    CapabilityDiscoveryResult,
    DiscoveryError,
    LeastDisclosureAgent,
    discover_agents,
    generate_keys,
)


def test_discover_agents_blocks_ssrf_targets():
    with pytest.raises(Exception):
        discover_agents("invoice.read", registry_url="http://127.0.0.1:8000")
    with pytest.raises(Exception):
        discover_agents("invoice.read", registry_url="https://169.254.169.254")


def test_discover_agents_least_disclosure_and_pop_headers():
    priv_pem, _ = generate_keys()
    mock_res = MagicMock()
    mock_res.status_code = 200
    mock_res.json.return_value = {
        "agents": [
            {
                "agent_id": "creduent://acme.com/billing",
                "did": "did:creduent:acme.com:billing",
                "matched_capability": "invoice.read",
                "trust_level": "verified",
                "protocol": "mcp",
                "endpoint": "https://agents.acme.com/billing",
                "public_key": "ed25519:abc",
                "visibility": "fleet",
                "registry_id": "creduent://acme.com/registry",
            }
        ],
        "count": 1,
        "disclosure": "minimal",
        "federated_nodes": [{"registry_id": "creduent://node1/registry"}],
    }

    with patch("requests.get", return_value=mock_res) as mock_get:
        res = discover_agents(
            "invoice.read",
            registry_url="https://creduent.idevsec.com",
            protocol="mcp",
            federated=True,
            agent_id="creduent://acme.com/caller",
            private_key=priv_pem,
        )

    assert isinstance(res, CapabilityDiscoveryResult)
    assert res.count == 1
    assert res.disclosure == "minimal"
    assert len(res.federated_nodes) == 1
    assert isinstance(res.agents[0], LeastDisclosureAgent)
    assert res.agents[0].matched_capability == "invoice.read"
    assert res.agents[0].visibility == "fleet"

    called_url = mock_get.call_args[0][0]
    called_headers = mock_get.call_args[1]["headers"]
    assert "capability=invoice.read" in called_url
    assert "protocol=mcp" in called_url
    assert "federated=true" in called_url
    assert called_headers["X-Creduent-Agent"] == "creduent://acme.com/caller"
    assert "X-Creduent-PoP" in called_headers
    assert "X-Creduent-PoP-Timestamp" in called_headers

