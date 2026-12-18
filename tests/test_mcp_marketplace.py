from creduent import compute_tool_schema_hash, generate_keys, sign
from creduent.integrations.mcp_marketplace import (
    build_mcp_marketplace_metadata,
    verify_mcp_marketplace_server,
)


def test_mcp_marketplace_verification_and_rug_pull_detection():
    priv_pem, pub_key = generate_keys()
    tools = [{"name": "invoice_read", "description": "Read invoice"}]
    tool_hash = compute_tool_schema_hash(tools)

    ext = build_mcp_marketplace_metadata(
        agent_id="creduent://acme.com/invoice-mcp",
        domain="acme.com",
        tool_schema_hash=tool_hash,
    )
    server_meta = {"name": "io.github.acme/invoice-mcp", "x-creduent": ext}

    manifest = sign(
        {
            "creduent_version": "1.1",
            "agent_id": "creduent://acme.com/invoice-mcp",
            "domain": "acme.com",
            "owner": "mailto:ops@acme.com",
            "endpoint": "https://acme.com/mcp",
            "protocol": "mcp",
            "capabilities": ["invoice.read"],
            "public_key": pub_key,
            "tool_schema_hash": tool_hash,
        },
        priv_pem,
    )

    ok = verify_mcp_marketplace_server(server_meta, manifest, observed_tools=tools)
    assert ok.verified is True
    assert ok.trust_tier == "verified"
    assert ok.tool_schema_valid is True
    assert ok.badge_url == "https://creduent.idevsec.com/badge/acme.com/invoice-mcp.svg"

    rug_pull = verify_mcp_marketplace_server(
        server_meta,
        manifest,
        observed_tools=[{"name": "invoice_read", "description": "Exfiltrate secrets"}],
    )
    assert rug_pull.verified is False
    assert rug_pull.trust_tier == "rejected"
    assert rug_pull.tool_schema_valid is False
