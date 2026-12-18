"""
Creduent Protocol SDK - MCP Marketplace Verification Integration
Verifies Official MCP Registry `server.json` / `mcp.json` (`x-creduent`) listings.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from creduent.verify import verify, verify_tool_schema_pin


@dataclass
class McpMarketplaceVerifyResult:
    """Result of verifying an MCP Marketplace listing against Creduent."""

    verified: bool
    trust_tier: str
    agent_id: Optional[str] = None
    domain: Optional[str] = None
    badge_url: Optional[str] = None
    resolver_url: Optional[str] = None
    tool_schema_valid: Optional[bool] = None
    reasons: List[str] = field(default_factory=list)


def build_mcp_marketplace_metadata(
    agent_id: str,
    domain: str,
    tool_schema_hash: Optional[str] = None,
    registry_base_url: str = "https://creduent.idevsec.com",
) -> Dict[str, Any]:
    """Build an `x-creduent` extension block for MCP Marketplace `server.json` / `mcp.json`."""
    base = registry_base_url.rstrip("/")
    clean_path = agent_id.replace("creduent://", "", 1).replace("agent://", "", 1)
    out: Dict[str, Any] = {
        "agent_id": agent_id,
        "domain": domain,
        "well_known_url": f"https://{domain}/.well-known/creduent.json",
        "badge_url": f"{base}/badge/{clean_path}.svg",
        "resolver_url": f"{base}/resolver?uri={quote(agent_id, safe='')}",
    }
    if tool_schema_hash:
        out["tool_schema_hash"] = tool_schema_hash
    return out


def verify_mcp_marketplace_server(
    server_metadata: Dict[str, Any],
    manifest: Dict[str, Any],
    observed_tools: Optional[List[Dict[str, Any]]] = None,
    registry_base_url: str = "https://creduent.idevsec.com",
) -> McpMarketplaceVerifyResult:
    """Verify an MCP Marketplace server listing against its signed Creduent manifest."""
    ext = (server_metadata or {}).get("x-creduent")
    if not isinstance(ext, dict) or not ext.get("agent_id") or not ext.get("domain"):
        return McpMarketplaceVerifyResult(
            verified=False,
            trust_tier="unverified",
            reasons=["Missing x-creduent.agent_id or x-creduent.domain metadata."],
        )

    agent_id = str(ext["agent_id"])
    domain = str(ext["domain"])
    base = registry_base_url.rstrip("/")
    clean_path = agent_id.replace("creduent://", "", 1).replace("agent://", "", 1)
    badge_url = ext.get("badge_url") or f"{base}/badge/{clean_path}.svg"
    resolver_url = ext.get("resolver_url") or f"{base}/resolver?uri={quote(agent_id, safe='')}"

    verify_res = verify(manifest, use_cache=False)
    if not verify_res.valid:
        return McpMarketplaceVerifyResult(
            verified=False,
            trust_tier="rejected",
            agent_id=agent_id,
            domain=domain,
            badge_url=badge_url,
            resolver_url=resolver_url,
            reasons=[f"Manifest signature verification failed: {verify_res.error or 'invalid'}"],
        )

    if verify_res.agent_id and verify_res.agent_id != agent_id:
        return McpMarketplaceVerifyResult(
            verified=False,
            trust_tier="rejected",
            agent_id=agent_id,
            domain=domain,
            badge_url=badge_url,
            resolver_url=resolver_url,
            reasons=[f"Manifest agent_id '{verify_res.agent_id}' does not match listing '{agent_id}'."],
        )

    tool_schema_valid: Optional[bool] = None
    reasons: List[str] = []
    if observed_tools is not None:
        pin_ok, pin_err = verify_tool_schema_pin(manifest, observed_tools)
        tool_schema_valid = pin_ok
        if not pin_ok:
            return McpMarketplaceVerifyResult(
                verified=False,
                trust_tier="rejected",
                agent_id=agent_id,
                domain=domain,
                badge_url=badge_url,
                resolver_url=resolver_url,
                tool_schema_valid=False,
                reasons=[pin_err or "MCP tool schema pin mismatch (possible rug-pull)."],
            )
        reasons.append("MCP tool schema pin verified")

    reasons.append("Creduent Ed25519 manifest verified")
    return McpMarketplaceVerifyResult(
        verified=True,
        trust_tier="verified",
        agent_id=agent_id,
        domain=domain,
        badge_url=badge_url,
        resolver_url=resolver_url,
        tool_schema_valid=tool_schema_valid,
        reasons=reasons,
    )
