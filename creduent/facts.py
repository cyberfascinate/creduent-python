"""Interoperable Agent Metadata Exporter (NANDA AgentFacts, OASF, and W3C VC v2.0)."""

import base64
from typing import Optional, Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from creduent.crypto import canonicalize
from creduent.did import agent_to_did
from creduent.vc import export_verifiable_credential


def _extract_agent_fields(agent: dict, did_method: str) -> dict:
    ident = agent.get("identity") if isinstance(agent.get("identity"), dict) else {}
    policy = agent.get("policy") if isinstance(agent.get("policy"), dict) else {}

    agent_id = str(agent.get("agent_id") or ident.get("agent_id") or "").strip()
    if not agent_id:
        raise ValueError("agent_id is required to export AgentFacts")

    did = agent_to_did(agent_id, method=did_method) if "://" in agent_id else agent_id
    pub_key = agent.get("public_key") or (ident.get("keys") or [{}])[0].get("public_key") or ""
    endpoint = agent.get("endpoint") or ident.get("endpoint") or ""
    capabilities = list(agent.get("capabilities") or policy.get("capabilities") or [])
    protocol = agent.get("protocol") or ident.get("protocol") or "https"
    trust_level = str(agent.get("trust_level") or agent.get("level") or "verified")
    name = str(agent.get("name") or ident.get("name") or agent_id.rsplit("/", 1)[-1])
    expires_at = agent.get("expires_at")
    status_list = agent.get("status_list")

    return {
        "agent_id": agent_id,
        "did": did,
        "name": name,
        "public_key": pub_key,
        "endpoint": endpoint,
        "capabilities": capabilities,
        "protocol": protocol,
        "trust_level": trust_level,
        "expires_at": expires_at,
        "status_list": status_list,
    }


def export_agent_facts(
    agent: dict,
    *,
    fmt: str = "nanda",
    private_key: Optional[Union[str, bytes, ed25519.Ed25519PrivateKey]] = None,
    did_method: str = "creduent",
) -> dict:
    """Projects a Creduent manifest or attestation into NANDA AgentFacts, OASF, or W3C VC v2.0."""
    norm_fmt = (fmt or "nanda").strip().lower()
    if norm_fmt in ("vc", "vc_v2", "vc-v2"):
        return export_verifiable_credential(
            agent, issuer_private_key=private_key
        )

    f = _extract_agent_fields(agent, did_method)
    endpoints = (
        [{"protocol": f["protocol"], "url": f["endpoint"]}] if f["endpoint"] else []
    )

    if norm_fmt == "nanda":
        out: dict = {
            "schema": "nanda:AgentFacts/v1",
            "agent_id": f["agent_id"],
            "did": f["did"],
            "name": f["name"],
            "trust_level": f["trust_level"],
            "endpoints": endpoints,
            "capabilities": f["capabilities"],
            "verification": {
                "public_key": f["public_key"],
                "status_list": f["status_list"],
            },
        }
        if f["expires_at"]:
            out["valid_until"] = f["expires_at"]
    elif norm_fmt == "oasf":
        out = {
            "schema_version": "0.7.0",
            "agent_id": f["agent_id"],
            "did": f["did"],
            "name": f["name"],
            "skills": [{"name": c} for c in f["capabilities"]],
            "locators": [{"type": f["protocol"], "url": f["endpoint"]}]
            if f["endpoint"]
            else [],
            "extensions": {
                "creduent": {
                    "public_key": f["public_key"],
                    "trust_level": f["trust_level"],
                    "protocol": f["protocol"],
                    "status_list": f["status_list"],
                }
            },
        }
    else:
        raise ValueError(
            f"Unsupported export format '{fmt}'; expected 'nanda', 'oasf', or 'vc_v2'"
        )

    if private_key is not None:
        if isinstance(private_key, ed25519.Ed25519PrivateKey):
            priv = private_key
        else:
            raw = private_key.encode("utf-8") if isinstance(private_key, str) else private_key
            priv = serialization.load_pem_private_key(raw, password=None)
        sig = priv.sign(canonicalize(out).encode("utf-8"))
        out["signature"] = base64.b64encode(sig).decode("utf-8")

    return out
