"""
CREDUENT-005 Cross-Registry Root-and-Node Trust verification (Python SDK).

Verifies 2-hop Parent-and-Child trust chains:
  Root Registry (creduent.idevsec.com) -> Node Registry Attestation -> Agent Attestation
Supports Explicit Allowlist (Option C) fallback via `trusted_node_keys`.
"""

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Optional
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric import ed25519
import requests

from creduent.crypto import canonicalize
from creduent.sandbox import assert_safe_target_url

DEFAULT_ROOT_REGISTRY_ID = "creduent://creduent/registry"


@dataclass
class FederatedVerifyResult:
    valid: bool
    agent_id: str
    issuer: str
    role: str
    trust_mode: str
    reason: str


def _parse_iso_utc(ts: Any) -> Optional[datetime]:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _verify_jcs_ed25519(payload: Dict[str, Any], public_key_str: str) -> bool:
    if not isinstance(payload, dict) or not isinstance(public_key_str, str):
        return False
    if not public_key_str.startswith("ed25519:"):
        return False
    sig_b64 = payload.get("signature")
    if not isinstance(sig_b64, str) or not sig_b64:
        return False
    if sig_b64.startswith("ed25519:"):
        sig_b64 = sig_b64.split(":", 1)[1]
    try:
        pub_bytes = base64.b64decode(public_key_str.split(":", 1)[1])
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        sig_bytes = base64.b64decode(sig_b64)
        body = {k: v for k, v in payload.items() if k != "signature"}
        canonical_bytes = canonicalize(body).encode("utf-8")
        pub_key.verify(sig_bytes, canonical_bytes)
        return True
    except Exception:
        return False


def _extract_agent_namespace(agent_id: str) -> str:
    parsed = urlparse(agent_id.strip())
    return (parsed.netloc or "").lower()


def verify_federated_attestation(
    agent_attestation: Dict[str, Any],
    node_metadata: Dict[str, Any],
    root_public_key: Optional[str] = None,
    expected_root_registry_id: str = DEFAULT_ROOT_REGISTRY_ID,
    trusted_node_keys: Optional[Iterable[str]] = None,
) -> FederatedVerifyResult:
    """
    Verifies a CREDUENT-005 federated attestation chain:
    Root Registry -> Node Registry (root_attestation) -> Agent Attestation.
    """
    agent_id = str(agent_attestation.get("agent_id", ""))
    issuer = str(agent_attestation.get("issuer", ""))
    registry_id = str(node_metadata.get("registry_id", ""))
    role = str(node_metadata.get("role", "")).lower()
    node_pubkey = str(node_metadata.get("public_key", ""))

    def fail(reason: str, trust_mode: str = "rejected") -> FederatedVerifyResult:
        return FederatedVerifyResult(
            valid=False,
            agent_id=agent_id,
            issuer=issuer,
            role=role,
            trust_mode=trust_mode,
            reason=reason,
        )

    if not agent_id or not issuer or not registry_id:
        return fail("Missing agent_id, issuer, or registry_id")
    if issuer != registry_id:
        return fail(f"Issuer '{issuer}' does not match node registry_id '{registry_id}'")
    if not node_pubkey.startswith("ed25519:"):
        return fail("Node public_key must use 'ed25519:<base64>' format")

    endpoint = node_metadata.get("endpoint")
    if endpoint is not None:
        try:
            assert_safe_target_url(str(endpoint))
        except ValueError as exc:
            return fail(str(exc))

    allowlist = set(trusted_node_keys or [])
    now = datetime.now(timezone.utc)

    if role == "root":
        if node_pubkey in allowlist:
            trust_mode = "allowlist"
        elif root_public_key and node_pubkey == root_public_key:
            trust_mode = "root"
        else:
            return fail("Root registry public_key does not match expected root_public_key")
    elif role == "node":
        if node_pubkey in allowlist:
            trust_mode = "allowlist"
        else:
            if not root_public_key:
                return fail("root_public_key is required to verify a federated node")
            root_att = node_metadata.get("root_attestation")
            if not isinstance(root_att, dict):
                return fail("Missing root_attestation on node metadata")
            if root_att.get("issuer") != expected_root_registry_id:
                return fail("root_attestation issuer does not match expected Root Registry")
            if root_att.get("registry_id") != registry_id:
                return fail("root_attestation registry_id mismatch")
            if root_att.get("public_key") != node_pubkey:
                return fail("root_attestation public_key mismatch")
            root_exp = _parse_iso_utc(root_att.get("expires_at"))
            if not root_exp or root_exp <= now:
                return fail("root_attestation is expired or has invalid expires_at")
            if not _verify_jcs_ed25519(root_att, root_public_key):
                return fail("Invalid root_attestation signature")
            namespaces = root_att.get("namespaces") or []
            if namespaces:
                ns = _extract_agent_namespace(agent_id)
                allowed_ns = {str(n).lower() for n in namespaces}
                if ns not in allowed_ns:
                    return fail(
                        f"Agent namespace '{ns}' is not authorized by node namespaces {sorted(allowed_ns)}"
                    )
            trust_mode = "federated_root"
    else:
        return fail(f"Unsupported registry role '{role}'")

    agent_exp = _parse_iso_utc(agent_attestation.get("expires_at"))
    if not agent_exp or agent_exp <= now:
        return fail("Agent attestation is expired or has invalid expires_at", trust_mode)

    if not _verify_jcs_ed25519(agent_attestation, node_pubkey):
        return fail("Invalid agent attestation signature", trust_mode)

    return FederatedVerifyResult(
        valid=True,
        agent_id=agent_id,
        issuer=issuer,
        role=role,
        trust_mode=trust_mode,
        reason="ok",
    )


def fetch_registry_metadata(registry_url: str, timeout: int = 10) -> Dict[str, Any]:
    """Fetches `/.well-known/creduent-registry.json` with SSRF target validation."""
    safe_base = assert_safe_target_url(registry_url).rstrip("/")
    url = f"{safe_base}/.well-known/creduent-registry.json"
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()
    return resp.json()


@dataclass
class ThirdPartyAttestationResult:
    valid: bool
    agent_id: str
    attester_id: str
    claim_type: str
    reason: str


def sign_third_party_attestation(
    agent_id: str,
    attester_id: str,
    attester_private_key: str,
    claim_type: str,
    claims: Dict[str, Any],
    attester_public_key: Optional[str] = None,
    evidence_url: Optional[str] = None,
    ttl_days: int = 90,
) -> Dict[str, Any]:
    """Signs a CREDUENT-005 third-party endorsement bound to an agent_id."""
    from datetime import timedelta
    from cryptography.hazmat.primitives import serialization

    if evidence_url:
        assert_safe_target_url(evidence_url)

    priv_key = serialization.load_pem_private_key(
        attester_private_key.encode("utf-8"), password=None
    )
    if not isinstance(priv_key, ed25519.Ed25519PrivateKey):
        raise ValueError("attester_private_key must be an Ed25519 PEM private key")

    if not attester_public_key:
        pub_raw = priv_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
        )
        attester_public_key = "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")

    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=ttl_days)
    endorsement: Dict[str, Any] = {
        "version": "1.0",
        "agent_id": agent_id,
        "attester_id": attester_id,
        "attester_public_key": attester_public_key,
        "claim_type": claim_type,
        "claims": dict(claims),
        "issued_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": expires.isoformat(timespec="seconds").replace("+00:00", "Z"),
    }
    if evidence_url:
        endorsement["evidence_url"] = evidence_url

    sig_bytes = priv_key.sign(canonicalize(endorsement).encode("utf-8"))
    endorsement["signature"] = base64.b64encode(sig_bytes).decode("utf-8")
    return endorsement


def verify_third_party_attestation(
    endorsement: Dict[str, Any],
    expected_agent_id: Optional[str] = None,
    required_claim_type: Optional[str] = None,
    trusted_attester_keys: Optional[Iterable[str]] = None,
) -> ThirdPartyAttestationResult:
    """Verifies a third-party federated endorsement signature, expiry, and bindings."""
    agent_id = str(endorsement.get("agent_id", ""))
    attester_id = str(endorsement.get("attester_id", ""))
    claim_type = str(endorsement.get("claim_type", ""))
    attester_pub = str(endorsement.get("attester_public_key", ""))

    def fail(reason: str) -> ThirdPartyAttestationResult:
        return ThirdPartyAttestationResult(
            valid=False,
            agent_id=agent_id,
            attester_id=attester_id,
            claim_type=claim_type,
            reason=reason,
        )

    if not agent_id or not attester_id or not claim_type:
        return fail("Missing agent_id, attester_id, or claim_type")
    if expected_agent_id and agent_id != expected_agent_id:
        return fail(f"Endorsement agent_id '{agent_id}' does not match '{expected_agent_id}'")
    if required_claim_type and claim_type != required_claim_type:
        return fail(f"Endorsement claim_type '{claim_type}' does not match '{required_claim_type}'")
    if trusted_attester_keys is not None and attester_pub not in set(trusted_attester_keys):
        return fail("Attester public key is not in trusted_attester_keys")

    ev_url = endorsement.get("evidence_url")
    if ev_url:
        try:
            assert_safe_target_url(str(ev_url))
        except ValueError as exc:
            return fail(str(exc))

    exp_dt = _parse_iso_utc(endorsement.get("expires_at"))
    if not exp_dt or exp_dt <= datetime.now(timezone.utc):
        return fail("Endorsement is expired or has invalid expires_at")

    if not _verify_jcs_ed25519(endorsement, attester_pub):
        return fail("Invalid third-party attestation signature")

    return ThirdPartyAttestationResult(
        valid=True,
        agent_id=agent_id,
        attester_id=attester_id,
        claim_type=claim_type,
        reason="ok",
    )


