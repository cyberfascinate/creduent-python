"""CREDUENT-013 Ephemeral Subagent Pointer creation and fail-closed verification."""

import base64
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import List, Optional, Sequence, Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from creduent.crypto import canonicalize

MAX_EPHEMERAL_TTL_SECONDS = 3600


@dataclass
class EphemeralVerifyResult:
    """Result of verifying a CREDUENT-013 Ephemeral Subagent Pointer."""

    valid: bool
    parent_agent_id: str = ""
    subagent_id: str = ""
    subagent_public_key: str = ""
    capabilities: List[str] = field(default_factory=list)
    expires_at: str = ""
    reason: str = ""


def _load_private_key(
    key: Union[str, bytes, ed25519.Ed25519PrivateKey],
) -> ed25519.Ed25519PrivateKey:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key
    raw_bytes = key.encode("utf-8") if isinstance(key, str) else key
    loaded = serialization.load_pem_private_key(raw_bytes, password=None)
    if not isinstance(loaded, ed25519.Ed25519PrivateKey):
        raise ValueError("Parent key must be Ed25519")
    return loaded


def _load_public_key(key_str: str) -> ed25519.Ed25519PublicKey:
    s = (key_str or "").strip()
    if "-----BEGIN PUBLIC KEY-----" in s:
        loaded = serialization.load_pem_public_key(s.encode("utf-8"))
        if not isinstance(loaded, ed25519.Ed25519PublicKey):
            raise ValueError("Not an Ed25519 public key")
        return loaded
    if not s.startswith("ed25519:"):
        raise ValueError("Public key must start with ed25519:")
    raw = base64.b64decode(s.split(":", 1)[1])
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def create_ephemeral_pointer(
    parent_agent_id: str,
    parent_private_key: Union[str, bytes, ed25519.Ed25519PrivateKey],
    subagent_public_key: str,
    capabilities: Sequence[str],
    *,
    ttl_seconds: int = 900,
    nonce: Optional[str] = None,
    delegation_token: Optional[dict] = None,
    max_ttl_seconds: int = MAX_EPHEMERAL_TTL_SECONDS,
) -> dict:
    """Creates and signs a short-lived CREDUENT-013 Ephemeral Subagent Pointer."""
    if not parent_agent_id or "://" not in parent_agent_id:
        raise ValueError("parent_agent_id must be a valid Creduent URI")
    if not subagent_public_key.startswith("ed25519:"):
        raise ValueError("subagent_public_key must start with ed25519:")
    if ttl_seconds <= 0 or ttl_seconds > max_ttl_seconds:
        raise ValueError(f"ttl_seconds must be between 1 and {max_ttl_seconds}")

    priv = _load_private_key(parent_private_key)
    tag = (nonce or secrets.token_hex(8)).strip()
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(seconds=ttl_seconds)

    payload = {
        "version": "1.0",
        "type": "EphemeralSubagentPointer",
        "parent_agent_id": parent_agent_id.strip(),
        "subagent_id": f"{parent_agent_id.strip().split('#', 1)[0]}#ephemeral:{tag}",
        "subagent_public_key": subagent_public_key.strip(),
        "capabilities": list(capabilities),
        "issued_at": now_dt.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": exp_dt.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "ttl_seconds": int(ttl_seconds),
        "nonce": tag,
    }
    if delegation_token is not None:
        payload["delegation_token"] = delegation_token
    sig = priv.sign(canonicalize(payload).encode("utf-8"))
    payload["signature"] = base64.b64encode(sig).decode("utf-8")
    return payload


def verify_ephemeral_pointer(
    pointer: dict,
    parent_public_key: str,
    *,
    parent_capabilities: Optional[Sequence[str]] = None,
    parent_revoked: bool = False,
    require_dnssec: bool = False,
    parent_dnssec_verified: Optional[bool] = None,
    expected_subagent_id: Optional[str] = None,
    required_capability: Optional[str] = None,
    max_ttl_seconds: int = MAX_EPHEMERAL_TTL_SECONDS,
    now: Optional[datetime] = None,
) -> EphemeralVerifyResult:
    """Verifies a CREDUENT-013 Ephemeral Subagent Pointer fail-closed."""
    parent_id = str(pointer.get("parent_agent_id", ""))
    sub_id = str(pointer.get("subagent_id", ""))
    sub_pub = str(pointer.get("subagent_public_key", ""))
    caps = list(pointer.get("capabilities") or [])
    exp_str = str(pointer.get("expires_at", ""))

    def fail(reason: str) -> EphemeralVerifyResult:
        return EphemeralVerifyResult(
            valid=False,
            parent_agent_id=parent_id,
            subagent_id=sub_id,
            subagent_public_key=sub_pub,
            capabilities=caps,
            expires_at=exp_str,
            reason=reason,
        )

    if parent_revoked:
        return fail("Parent attestation is revoked")
    if require_dnssec and parent_dnssec_verified is not True:
        return fail("Parent domain DNSSEC verification required")
    if pointer.get("type") != "EphemeralSubagentPointer":
        return fail("Invalid pointer type")
    if not parent_id or not sub_id.startswith(f"{parent_id.split('#', 1)[0]}#ephemeral:"):
        return fail("subagent_id must be anchored to parent_agent_id#ephemeral:")
    if expected_subagent_id and sub_id != expected_subagent_id:
        return fail("subagent_id mismatch")
    if not sub_pub.startswith("ed25519:"):
        return fail("Invalid subagent_public_key")

    try:
        issued_dt = datetime.fromisoformat(str(pointer.get("issued_at", "")).replace("Z", "+00:00"))
        expires_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
    except Exception:
        return fail("Invalid issued_at or expires_at timestamp")

    now_dt = now or datetime.now(timezone.utc)
    if expires_dt <= now_dt:
        return fail("Ephemeral pointer expired")

    ttl = (expires_dt - issued_dt).total_seconds()
    decl_ttl = pointer.get("ttl_seconds")
    if ttl <= 0 or ttl > max_ttl_seconds or (decl_ttl is not None and (decl_ttl <= 0 or decl_ttl > max_ttl_seconds)):
        return fail(f"Ephemeral pointer TTL exceeds maximum ({max_ttl_seconds}s)")

    if parent_capabilities is not None:
        allowed = {str(c) for c in parent_capabilities}
        if "*" not in allowed and not set(caps).issubset(allowed):
            return fail("Privilege escalation: subagent capabilities exceed parent capabilities")

    if required_capability and required_capability not in caps and "*" not in caps:
        return fail(f"Required capability '{required_capability}' missing")

    sig_b64 = str(pointer.get("signature", ""))
    if not sig_b64:
        return fail("Missing signature")

    unsigned = {k: v for k, v in pointer.items() if k != "signature"}
    try:
        pub = _load_public_key(parent_public_key)
        pub.verify(base64.b64decode(sig_b64), canonicalize(unsigned).encode("utf-8"))
    except Exception as exc:
        return fail(f"Signature verification failed: {exc}")

    cdt = pointer.get("delegation_token")
    if cdt is not None:
        from creduent.delegation import verify_delegation_chain

        cdt_res = verify_delegation_chain(
            [cdt],
            issuer_public_keys={parent_id: parent_public_key},
            required_action=required_capability,
        )
        if not getattr(cdt_res, "valid", False):
            return fail(
                f"CDT delegation invalid: {getattr(cdt_res, 'reason', 'verification failed')}"
            )
        if cdt.get("delegate_public_key") and cdt.get("delegate_public_key") != sub_pub:
            return fail("CDT delegate_public_key does not match subagent_public_key")

    return EphemeralVerifyResult(
        valid=True,
        parent_agent_id=parent_id,
        subagent_id=sub_id,
        subagent_public_key=sub_pub,
        capabilities=caps,
        expires_at=exp_str,
        reason="ok",
    )


def resolve_ephemeral_pointer(
    pointer: dict,
    *,
    allow_localhost: bool = False,
    require_dnssec: bool = True,
    expected_subagent_id: Optional[str] = None,
    required_capability: Optional[str] = None,
    max_ttl_seconds: int = MAX_EPHEMERAL_TTL_SECONDS,
) -> EphemeralVerifyResult:
    """Resolves parent identity + DNSSEC status and verifies a CREDUENT-013 pointer end-to-end."""
    from creduent.verify import verify

    parent_id = str(pointer.get("parent_agent_id", "")).strip()
    sub_id = str(pointer.get("subagent_id", ""))
    sub_pub = str(pointer.get("subagent_public_key", ""))
    caps = list(pointer.get("capabilities") or [])
    exp_str = str(pointer.get("expires_at", ""))

    if not parent_id:
        return EphemeralVerifyResult(
            valid=False,
            parent_agent_id="",
            subagent_id=sub_id,
            subagent_public_key=sub_pub,
            capabilities=caps,
            expires_at=exp_str,
            reason="Missing parent_agent_id",
        )

    parent_res = verify(parent_id, allow_localhost=allow_localhost)
    if not parent_res.valid:
        return EphemeralVerifyResult(
            valid=False,
            parent_agent_id=parent_id,
            subagent_id=sub_id,
            subagent_public_key=sub_pub,
            capabilities=caps,
            expires_at=exp_str,
            reason=f"Parent verification failed: {parent_res.error or 'invalid parent'}",
        )

    return verify_ephemeral_pointer(
        pointer,
        parent_res.public_key,
        parent_capabilities=parent_res.capabilities,
        parent_revoked=False,
        require_dnssec=require_dnssec,
        parent_dnssec_verified=bool(parent_res.dnssec_verified),
        expected_subagent_id=expected_subagent_id,
        required_capability=required_capability,
        max_ttl_seconds=max_ttl_seconds,
    )

