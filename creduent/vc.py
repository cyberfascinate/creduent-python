"""
CREDUENT-011 W3C Verifiable Credential v2.0 Export & Verification (Python SDK).
"""

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from creduent.crypto import canonicalize
from creduent.did import agent_to_did

W3C_VC_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2"


@dataclass
class VcVerifyResult:
    valid: bool
    issuer: str
    subject_id: str
    reason: str


def _to_b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _from_proof_value(pv: str) -> bytes:
    if pv.startswith("u"):
        s = pv[1:]
        return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))
    if pv.startswith("ed25519:"):
        return base64.b64decode(pv.split(":", 1)[1])
    return base64.b64decode(pv)


def export_verifiable_credential(
    record: Dict[str, Any],
    issuer_private_key: Optional[str] = None,
    status_list_base_url: str = "https://creduent.idevsec.com",
) -> Dict[str, Any]:
    """
    Exports a Creduent attestation or third-party endorsement into a
    W3C Verifiable Credential v2.0 JSON-LD document.
    """
    agent_id = str(record.get("agent_id", ""))
    is_endorsement = bool(record.get("attester_id"))
    raw_issuer = str(
        record.get("attester_id")
        if is_endorsement
        else record.get("issuer", "creduent://creduent/registry")
    )

    issuer_did = agent_to_did(raw_issuer) if "://" in raw_issuer else raw_issuer
    subject_did = agent_to_did(agent_id) if "://" in agent_id else agent_id
    cred_type = "CreduentEndorsementCredential" if is_endorsement else "CreduentAgentCredential"

    subject: Dict[str, Any] = {
        "id": subject_did,
        "agent_id": agent_id,
    }
    for field in [
        "domain",
        "level",
        "public_key",
        "capabilities",
        "owner",
        "endpoint",
        "claim_type",
        "claims",
        "evidence_url",
        "attester_public_key",
    ]:
        if field in record and record[field] is not None:
            subject[field] = record[field]

    vc: Dict[str, Any] = {
        "@context": [W3C_VC_V2_CONTEXT],
        "type": ["VerifiableCredential", cred_type],
        "issuer": issuer_did,
        "credentialSubject": subject,
    }
    if record.get("issued_at"):
        vc["validFrom"] = record["issued_at"]
    if record.get("expires_at"):
        vc["validUntil"] = record["expires_at"]

    sl = record.get("status_list")
    if isinstance(sl, dict) and sl.get("id") is not None and sl.get("index") is not None:
        base = status_list_base_url.rstrip("/")
        sl_url = sl.get("url") or f"{base}/statuslist/{sl['id']}"
        vc["credentialStatus"] = {
            "id": f"{sl_url}#{sl['index']}",
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": str(sl["index"]),
            "statusListCredential": sl_url,
        }

    if issuer_private_key:
        priv = serialization.load_pem_private_key(
            issuer_private_key.encode("utf-8"), password=None
        )
        if not isinstance(priv, ed25519.Ed25519PrivateKey):
            raise ValueError("issuer_private_key must be an Ed25519 private key")
        sig = priv.sign(canonicalize(vc).encode("utf-8"))
        vc["proof"] = {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": f"{issuer_did}#key-1",
            "proofPurpose": "assertionMethod",
            "created": datetime.now(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "proofValue": "u" + _to_b64url_nopad(sig),
        }
    elif record.get("signature"):
        vc["evidence"] = [
            {
                "type": "CreduentNativeSignature",
                "signature": record["signature"],
            }
        ]

    return vc


def verify_verifiable_credential(
    vc: Dict[str, Any],
    issuer_public_key: str,
) -> VcVerifyResult:
    """Verifies a W3C VC v2.0 document's context, validUntil, and eddsa-jcs-2022 proof."""
    issuer = str(vc.get("issuer", ""))
    subject = vc.get("credentialSubject") or {}
    subject_id = str(subject.get("id", "")) if isinstance(subject, dict) else ""

    def fail(reason: str) -> VcVerifyResult:
        return VcVerifyResult(valid=False, issuer=issuer, subject_id=subject_id, reason=reason)

    ctx = vc.get("@context")
    if not isinstance(ctx, list) or W3C_VC_V2_CONTEXT not in ctx:
        return fail("Missing W3C VC v2 @context")

    if not issuer_public_key.startswith("ed25519:"):
        return fail("issuer_public_key must use 'ed25519:<base64>' format")

    valid_until = vc.get("validUntil")
    if isinstance(valid_until, str) and valid_until.strip():
        try:
            dt = datetime.fromisoformat(valid_until.strip().replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if dt <= datetime.now(timezone.utc):
                return fail("Verifiable Credential validUntil is expired")
        except Exception:
            return fail("Invalid validUntil timestamp")
    else:
        return fail("Missing validUntil timestamp")

    proof = vc.get("proof")
    if not isinstance(proof, dict) or not proof.get("proofValue"):
        return fail("Missing DataIntegrityProof proofValue")

    try:
        pub_bytes = base64.b64decode(issuer_public_key.split(":", 1)[1])
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        sig_bytes = _from_proof_value(str(proof["proofValue"]))
        body = {k: v for k, v in vc.items() if k != "proof"}
        pub_key.verify(sig_bytes, canonicalize(body).encode("utf-8"))
    except Exception:
        return fail("Invalid eddsa-jcs-2022 proof signature")

    return VcVerifyResult(valid=True, issuer=issuer, subject_id=subject_id, reason="ok")

