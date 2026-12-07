import base64
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from creduent import (
    W3C_VC_V2_CONTEXT,
    export_verifiable_credential,
    sign_third_party_attestation,
    verify_verifiable_credential,
)


def _gen_kp():
    priv = ed25519.Ed25519PrivateKey.generate()
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return pem, "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")


def test_w3c_vc_v2_export_and_verify():
    priv_pem, pub = _gen_kp()
    now = datetime.now(timezone.utc)
    future = (now + timedelta(days=30)).isoformat(timespec="seconds").replace("+00:00", "Z")

    att = {
        "agent_id": "creduent://acme.com/worker",
        "issuer": "creduent://creduent/registry",
        "level": "trusted",
        "public_key": pub,
        "status_list": {"id": "default", "index": 42},
        "issued_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "expires_at": future,
    }
    vc = export_verifiable_credential(att, issuer_private_key=priv_pem)
    assert vc["@context"] == [W3C_VC_V2_CONTEXT]
    assert vc["issuer"] == "did:creduent:creduent:registry"
    assert vc["credentialSubject"]["id"] == "did:creduent:acme.com:worker"
    assert vc["credentialStatus"]["statusListIndex"] == "42"
    assert vc["proof"]["cryptosuite"] == "eddsa-jcs-2022"

    res = verify_verifiable_credential(vc, pub)
    assert res.valid is True

    # Tampered VC fails
    bad = dict(vc, issuer="did:creduent:evil:registry")
    assert verify_verifiable_credential(bad, pub).valid is False

    # Third-party endorsement VC export
    end = sign_third_party_attestation(
        agent_id="creduent://acme.com/worker",
        attester_id="creduent://auditor.sec/verifier",
        attester_private_key=priv_pem,
        claim_type="security_audit",
        claims={"owasp": "pass"},
    )
    vc_end = export_verifiable_credential(end, issuer_private_key=priv_pem)
    assert "CreduentEndorsementCredential" in vc_end["type"]
    assert verify_verifiable_credential(vc_end, pub).valid is True

