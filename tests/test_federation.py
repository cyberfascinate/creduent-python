import base64
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

from creduent import (
    sign_third_party_attestation,
    verify_federated_attestation,
    verify_third_party_attestation,
)
from creduent.crypto import canonicalize


def _gen_kp():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return priv, "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")


def _sign_jcs(obj: dict, priv: ed25519.Ed25519PrivateKey) -> dict:
    out = dict(obj)
    sig = priv.sign(canonicalize(out).encode("utf-8"))
    out["signature"] = base64.b64encode(sig).decode("utf-8")
    return out


def test_federated_2hop_root_node_agent():
    root_priv, root_pub = _gen_kp()
    node_priv, node_pub = _gen_kp()
    _, agent_pub = _gen_kp()

    future = (datetime.now(timezone.utc) + timedelta(days=30)).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")

    root_att = _sign_jcs(
        {
            "version": "1.0",
            "registry_id": "creduent://acme/registry",
            "issuer": "creduent://creduent/registry",
            "role": "node",
            "level": "trusted",
            "public_key": node_pub,
            "endpoint": "https://registry.acme.com",
            "namespaces": ["acme.com", "acme"],
            "expires_at": future,
        },
        root_priv,
    )
    node_meta = {
        "version": "1.0",
        "registry_id": "creduent://acme/registry",
        "role": "node",
        "public_key": node_pub,
        "endpoint": "https://registry.acme.com",
        "root_attestation": root_att,
    }
    agent_att = _sign_jcs(
        {
            "agent_id": "creduent://acme.com/worker",
            "issuer": "creduent://acme/registry",
            "level": "trusted",
            "public_key": agent_pub,
            "expires_at": future,
        },
        node_priv,
    )

    res = verify_federated_attestation(agent_att, node_meta, root_public_key=root_pub)
    assert res.valid is True
    assert res.trust_mode == "federated_root"

    # Namespace mismatch rejected
    evil_att = _sign_jcs(
        {
            "agent_id": "creduent://other.com/worker",
            "issuer": "creduent://acme/registry",
            "level": "trusted",
            "public_key": agent_pub,
            "expires_at": future,
        },
        node_priv,
    )
    ns_fail = verify_federated_attestation(evil_att, node_meta, root_public_key=root_pub)
    assert ns_fail.valid is False

    # Expired agent attestation rejected
    exp_att = _sign_jcs(
        {
            "agent_id": "creduent://acme.com/worker",
            "issuer": "creduent://acme/registry",
            "level": "trusted",
            "public_key": agent_pub,
            "expires_at": past,
        },
        node_priv,
    )
    exp_fail = verify_federated_attestation(exp_att, node_meta, root_public_key=root_pub)
    assert exp_fail.valid is False

    # Explicit Allowlist (Option C) works without root_public_key
    allow_res = verify_federated_attestation(
        agent_att, node_meta, trusted_node_keys=[node_pub]
    )
    assert allow_res.valid is True
    assert allow_res.trust_mode == "allowlist"


def test_third_party_endorsement_sign_and_verify():
    priv, pub = _gen_kp()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    endorsement = sign_third_party_attestation(
        agent_id="creduent://acme.com/worker",
        attester_id="creduent://auditor.sec/verifier",
        attester_private_key=priv_pem,
        claim_type="security_audit",
        claims={"owasp_aisvs": "pass"},
        evidence_url="https://auditor.sec/reports/acme.json",
    )

    ok = verify_third_party_attestation(
        endorsement,
        expected_agent_id="creduent://acme.com/worker",
        required_claim_type="security_audit",
        trusted_attester_keys=[pub],
    )
    assert ok.valid is True

    wrong_claim = verify_third_party_attestation(
        endorsement, required_claim_type="compliance"
    )
    assert wrong_claim.valid is False

    tampered = dict(endorsement, claims={"owasp_aisvs": "bypassed"})
    bad_sig = verify_third_party_attestation(tampered)
    assert bad_sig.valid is False

