from creduent import (
    build_token_exchange_request,
    export_cimd_metadata,
    generate_keys,
    issue_enterprise_jwt,
    verify_enterprise_jwt,
)


def test_rfc8693_token_exchange_and_cimd():
    priv_pem, pub_key = generate_keys()

    req = build_token_exchange_request(
        subject_token="cdt-token-123",
        audience="https://api.enterprise.internal",
        scope=["invoice.read", "audit.log"],
    )
    assert req["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    assert req["scope"] == "invoice.read audit.log"

    jwt = issue_enterprise_jwt(
        issuer="https://creduent.idevsec.com",
        subject="mailto:alice@acme.com",
        audience="https://api.enterprise.internal",
        scopes=["invoice.read", "audit.log"],
        private_key=priv_pem,
        kid="creduent://acme.com/bridge",
        actor_chain=[
            "creduent://acme.com/orchestrator",
            "creduent://acme.com/subagent",
        ],
    )

    res = verify_enterprise_jwt(
        token=jwt,
        public_key=pub_key,
        audience="https://api.enterprise.internal",
        issuer="https://creduent.idevsec.com",
    )
    assert res.valid is True
    assert res.subject == "mailto:alice@acme.com"
    assert res.scopes == ["invoice.read", "audit.log"]
    assert res.actor_chain == [
        "creduent://acme.com/orchestrator",
        "creduent://acme.com/subagent",
    ]

    bad_aud = verify_enterprise_jwt(token=jwt, public_key=pub_key, audience="https://wrong.internal")
    assert bad_aud.valid is False
    assert bad_aud.error_code == "JWT_AUDIENCE_MISMATCH"

    cimd = export_cimd_metadata(
        creduent_uri="creduent://acme.com/orchestrator",
        client_id="https://acme.com/.well-known/creduent-oauth.json",
        client_name="Acme Orchestrator",
        public_key=pub_key,
        redirect_uris=["https://acme.com/oauth/callback"],
        scopes=["invoice.read"],
    )
    assert cimd["token_endpoint_auth_method"] == "private_key_jwt"
    assert cimd["jwks"]["keys"][0]["kty"] == "OKP"
    assert cimd["jwks"]["keys"][0]["crv"] == "Ed25519"
