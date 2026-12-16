import base64
import json
from creduent import (
    AgentPolicyObject,
    PolicyRule,
    generate_keys,
    sign_delegation,
    sign_http_request,
    sign_pop_header,
)
from creduent.integrations.gateway import verify_gateway_request


def test_zero_trust_gateway_enforces_rfc9421_cdt_pop_and_scopes_api_key():
    orch_priv, orch_pub = generate_keys()
    sub_priv, sub_pub = generate_keys()
    orch_uri = "creduent://acme.com/orchestrator"
    sub_uri = "creduent://acme.com/subagent"
    url = "https://gateway.acme.com/v1/tools"
    body = b'{"tool":"invoice.read"}'

    cdt = sign_delegation(
        delegator_private_key=orch_priv,
        delegator_uri=orch_uri,
        delegate_uri=sub_uri,
        delegate_public_key=sub_pub,
        constraints={"allowed_capabilities": ["invoice.read"], "allowed_actions": ["invoice.read"]},
    )
    pop_sig, pop_ts = sign_pop_header(
        delegate_private_key=sub_priv,
        http_method="POST",
        uri_path="/v1/tools",
        token_id=cdt["token_id"],
    )
    sig_headers = sign_http_request(
        method="POST",
        url=url,
        private_key=sub_priv,
        keyid=sub_uri,
        body=body,
    )

    policy = AgentPolicyObject(
        policy_id="gw-1",
        require_http_signature=True,
        require_delegation=True,
        min_trust_level="verified",
        allowed_namespaces=["acme.com"],
        rules=[
            PolicyRule(
                id="allow-invoice",
                effect="allow",
                actions=["invoice.read"],
                required_capabilities=["invoice.read"],
            )
        ],
    )

    headers = {
        **sig_headers,
        "X-Creduent-CDT": base64.b64encode(json.dumps(cdt).encode("utf-8")).decode("ascii"),
        "X-Creduent-PoP": pop_sig,
        "X-Creduent-PoP-Timestamp": pop_ts,
    }
    trusted = {orch_uri: orch_pub, sub_uri: sub_pub}

    res = verify_gateway_request(
        method="POST",
        url=url,
        headers=headers,
        action="invoice.read",
        policy=policy,
        body=body,
        trusted_public_keys=trusted,
        api_key_broker=lambda _agent, caps: "sk-scoped-ro-123" if "invoice.read" in caps else None,
    )
    assert res.allowed is True
    assert res.status_code == 200
    assert res.scoped_api_key == "sk-scoped-ro-123"
    assert res.scoped_capabilities == ["invoice.read"]

    denied = verify_gateway_request(
        method="POST",
        url=url,
        headers={},
        action="invoice.read",
        policy=policy,
        body=body,
        trusted_public_keys=trusted,
    )
    assert denied.allowed is False
    assert denied.status_code == 401
