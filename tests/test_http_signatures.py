import time
from creduent import (
    generate_keys,
    compute_content_digest,
    sign_http_request,
    verify_http_request,
)


def test_http_signatures_sign_verify_and_replay_protection():
    priv_pem, pub_key = generate_keys()
    keyid = "creduent://acme.com/orchestrator"
    url = "https://mcp.acme.com/v1/tools"
    body = b'{"tool":"invoice.read","id":42}'

    signed_headers = sign_http_request(
        method="POST",
        url=url,
        private_key=priv_pem,
        keyid=keyid,
        body=body,
        additional_components=["x-creduent-cdt"],
        headers={"X-Creduent-CDT": "cdt-token-123"},
    )

    assert "Content-Digest" in signed_headers
    assert signed_headers["Content-Digest"] == compute_content_digest(body)
    assert f'keyid="{keyid}"' in signed_headers["Signature-Input"]

    all_headers = {**signed_headers, "X-Creduent-CDT": "cdt-token-123"}
    seen_nonces = set()

    ok = verify_http_request(
        method="POST",
        url=url,
        headers=all_headers,
        body=body,
        trusted_public_keys={keyid: pub_key},
        seen_nonces=seen_nonces,
    )
    assert ok.valid is True
    assert ok.keyid == keyid
    assert ok.covered_components == ["@method", "@target-uri", "content-digest", "x-creduent-cdt"]

    # Replay with same nonce must fail
    replay = verify_http_request(
        method="POST",
        url=url,
        headers=all_headers,
        body=body,
        trusted_public_keys={keyid: pub_key},
        seen_nonces=seen_nonces,
    )
    assert replay.valid is False
    assert replay.error_code == "HTTP_SIG_REPLAY"

    # Tampered body fails Content-Digest
    tampered = verify_http_request(
        method="POST",
        url=url,
        headers=all_headers,
        body=b'{"tool":"admin.delete"}',
        trusted_public_keys={keyid: pub_key},
    )
    assert tampered.valid is False
    assert tampered.error_code == "HTTP_SIG_DIGEST_MISMATCH"

    # Tampered method fails Ed25519 signature
    wrong_method = verify_http_request(
        method="DELETE",
        url=url,
        headers=all_headers,
        body=body,
        trusted_public_keys={keyid: pub_key},
    )
    assert wrong_method.valid is False
    assert wrong_method.error_code == "HTTP_SIG_INVALID"


def test_http_signatures_expiry_and_missing_headers():
    priv_pem, pub_key = generate_keys()
    keyid = "creduent://acme.com/worker"
    past = int(time.time()) - 600
    signed = sign_http_request(
        method="GET",
        url="https://mcp.acme.com/v1/health",
        private_key=priv_pem,
        keyid=keyid,
        created=past,
    )
    expired = verify_http_request(
        method="GET",
        url="https://mcp.acme.com/v1/health",
        headers=signed,
        trusted_public_keys={keyid: pub_key},
    )
    assert expired.valid is False
    assert expired.error_code == "HTTP_SIG_EXPIRED"

    missing = verify_http_request(
        method="GET",
        url="https://mcp.acme.com/v1/health",
        headers={},
        trusted_public_keys={keyid: pub_key},
    )
    assert missing.valid is False
    assert missing.error_code == "HTTP_SIG_MISSING"
