import base64
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from creduent import check_status_list, encode_status_list
from creduent.crypto import canonicalize


def test_encode_and_check_status_list():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    pub = "ed25519:" + base64.b64encode(pub_raw).decode("utf-8")

    encoded = encode_status_list([7, 42, 1337])
    future = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(
        timespec="seconds"
    ).replace("+00:00", "Z")
    sl = {
        "version": "1.0",
        "id": "default",
        "issuer": "creduent://creduent/registry",
        "purpose": "revocation",
        "encoding": "gzip+base64url",
        "expires_at": future,
        "encoded_list": encoded,
    }
    sl["signature"] = base64.b64encode(
        priv.sign(canonicalize(sl).encode("utf-8"))
    ).decode("utf-8")

    assert check_status_list(sl, 7, pub).revoked is True
    assert check_status_list(sl, 42, pub).revoked is True
    assert check_status_list(sl, 1337, pub).revoked is True

    active = check_status_list(sl, 43, pub)
    assert active.valid is True
    assert active.revoked is False

    # Tampered signature fails closed (revoked=True, valid=False)
    bad = dict(sl, encoded_list=encode_status_list([]))
    res_bad = check_status_list(bad, 43, pub)
    assert res_bad.valid is False
    assert res_bad.revoked is True

