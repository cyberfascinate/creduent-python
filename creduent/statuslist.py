"""
CREDUENT-010 StatusList Bitstring Revocation verification (Python SDK).

Provides constant-time O(1) revocation checking over Ed25519-signed,
gzip+base64url compressed bitvectors served from /statuslist/{id}.
"""

import base64
import gzip
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Iterable

from cryptography.hazmat.primitives.asymmetric import ed25519

from creduent.crypto import canonicalize

MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024


@dataclass
class StatusListResult:
    valid: bool
    revoked: bool
    index: int
    list_id: str
    reason: str


def encode_status_list(revoked_indices: Iterable[int], min_bytes: int = 16384) -> str:
    """Encodes revoked indices into a gzip + base64url (unpadded) bitstring."""
    indices = [int(i) for i in revoked_indices if int(i) >= 0]
    max_idx = max(indices) if indices else 0
    byte_len = max(min_bytes, (max_idx >> 3) + 1)
    buf = bytearray(byte_len)
    for idx in indices:
        buf[idx >> 3] |= 0x80 >> (idx & 7)
    compressed = gzip.compress(bytes(buf), mtime=0)
    return base64.urlsafe_b64encode(compressed).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * ((4 - (len(data) % 4)) % 4)
    return base64.urlsafe_b64decode(data + pad)


def check_status_list(
    status_list: Dict[str, Any],
    index: int,
    registry_public_key: str,
) -> StatusListResult:
    """Verifies a signed CREDUENT-010 StatusList and checks bit `index` in O(1)."""
    list_id = str(status_list.get("id", ""))

    def fail(reason: str) -> StatusListResult:
        return StatusListResult(
            valid=False,
            revoked=True,
            index=index,
            list_id=list_id,
            reason=reason,
        )

    if index < 0:
        return fail("Status index must be non-negative")
    if not isinstance(registry_public_key, str) or not registry_public_key.startswith("ed25519:"):
        return fail("registry_public_key must use 'ed25519:<base64>' format")

    exp_str = status_list.get("expires_at")
    if not isinstance(exp_str, str) or not exp_str.strip():
        return fail("Missing expires_at on StatusList")
    try:
        exp_dt = datetime.fromisoformat(exp_str.strip().replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if exp_dt <= datetime.now(timezone.utc):
            return fail("StatusList is expired")
    except Exception:
        return fail("Invalid expires_at timestamp")

    sig_b64 = status_list.get("signature")
    if not isinstance(sig_b64, str) or not sig_b64:
        return fail("Missing signature on StatusList")
    if sig_b64.startswith("ed25519:"):
        sig_b64 = sig_b64.split(":", 1)[1]

    try:
        pub_bytes = base64.b64decode(registry_public_key.split(":", 1)[1])
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        body = {k: v for k, v in status_list.items() if k != "signature"}
        pub_key.verify(base64.b64decode(sig_b64), canonicalize(body).encode("utf-8"))
    except Exception:
        return fail("Invalid StatusList signature")

    encoding = str(status_list.get("encoding", "gzip+base64url"))
    encoded_list = status_list.get("encoded_list")
    if not isinstance(encoded_list, str) or not encoded_list:
        return fail("Missing encoded_list")

    try:
        raw_compressed = _b64url_decode(encoded_list)
        if encoding == "gzip+base64url":
            raw_bits = gzip.decompress(raw_compressed)
        elif encoding == "base64url":
            raw_bits = raw_compressed
        else:
            return fail(f"Unsupported encoding '{encoding}'")
    except Exception as exc:
        return fail(f"Failed to decode StatusList bitstring: {exc}")

    if len(raw_bits) > MAX_DECOMPRESSED_BYTES:
        return fail("StatusList exceeds maximum allowed size")

    byte_idx = index >> 3
    if byte_idx >= len(raw_bits):
        return fail(f"Index {index} out of bounds for bitvector of {len(raw_bits) * 8} bits")

    revoked = (raw_bits[byte_idx] & (0x80 >> (index & 7))) != 0
    return StatusListResult(
        valid=True,
        revoked=revoked,
        index=index,
        list_id=list_id,
        reason="revoked" if revoked else "ok",
    )

