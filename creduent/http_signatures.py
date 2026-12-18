"""
Creduent Protocol SDK - Wire-Level HTTP Message Signatures (RFC 9421)
Compliant with CREDUENT-015 specification.
"""

import base64
import hashlib
import hmac
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import urlparse

from creduent.delegation import _load_private_key, _load_public_key


@dataclass
class HttpSignatureResult:
    """Result of RFC 9421 / CREDUENT-015 HTTP message signature verification."""

    valid: bool
    keyid: Optional[str] = None
    covered_components: List[str] = field(default_factory=list)
    created: Optional[int] = None
    expires: Optional[int] = None
    nonce: Optional[str] = None
    tag: Optional[str] = None
    error: Optional[str] = None
    error_code: Optional[str] = None


def _to_bytes(body: Optional[Union[bytes, str]]) -> bytes:
    if body is None:
        return b""
    if isinstance(body, bytes):
        return body
    return body.encode("utf-8")


def compute_content_digest(body: Union[bytes, str]) -> str:
    """Compute an RFC 9530 SHA-256 Content-Digest header value."""
    digest = hashlib.sha256(_to_bytes(body)).digest()
    b64 = base64.b64encode(digest).decode("ascii")
    return f"sha-256=:{b64}:"


def _resolve_component(
    component: str,
    method: str,
    url: str,
    lower_headers: Dict[str, str],
) -> Optional[str]:
    if component == "@method":
        return method.upper()
    if component == "@target-uri":
        return url
    parsed = urlparse(url)
    if component == "@authority":
        return parsed.netloc.lower()
    if component == "@path":
        return parsed.path or "/"
    if component == "@scheme":
        return parsed.scheme.lower()
    if component == "@query":
        return f"?{parsed.query}"
    if component.startswith("@"):
        return None
    val = lower_headers.get(component.lower())
    if val is None:
        return None
    return " ".join(val.strip().split())


def _build_signature_base(
    components: List[str],
    sig_params_value: str,
    method: str,
    url: str,
    lower_headers: Dict[str, str],
) -> str:
    lines: List[str] = []
    for comp in components:
        val = _resolve_component(comp, method, url, lower_headers)
        if val is None:
            raise ValueError(f"Missing covered component '{comp}'")
        lines.append(f'"{comp}": {val}')
    lines.append(f'"@signature-params": {sig_params_value}')
    return "\n".join(lines)


def sign_http_request(
    method: str,
    url: str,
    private_key: Union[str, bytes],
    keyid: str,
    headers: Optional[Dict[str, str]] = None,
    body: Optional[Union[bytes, str]] = None,
    additional_components: Optional[List[str]] = None,
    label: str = "sig1",
    created: Optional[int] = None,
    expires_in: Optional[int] = None,
    nonce: Optional[str] = None,
    tag: str = "creduent-agent-http",
) -> Dict[str, str]:
    """Sign an HTTP request per RFC 9421 / CREDUENT-015 using Ed25519.

    Returns a dictionary of signed headers to attach to the HTTP request
    (`Signature-Input`, `Signature`, and `Content-Digest` when `body` is non-empty).
    """
    if not keyid or not isinstance(keyid, str):
        raise ValueError("keyid must be a non-empty creduent:// or DID string")

    lower_headers: Dict[str, str] = {k.lower(): v for k, v in (headers or {}).items()}
    body_bytes = _to_bytes(body)

    components: List[str] = ["@method", "@target-uri"]
    emitted: Dict[str, str] = {}

    if len(body_bytes) > 0:
        digest_val = compute_content_digest(body_bytes)
        emitted["Content-Digest"] = digest_val
        lower_headers["content-digest"] = digest_val
        components.append("content-digest")

    for extra in additional_components or []:
        c = extra.strip().lower()
        if c and c not in components:
            components.append(c)

    created_ts = int(created if created is not None else time.time())
    expires_ts = int(created_ts + expires_in) if expires_in is not None else None
    nonce_val = nonce if nonce is not None else str(uuid.uuid4())

    comp_str = " ".join(f'"{c}"' for c in components)
    param_parts = [f"created={created_ts}"]
    if expires_ts is not None:
        param_parts.append(f"expires={expires_ts}")
    param_parts.append(f'keyid="{keyid}"')
    param_parts.append('alg="ed25519"')
    if nonce_val:
        param_parts.append(f'nonce="{nonce_val}"')
    if tag:
        param_parts.append(f'tag="{tag}"')

    sig_params_value = f"({comp_str});" + ";".join(param_parts)
    sig_base = _build_signature_base(components, sig_params_value, method, url, lower_headers)

    priv = _load_private_key(private_key)
    sig_b64 = base64.b64encode(priv.sign(sig_base.encode("ascii"))).decode("ascii")

    emitted["Signature-Input"] = f"{label}={sig_params_value}"
    emitted["Signature"] = f"{label}=:{sig_b64}:"
    return emitted


def _parse_sig_input(header_val: str, target_label: Optional[str] = None) -> Optional[Tuple[str, List[str], str, Dict[str, str]]]:
    pattern = re.compile(r'([a-zA-Z0-9_-]+)=(\(([^)]*)\)(;[^,]+)?)')
    for match in pattern.finditer(header_val):
        lbl = match.group(1)
        if target_label and lbl != target_label:
            continue
        sig_params_value = match.group(2)
        inner_comps = match.group(3)
        raw_params = match.group(4) or ""
        components = re.findall(r'"([^"]+)"', inner_comps)

        params: Dict[str, str] = {}
        for part in re.findall(r';([a-zA-Z0-9_-]+)=("[^"]*"|[^;,\s]+)', raw_params):
            k = part[0].lower()
            v = part[1]
            if v.startswith('"') and v.endswith('"'):
                v = v[1:-1]
            params[k] = v
        return lbl, components, sig_params_value, params
    return None


def _extract_signature(header_val: str, lbl: str) -> Optional[bytes]:
    match = re.search(rf'(?:^|,)\s*{re.escape(lbl)}=:([A-Za-z0-9+/=]+):', header_val)
    if not match:
        return None
    try:
        return base64.b64decode(match.group(1))
    except Exception:
        return None


def verify_http_request(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[Union[bytes, str]] = None,
    trusted_public_keys: Optional[Dict[str, str]] = None,
    key_resolver: Optional[Callable[[str], Optional[str]]] = None,
    max_age_seconds: int = 300,
    max_clock_skew_seconds: int = 60,
    seen_nonces: Optional[Set[Tuple[str, str]]] = None,
    label: Optional[str] = None,
    now: Optional[int] = None,
) -> HttpSignatureResult:
    """Verify an RFC 9421 / CREDUENT-015 signed HTTP request."""
    lower_headers: Dict[str, str] = {k.lower(): v for k, v in (headers or {}).items()}
    sig_input_hdr = lower_headers.get("signature-input")
    sig_hdr = lower_headers.get("signature")
    if not sig_input_hdr or not sig_hdr:
        return HttpSignatureResult(
            valid=False,
            error="Missing Signature or Signature-Input header.",
            error_code="HTTP_SIG_MISSING",
        )

    parsed = _parse_sig_input(sig_input_hdr, target_label=label)
    if not parsed:
        return HttpSignatureResult(
            valid=False,
            error="Malformed Signature-Input header.",
            error_code="HTTP_SIG_MALFORMED",
        )

    lbl, components, sig_params_value, params = parsed
    sig_bytes = _extract_signature(sig_hdr, lbl)
    if sig_bytes is None:
        return HttpSignatureResult(
            valid=False,
            error=f"Missing or malformed Signature for label '{lbl}'.",
            error_code="HTTP_SIG_MALFORMED",
        )

    alg = params.get("alg")
    keyid = params.get("keyid")
    created_raw = params.get("created")
    expires_raw = params.get("expires")
    nonce_val = params.get("nonce")
    tag_val = params.get("tag")

    if alg != "ed25519" or not keyid or not created_raw:
        return HttpSignatureResult(
            valid=False,
            keyid=keyid,
            covered_components=components,
            error="Signature-Input requires alg=\"ed25519\", keyid, and created.",
            error_code="HTTP_SIG_MALFORMED",
        )

    try:
        created_ts = int(created_raw)
        expires_ts = int(expires_raw) if expires_raw is not None else None
    except ValueError:
        return HttpSignatureResult(
            valid=False,
            keyid=keyid,
            covered_components=components,
            error="Invalid integer created/expires timestamp.",
            error_code="HTTP_SIG_MALFORMED",
        )

    now_ts = int(now if now is not None else time.time())
    if created_ts > now_ts + max_clock_skew_seconds:
        return HttpSignatureResult(
            valid=False,
            keyid=keyid,
            covered_components=components,
            created=created_ts,
            expires=expires_ts,
            nonce=nonce_val,
            tag=tag_val,
            error="Signature created timestamp is in the future.",
            error_code="HTTP_SIG_EXPIRED",
        )
    if now_ts - created_ts > max_age_seconds:
        return HttpSignatureResult(
            valid=False,
            keyid=keyid,
            covered_components=components,
            created=created_ts,
            expires=expires_ts,
            nonce=nonce_val,
            tag=tag_val,
            error="Signature created timestamp exceeded max_age_seconds.",
            error_code="HTTP_SIG_EXPIRED",
        )
    if expires_ts is not None and now_ts > expires_ts:
        return HttpSignatureResult(
            valid=False,
            keyid=keyid,
            covered_components=components,
            created=created_ts,
            expires=expires_ts,
            nonce=nonce_val,
            tag=tag_val,
            error="Signature has expired.",
            error_code="HTTP_SIG_EXPIRED",
        )

    if seen_nonces is not None:
        if not nonce_val:
            return HttpSignatureResult(
                valid=False,
                keyid=keyid,
                covered_components=components,
                created=created_ts,
                expires=expires_ts,
                tag=tag_val,
                error="Nonce parameter is required when anti-replay is enabled.",
                error_code="HTTP_SIG_REPLAY",
            )
        if (keyid, nonce_val) in seen_nonces:
            return HttpSignatureResult(
                valid=False,
                keyid=keyid,
                covered_components=components,
                created=created_ts,
                expires=expires_ts,
                nonce=nonce_val,
                tag=tag_val,
                error="Replayed HTTP signature nonce detected.",
                error_code="HTTP_SIG_REPLAY",
            )

    body_bytes = _to_bytes(body)
    if "content-digest" in components or ("content-digest" in lower_headers and len(body_bytes) > 0):
        actual_digest = lower_headers.get("content-digest", "")
        expected_digest = compute_content_digest(body_bytes)
        if not hmac.compare_digest(actual_digest, expected_digest):
            return HttpSignatureResult(
                valid=False,
                keyid=keyid,
                covered_components=components,
                created=created_ts,
                expires=expires_ts,
                nonce=nonce_val,
                tag=tag_val,
                error="Content-Digest does not match request body.",
                error_code="HTTP_SIG_DIGEST_MISMATCH",
            )

    pub_str = (trusted_public_keys or {}).get(keyid)
    if not pub_str and key_resolver is not None:
        pub_str = key_resolver(keyid)
    if not pub_str:
        return HttpSignatureResult(
            valid=False,
            keyid=keyid,
            covered_components=components,
            created=created_ts,
            expires=expires_ts,
            nonce=nonce_val,
            tag=tag_val,
            error=f"Public key not found for keyid '{keyid}'.",
            error_code="HTTP_SIG_KEY_NOT_FOUND",
        )

    try:
        sig_base = _build_signature_base(components, sig_params_value, method, url, lower_headers)
    except ValueError as exc:
        return HttpSignatureResult(
            valid=False,
            keyid=keyid,
            covered_components=components,
            created=created_ts,
            expires=expires_ts,
            nonce=nonce_val,
            tag=tag_val,
            error=str(exc),
            error_code="HTTP_SIG_MALFORMED",
        )

    try:
        pub = _load_public_key(pub_str)
        pub.verify(sig_bytes, sig_base.encode("ascii"))
    except Exception:
        return HttpSignatureResult(
            valid=False,
            keyid=keyid,
            covered_components=components,
            created=created_ts,
            expires=expires_ts,
            nonce=nonce_val,
            tag=tag_val,
            error="HTTP Message Signature Ed25519 verification failed.",
            error_code="HTTP_SIG_INVALID",
        )

    if seen_nonces is not None and nonce_val:
        seen_nonces.add((keyid, nonce_val))

    return HttpSignatureResult(
        valid=True,
        keyid=keyid,
        covered_components=components,
        created=created_ts,
        expires=expires_ts,
        nonce=nonce_val,
        tag=tag_val,
    )
