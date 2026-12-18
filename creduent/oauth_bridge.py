"""
Creduent Protocol SDK - RFC 8693 OAuth 2.0 Token Exchange Bridge & CIMD
Compliant with CREDUENT-016 specification.
"""

import base64
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union

from cryptography.hazmat.primitives import serialization

from creduent.delegation import _load_private_key, _load_public_key

RFC8693_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
CREDUENT_CDT_TOKEN_TYPE = "urn:creduent:params:oauth:token-type:cdt"
CREDUENT_CONSENT_GRANT_TYPE = "urn:creduent:params:oauth:token-type:consent-grant"
OAUTH_ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"


@dataclass
class EnterpriseJwtResult:
    """Result of verifying an RFC 8693 Creduent-bridged EdDSA JWT."""

    valid: bool
    claims: Optional[Dict[str, Any]] = None
    subject: Optional[str] = None
    scopes: List[str] = field(default_factory=list)
    actor_chain: List[str] = field(default_factory=list)
    error: Optional[str] = None
    error_code: Optional[str] = None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _extract_raw_ed25519_pub(public_key: str) -> bytes:
    pub = _load_public_key(public_key)
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def build_actor_claim(actor_chain: List[str]) -> Optional[Dict[str, Any]]:
    """Build a nested RFC 8693 Section 4.1 `act` claim from an ordered actor chain."""
    cleaned = [a for a in actor_chain if a]
    if not cleaned:
        return None
    node: Dict[str, Any] = {"sub": cleaned[-1]}
    for actor in reversed(cleaned[:-1]):
        node = {"sub": actor, "act": node}
    return node


def _flatten_actor_claim(act: Optional[Dict[str, Any]]) -> List[str]:
    chain: List[str] = []
    cur = act
    while isinstance(cur, dict) and isinstance(cur.get("sub"), str):
        chain.append(cur["sub"])
        cur = cur.get("act")
    return chain


def build_token_exchange_request(
    subject_token: str,
    subject_token_type: str = CREDUENT_CDT_TOKEN_TYPE,
    requested_token_type: str = OAUTH_ACCESS_TOKEN_TYPE,
    actor_token: Optional[str] = None,
    resource: Optional[str] = None,
    audience: Optional[str] = None,
    scope: Optional[Union[str, List[str]]] = None,
) -> Dict[str, str]:
    """Construct an RFC 8693 OAuth 2.0 Token Exchange form payload."""
    payload: Dict[str, str] = {
        "grant_type": RFC8693_GRANT_TYPE,
        "subject_token": subject_token,
        "subject_token_type": subject_token_type,
        "requested_token_type": requested_token_type,
    }
    if actor_token:
        payload["actor_token"] = actor_token
        payload["actor_token_type"] = CREDUENT_CDT_TOKEN_TYPE
    if resource:
        payload["resource"] = resource
    if audience:
        payload["audience"] = audience
    if scope:
        payload["scope"] = " ".join(scope) if isinstance(scope, list) else scope
    return payload


def issue_enterprise_jwt(
    issuer: str,
    subject: str,
    audience: str,
    scopes: List[str],
    private_key: Union[str, bytes],
    kid: Optional[str] = None,
    actor_chain: Optional[List[str]] = None,
    ttl_seconds: int = 300,
    extra_claims: Optional[Dict[str, Any]] = None,
    now: Optional[int] = None,
) -> str:
    """Issue an RFC 8693 EdDSA (Ed25519) enterprise JWT with optional nested `act` claims."""
    issued_at = int(now if now is not None else time.time())
    expires_at = issued_at + max(1, int(ttl_seconds))

    header: Dict[str, Any] = {"alg": "EdDSA", "typ": "JWT"}
    if kid:
        header["kid"] = kid

    claims: Dict[str, Any] = {
        "iss": issuer,
        "sub": subject,
        "aud": audience,
        "scope": " ".join(scopes),
        "iat": issued_at,
        "exp": expires_at,
        "jti": f"urn:uuid:{uuid.uuid4()}",
    }
    if actor_chain:
        act = build_actor_claim(actor_chain)
        if act is not None:
            claims["act"] = act
    if extra_claims:
        for k, v in extra_claims.items():
            if k not in claims:
                claims[k] = v

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    claims_b64 = _b64url_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    signing_input = f"{header_b64}.{claims_b64}".encode("ascii")

    priv = _load_private_key(private_key)
    sig_b64 = _b64url_encode(priv.sign(signing_input))
    return f"{header_b64}.{claims_b64}.{sig_b64}"


def verify_enterprise_jwt(
    token: str,
    public_key: str,
    audience: Optional[str] = None,
    issuer: Optional[str] = None,
    now: Optional[int] = None,
) -> EnterpriseJwtResult:
    """Verify an RFC 8693 EdDSA enterprise JWT and extract subject, scopes, and `act` chain."""
    parts = token.split(".")
    if len(parts) != 3:
        return EnterpriseJwtResult(valid=False, error="Malformed JWT.", error_code="JWT_MALFORMED")

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        sig_bytes = _b64url_decode(parts[2])
    except Exception:
        return EnterpriseJwtResult(valid=False, error="Failed to decode JWT segments.", error_code="JWT_MALFORMED")

    if header.get("alg") != "EdDSA":
        return EnterpriseJwtResult(valid=False, error="Unsupported JWT alg; expected EdDSA.", error_code="JWT_MALFORMED")

    try:
        pub = _load_public_key(public_key)
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        pub.verify(sig_bytes, signing_input)
    except Exception:
        return EnterpriseJwtResult(valid=False, error="JWT EdDSA signature invalid.", error_code="JWT_SIGNATURE_INVALID")

    now_ts = int(now if now is not None else time.time())
    exp = claims.get("exp")
    if not isinstance(exp, int) or now_ts > exp:
        return EnterpriseJwtResult(valid=False, error="JWT expired.", error_code="JWT_EXPIRED")

    if issuer is not None and claims.get("iss") != issuer:
        return EnterpriseJwtResult(valid=False, error="JWT issuer mismatch.", error_code="JWT_ISSUER_MISMATCH")

    if audience is not None:
        aud = claims.get("aud")
        aud_ok = (aud == audience) or (isinstance(aud, list) and audience in aud)
        if not aud_ok:
            return EnterpriseJwtResult(valid=False, error="JWT audience mismatch.", error_code="JWT_AUDIENCE_MISMATCH")

    scope_str = claims.get("scope") or ""
    scopes = [s for s in str(scope_str).split() if s]
    actor_chain = _flatten_actor_claim(claims.get("act"))

    return EnterpriseJwtResult(
        valid=True,
        claims=claims,
        subject=claims.get("sub"),
        scopes=scopes,
        actor_chain=actor_chain,
    )


def export_cimd_metadata(
    creduent_uri: str,
    client_id: str,
    client_name: str,
    public_key: str,
    redirect_uris: Optional[List[str]] = None,
    scopes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Project a Creduent agent identity into an OAuth Client ID Metadata Document (CIMD)."""
    raw_pub = _extract_raw_ed25519_pub(public_key)
    client_uri = client_id
    if "://" in client_id:
        scheme, rest = client_id.split("://", 1)
        client_uri = f"{scheme}://{rest.split('/', 1)[0]}"

    return {
        "client_id": client_id,
        "client_name": client_name,
        "client_uri": client_uri,
        "creduent_uri": creduent_uri,
        "redirect_uris": redirect_uris or [],
        "grant_types": ["authorization_code", RFC8693_GRANT_TYPE],
        "response_types": ["code"],
        "token_endpoint_auth_method": "private_key_jwt",
        "scope": " ".join(scopes or []),
        "jwks": {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": creduent_uri,
                    "x": _b64url_encode(raw_pub),
                }
            ]
        },
    }
