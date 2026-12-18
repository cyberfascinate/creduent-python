"""
Creduent Protocol SDK - Zero-Trust Gateway Middleware (LLM, MCP & ASGI Gateways)
Combines CREDUENT-015 (RFC 9421), CREDUENT-007 (CDT + PoP), CREDUENT-014 (APO),
and dynamic API key scoping for Bifrost, CyberArk, MCP gateways, and ASGI apps.
"""

import base64
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Union
from urllib.parse import urlparse

from creduent.delegation import verify_delegation_chain
from creduent.http_signatures import verify_http_request
from creduent.policy import AgentPolicyObject, PolicyContext, PolicyDecision, evaluate_policy


@dataclass
class GatewayVerifyResult:
    """Result of Zero-Trust Gateway request verification and API key scoping."""

    allowed: bool
    status_code: int
    decision: PolicyDecision
    agent_id: Optional[str] = None
    http_signature_valid: bool = False
    delegation_valid: bool = False
    scoped_capabilities: List[str] = field(default_factory=list)
    scoped_api_key: Optional[str] = None
    error: Optional[str] = None
    error_code: Optional[str] = None


def _parse_cdt_header(raw: str) -> List[Dict[str, Any]]:
    trimmed = raw.strip()
    if not trimmed.startswith("{") and not trimmed.startswith("["):
        trimmed = base64.b64decode(trimmed).decode("utf-8")
    parsed = json.loads(trimmed)
    return parsed if isinstance(parsed, list) else [parsed]


def verify_gateway_request(
    method: str,
    url: str,
    headers: Dict[str, str],
    action: str,
    policy: AgentPolicyObject,
    body: Optional[Union[bytes, str]] = None,
    trusted_public_keys: Optional[Dict[str, str]] = None,
    trust_levels: Optional[Dict[str, str]] = None,
    seen_nonces: Optional[Set[Tuple[str, str]]] = None,
    reversibility: str = "read-only",
    api_key_broker: Optional[Callable[[str, List[str]], Optional[str]]] = None,
) -> GatewayVerifyResult:
    """Verify an incoming HTTP request at an LLM/MCP gateway and scope downstream API keys."""
    lower_headers = {k.lower(): v for k, v in (headers or {}).items()}
    http_sig_valid = False
    agent_id: Optional[str] = lower_headers.get("x-creduent-agent")

    if "signature-input" in lower_headers or "signature" in lower_headers or policy.require_http_signature:
        sig_res = verify_http_request(
            method=method,
            url=url,
            headers=lower_headers,
            body=body,
            trusted_public_keys=trusted_public_keys,
            seen_nonces=seen_nonces,
        )
        if not sig_res.valid:
            return GatewayVerifyResult(
                allowed=False,
                status_code=401,
                decision=PolicyDecision(
                    decision="deny",
                    reason=sig_res.error or "HTTP signature verification failed.",
                    reason_code=sig_res.error_code or "HTTP_SIG_INVALID",
                ),
                agent_id=sig_res.keyid or agent_id,
                error=sig_res.error,
                error_code=sig_res.error_code,
            )
        http_sig_valid = True
        agent_id = sig_res.keyid or agent_id

    delegation_valid = False
    scoped_capabilities: List[str] = []
    cdt_header = lower_headers.get("x-creduent-cdt")

    if cdt_header or policy.require_delegation:
        if not cdt_header:
            return GatewayVerifyResult(
                allowed=False,
                status_code=401,
                decision=PolicyDecision(
                    decision="deny",
                    reason="Missing X-Creduent-CDT header.",
                    reason_code="POLICY_DELEGATION_REQUIRED",
                ),
                agent_id=agent_id,
                http_signature_valid=http_sig_valid,
                error="Missing X-Creduent-CDT header.",
                error_code="POLICY_DELEGATION_REQUIRED",
            )
        try:
            cdt_chain = _parse_cdt_header(cdt_header)
        except Exception:
            return GatewayVerifyResult(
                allowed=False,
                status_code=400,
                decision=PolicyDecision(
                    decision="deny",
                    reason="Malformed X-Creduent-CDT header.",
                    reason_code="CDT_MALFORMED",
                ),
                agent_id=agent_id,
                http_signature_valid=http_sig_valid,
                error="Malformed X-Creduent-CDT header.",
                error_code="CDT_MALFORMED",
            )

        parsed_url = urlparse(url)
        del_res = verify_delegation_chain(
            cdt_chain=cdt_chain,
            target_action=action,
            pop_signature=lower_headers.get("x-creduent-pop"),
            pop_timestamp=lower_headers.get("x-creduent-pop-timestamp") or lower_headers.get("x-creduent-timestamp"),
            http_method=method,
            uri_path=parsed_url.path or "/",
            trusted_public_keys=trusted_public_keys,
        )
        if not del_res.valid:
            return GatewayVerifyResult(
                allowed=False,
                status_code=403,
                decision=PolicyDecision(
                    decision="deny",
                    reason=del_res.error or "Delegation verification failed.",
                    reason_code=del_res.error_code or "CDT_INVALID",
                ),
                agent_id=agent_id or del_res.leaf_delegate,
                http_signature_valid=http_sig_valid,
                error=del_res.error,
                error_code=del_res.error_code,
            )
        delegation_valid = True
        agent_id = agent_id or del_res.leaf_delegate
        scoped_capabilities = list(del_res.allowed_capabilities or [])

    resolved_agent = agent_id or ""
    if http_sig_valid or delegation_valid:
        trust_level = (trust_levels or {}).get(resolved_agent, "verified" if http_sig_valid else "unverified")
    else:
        trust_level = "unverified"

    decision = evaluate_policy(
        policy,
        PolicyContext(
            agent_id=resolved_agent,
            action=action,
            method=method,
            trust_level=trust_level,
            http_signature_valid=http_sig_valid,
            delegation_valid=delegation_valid,
            effective_capabilities=scoped_capabilities,
            reversibility=reversibility,
        ),
    )

    if decision.decision != "allow":
        return GatewayVerifyResult(
            allowed=False,
            status_code=403,
            decision=decision,
            agent_id=resolved_agent or None,
            http_signature_valid=http_sig_valid,
            delegation_valid=delegation_valid,
            scoped_capabilities=scoped_capabilities,
            error=decision.reason,
            error_code=decision.reason_code,
        )

    scoped_key = api_key_broker(resolved_agent, scoped_capabilities) if api_key_broker else None
    return GatewayVerifyResult(
        allowed=True,
        status_code=200,
        decision=decision,
        agent_id=resolved_agent or None,
        http_signature_valid=http_sig_valid,
        delegation_valid=delegation_valid,
        scoped_capabilities=scoped_capabilities,
        scoped_api_key=scoped_key,
    )


def create_asgi_gateway_middleware(
    app: Any,
    policy: AgentPolicyObject,
    trusted_public_keys: Optional[Dict[str, str]] = None,
    trust_levels: Optional[Dict[str, str]] = None,
    seen_nonces: Optional[Set[Tuple[str, str]]] = None,
    api_key_broker: Optional[Callable[[str, List[str]], Optional[str]]] = None,
) -> Any:
    """Wrap an ASGI app (FastAPI/Starlette/MCP server) with Creduent Zero-Trust Gateway verification."""

    async def middleware(scope: Dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await app(scope, receive, send)
            return

        method = scope.get("method", "GET")
        path = scope.get("path", "/")
        query = scope.get("query_string", b"").decode("latin-1")
        raw_headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        host = raw_headers.get("host", "localhost")
        scheme = scope.get("scheme", "https")
        url = f"{scheme}://{host}{path}" + (f"?{query}" if query else "")

        body_chunks: List[bytes] = []
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.request":
                body_chunks.append(message.get("body", b""))
                more_body = message.get("more_body", False)
            else:
                more_body = False
        body_bytes = b"".join(body_chunks)

        action = raw_headers.get("x-creduent-action", path)
        result = verify_gateway_request(
            method=method,
            url=url,
            headers=raw_headers,
            action=action,
            policy=policy,
            body=body_bytes,
            trusted_public_keys=trusted_public_keys,
            trust_levels=trust_levels,
            seen_nonces=seen_nonces,
            api_key_broker=api_key_broker,
        )

        if not result.allowed:
            payload = json.dumps(
                {
                    "error": result.error_code or "GATEWAY_DENIED",
                    "message": result.error or result.decision.reason,
                    "decision": result.decision.decision,
                }
            ).encode("utf-8")
            await send(
                {
                    "type": "http.response.start",
                    "status": result.status_code,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(payload)).encode("ascii")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": payload})
            return

        extra_headers = list(scope.get("headers", []))
        if result.agent_id:
            extra_headers.append((b"x-creduent-verified-agent", result.agent_id.encode("utf-8")))
        extra_headers.append(
            (b"x-creduent-scoped-capabilities", ",".join(result.scoped_capabilities).encode("utf-8"))
        )
        if result.scoped_api_key:
            extra_headers.append((b"authorization", f"Bearer {result.scoped_api_key}".encode("utf-8")))

        updated_scope = {**scope, "headers": extra_headers}
        body_sent = False

        async def replay_receive() -> Dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.disconnect"}

        await app(updated_scope, replay_receive, send)

    return middleware
