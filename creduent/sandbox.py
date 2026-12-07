"""
Host-side Code-Execution Sandbox Guard (Python SDK).

Enforces agent verification, SSRF URL validation, CDT delegation, and deterministic
admission gating around sandboxed code execution.
"""

from dataclasses import dataclass
import ipaddress
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlparse

from creduent.admission import AdmissionDecision, AdmissionResult, ReversibilityClass, evaluate_admission
from creduent.verify import verify


@dataclass
class SandboxCallResult:
    decision: AdmissionDecision
    ssrf_safe: bool
    safe_url: Optional[str]
    admission: AdmissionResult


def assert_safe_target_url(raw_url: str) -> str:
    """Enforce HTTPS and block localhost, private/metadata IPs, userinfo, and '..' traversal."""
    parsed = urlparse(raw_url)
    if parsed.scheme != "https":
        raise ValueError(f"SSRF Guard: unsupported scheme '{parsed.scheme}'; expected 'https'")
    if parsed.username or parsed.password:
        raise ValueError("SSRF Guard: URL userinfo is not allowed")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("SSRF Guard: missing hostname")
    if (
        host == "localhost"
        or host.endswith(".localhost")
        or host.endswith(".local")
        or host.endswith(".internal")
        or host == "metadata.google.internal"
    ):
        raise ValueError(f"SSRF Guard: blocked internal hostname '{host}'")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            raise ValueError(f"SSRF Guard: blocked private/metadata IP '{ip}'")
    except ValueError as exc:
        if str(exc).startswith("SSRF Guard:"):
            raise
    if ".." in (parsed.path or ""):
        raise ValueError("SSRF Guard: path traversal is not allowed")
    return raw_url


def evaluate_sandbox_call(
    agent: Union[str, Dict[str, Any]],
    tool_name: str,
    *,
    expected_agent_id: Optional[str] = None,
    reversibility_class: Optional[str] = None,
    outbound_url: Optional[str] = None,
    observed_tools: Optional[List[Dict[str, Any]]] = None,
    is_registry_bound: bool = False,
    require_dnssec: bool = False,
    delegation: Optional[Dict[str, Any]] = None,
) -> SandboxCallResult:
    """Evaluate a sandboxed code call across identity, SSRF URL safety, CDT delegation, and admission."""
    if expected_agent_id and isinstance(agent, dict):
        v = verify(agent, use_cache=False)
        claimed = v.agent_id
        if not v.valid or claimed != expected_agent_id:
            reason = v.error or f"Cross-Namespace Spoofing Detected: '{claimed}' != '{expected_agent_id}'"
            return SandboxCallResult(
                decision="deny",
                ssrf_safe=outbound_url is None,
                safe_url=None,
                admission=AdmissionResult(
                    decision="deny",
                    reasons=[reason],
                    reversibility=ReversibilityClass.IRREVERSIBLE.value,
                    identity_valid=False,
                    delegation_valid=False,
                    tool_schema_valid=False,
                ),
            )

    safe_url: Optional[str] = None
    if outbound_url is not None:
        try:
            safe_url = assert_safe_target_url(outbound_url)
        except ValueError as exc:
            return SandboxCallResult(
                decision="deny",
                ssrf_safe=False,
                safe_url=None,
                admission=AdmissionResult(
                    decision="deny",
                    reasons=[str(exc)],
                    reversibility=ReversibilityClass.IRREVERSIBLE.value,
                    identity_valid=True,
                    delegation_valid=True,
                    tool_schema_valid=True,
                ),
            )

    admission = evaluate_admission(
        agent=agent,
        tool_metadata={"name": tool_name, "reversibility_class": reversibility_class or "irreversible"},
        is_registry_bound=is_registry_bound,
        observed_tools=observed_tools,
        require_dnssec=require_dnssec,
        require_approval_for_external=False,
        delegation=delegation,
    )

    return SandboxCallResult(
        decision=admission.decision,
        ssrf_safe=True,
        safe_url=safe_url,
        admission=admission,
    )
