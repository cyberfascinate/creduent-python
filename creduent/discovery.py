from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
import time
from urllib.parse import urlparse

from creduent.verify import verify, VerificationError, safe_requests_get
from creduent.sign import sign


class DiscoveryError(Exception):
    """Exception raised for discovery failures."""

    def __init__(self, message: str, detail: Optional[str] = None):
        super().__init__(message)
        self.detail = detail


@dataclass
class DiscoveryResult:
    """The result of discovering an agent's capabilities."""

    target_agent_id: str
    endpoint: str
    capabilities: List[Dict[str, Any] | str]
    authenticated: bool
    error: Optional[str] = None


def discover(
    target_agent_id: str,
    my_agent_id: Optional[str] = None,
    my_private_key: Optional[bytes] = None,
) -> DiscoveryResult:
    """
    Discover an agent's capabilities.

    If my_agent_id and my_private_key are provided, it performs a mutually
    authenticated handshake with the target agent's /discover endpoint to
    retrieve private, high-privilege capabilities.

    Args:
        target_agent_id (str): The URI of the target agent (e.g. "creduent://idevsec/steward").
        my_agent_id (str, optional): The discovering agent's URI.
        my_private_key (bytes, optional): The discovering agent's private key PEM.

    Returns:
        DiscoveryResult: Contains the capabilities of the agent.
    """
    # 1. Verify the target agent to get its endpoint and public capabilities
    try:
        verify_result = verify(target_agent_id)
        if not verify_result.valid:
            return DiscoveryResult(
                target_agent_id=target_agent_id,
                endpoint="",
                capabilities=[],
                authenticated=False,
                error=f"Target agent verification failed: {verify_result.error}",
            )
    except VerificationError as e:
        return DiscoveryResult(
            target_agent_id=target_agent_id,
            endpoint="",
            capabilities=[],
            authenticated=False,
            error=f"Failed to fetch target agent identity: {str(e)}",
        )

    endpoint = verify_result.endpoint
    public_caps = verify_result.capabilities

    # 2. If no authentication is provided, or no endpoint exists, return public capabilities
    if not endpoint or not my_agent_id or not my_private_key:
        return DiscoveryResult(
            target_agent_id=verify_result.agent_id,
            endpoint=endpoint,
            capabilities=public_caps,
            authenticated=False,
        )

    # 3. Perform Authenticated Discovery
    # Construct the discovery payload
    payload = {
        "iss": my_agent_id,
        "aud": verify_result.agent_id,
        "exp": int(time.time()) + 60,  # 60 second expiry
        "action": "discover",
    }

    try:
        signed_payload = sign(payload, my_private_key)
    except Exception as e:
        return DiscoveryResult(
            target_agent_id=verify_result.agent_id,
            endpoint=endpoint,
            capabilities=public_caps,
            authenticated=False,
            error=f"Failed to sign discovery request: {str(e)}",
        )

    # Send POST request to the agent's /discover endpoint
    import requests

    discover_url = endpoint.rstrip("/") + "/discover"

    try:
        allow_private = "localhost" in discover_url or "127.0.0.1" in discover_url
        if allow_private:
            response = requests.post(discover_url, json=signed_payload, timeout=5)
        else:
            response = requests.post(discover_url, json=signed_payload, timeout=5)

        if response.status_code == 200:
            data = response.json()
            # Merge public capabilities with the newly discovered private ones, preventing exact duplicates
            private_caps = data.get("capabilities", [])
            merged = list(public_caps)
            for cap in private_caps:
                if cap not in merged:
                    merged.append(cap)

            return DiscoveryResult(
                target_agent_id=verify_result.agent_id,
                endpoint=endpoint,
                capabilities=merged,
                authenticated=True,
            )
        else:
            # Fall back to public capabilities
            return DiscoveryResult(
                target_agent_id=verify_result.agent_id,
                endpoint=endpoint,
                capabilities=public_caps,
                authenticated=False,
                error=f"Authenticated discovery failed with HTTP {response.status_code}",
            )

    except requests.RequestException as e:
        # Network error: fall back to public capabilities
        return DiscoveryResult(
            target_agent_id=verify_result.agent_id,
            endpoint=endpoint,
            capabilities=public_caps,
            authenticated=False,
            error=f"Network error during authenticated discovery: {str(e)}",
        )


@dataclass
class LeastDisclosureAgent:
    """Minimal capability discovery entry returned under CREDUENT-012."""

    agent_id: str
    did: str
    trust_level: str
    public_key: str
    visibility: str = "public"
    matched_capability: Optional[str] = None
    protocol: Optional[str] = None
    endpoint: Optional[str] = None
    status_list: Optional[dict] = None
    registry_id: Optional[str] = None


@dataclass
class CapabilityDiscoveryResult:
    """Result returned by discover_agents() under CREDUENT-012."""

    agents: List[LeastDisclosureAgent] = field(default_factory=list)
    count: int = 0
    disclosure: str = "minimal"
    federated_nodes: List[dict] = field(default_factory=list)


def discover_agents(
    capability: str,
    *,
    registry_url: str = "https://creduent.idevsec.com",
    protocol: Optional[str] = None,
    trust_level: Optional[str] = None,
    disclosure: str = "minimal",
    limit: int = 50,
    federated: bool = False,
    agent_id: Optional[str] = None,
    private_key: Optional[bytes] = None,
    admin_key: Optional[str] = None,
    timeout: float = 10.0,
) -> CapabilityDiscoveryResult:
    """Queries a Creduent registry using CREDUENT-012 least-disclosure capability discovery."""
    from urllib.parse import urlencode
    import requests
    from creduent.sandbox import assert_safe_target_url
    from creduent.delegation import sign_pop_header

    cap = (capability or "").strip()
    if not cap:
        raise DiscoveryError("capability must be a non-empty string")

    safe_base = assert_safe_target_url(registry_url).rstrip("/")
    clamped_limit = max(1, min(int(limit), 100))
    params: dict[str, str] = {
        "capability": cap,
        "disclosure": disclosure,
        "limit": str(clamped_limit),
    }
    if protocol:
        params["protocol"] = protocol.strip()
    if trust_level:
        params["trust_level"] = trust_level.strip()
    if federated:
        params["federated"] = "true"

    headers: dict[str, str] = {"Accept": "application/json"}
    if admin_key:
        headers["CREDUENT-ADMIN-KEY"] = admin_key
    elif agent_id and private_key is not None:
        pop_sig, pop_ts = sign_pop_header(private_key, "GET", "/agents", agent_id)
        headers["X-Creduent-Agent"] = agent_id
        headers["X-Creduent-PoP"] = pop_sig
        headers["X-Creduent-PoP-Timestamp"] = pop_ts

    url = f"{safe_base}/agents?{urlencode(params)}"
    try:
        res = requests.get(url, headers=headers, timeout=timeout)
    except requests.RequestException as exc:
        raise DiscoveryError(f"Capability discovery request failed: {exc}") from exc

    if res.status_code != 200:
        raise DiscoveryError(
            f"Capability discovery failed with HTTP {res.status_code}: {res.text}"
        )

    payload = res.json()
    raw_agents = payload.get("agents", []) if isinstance(payload, dict) else payload
    agents = [
        LeastDisclosureAgent(
            agent_id=item.get("agent_id", ""),
            did=item.get("did", ""),
            trust_level=item.get("trust_level", item.get("level", "verified")),
            public_key=item.get("public_key", ""),
            visibility=item.get("visibility", "public"),
            matched_capability=item.get("matched_capability"),
            protocol=item.get("protocol"),
            endpoint=item.get("endpoint"),
            status_list=item.get("status_list"),
            registry_id=item.get("registry_id"),
        )
        for item in raw_agents
        if isinstance(item, dict)
    ]
    return CapabilityDiscoveryResult(
        agents=agents,
        count=int(payload.get("count", len(agents))) if isinstance(payload, dict) else len(agents),
        disclosure=payload.get("disclosure", disclosure) if isinstance(payload, dict) else disclosure,
        federated_nodes=payload.get("federated_nodes", []) if isinstance(payload, dict) else [],
    )
