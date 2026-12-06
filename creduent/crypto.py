# NOTE: Sync with creduent/crypto.py
import hashlib
import jcs


def canonicalize(obj) -> str:
    """
    Canonicalize JSON object according to RFC 8785 (JCS) using the jcs library.
    Returns a UTF-8 string.
    """
    return jcs.canonicalize(obj).decode("utf-8")


def compute_next_key_hash(next_public_key: str) -> str:
    """Compute pre-rotation key commitment ('sha256:<64-hex>') for an 'ed25519:<base64>' key."""
    if not isinstance(next_public_key, str) or not next_public_key.startswith("ed25519:"):
        raise ValueError("next_public_key must be in 'ed25519:<base64>' format")
    digest = hashlib.sha256(next_public_key.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def compute_tool_schema_hash(tools: list) -> str:
    """Compute deterministic 'sha256:<64-hex>' hash over JCS-canonicalized MCP/agent tool definitions."""
    if not isinstance(tools, list):
        raise ValueError("tools must be a list of tool definition dicts")
    digest = hashlib.sha256(canonicalize(tools).encode("utf-8")).hexdigest()
    return f"sha256:{digest}"
