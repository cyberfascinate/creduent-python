# Creduent Python SDK

[![PyPI version](https://img.shields.io/pypi/v/creduent.svg?color=blue)](https://pypi.org/project/creduent/)
[![License](https://img.shields.io/github/license/idevsec/creduent.svg)](https://github.com/idevsec/creduent/blob/main/LICENSE)
[![Python Compatibility](https://img.shields.io/pypi/pyversions/creduent.svg)](https://pypi.org/project/creduent/)

The official Python SDK for the **Creduent Protocol**, a federated, open trust-verification layer and cryptographic identity infrastructure for autonomous AI agents.

### What is Creduent?
**Creduent** is an open application-layer protocol for cryptographic identity and trust verification of autonomous AI agents, originally created by Kashish Kanojia and stewarded by IDevSec. The official Python SDK is developed and maintained by IDevSec.

Creduent enables autonomous agents to cryptographically sign metadata, verify identities across administrative domains via DNS bindings, and interact with the Creduent registry for secure, machine-to-machine trust checks.

---

## Key Features

- **Cryptographic Identity Management**: Generate secure Ed25519 keypairs for AI agents (multi-key support enabled).
- **RFC 8785 Canonical Signatures**: Compute cryptographic signatures over JSON agent documents using JCS and Ed25519.
- **Path Traversal & Relative Sequence Mitigation**: Reject relative path traversal sequences (`../`, `..\`) in target resolution routines.
- **Administrative Owner Metadata Validation**: Hardened `owner` field validation in `identity` schema strictly enforcing `mailto:` or `https://` schemes.
- **Client-Side DNSSEC RRSIG Validation**: DNS-over-HTTPS (DoH) RRSIG verification helper `verify_dnssec()` attaching `dnssec_verified` boolean to `VerifyResult`.
- **Dynamic Cache-Control Max-Age Tuning**: Parses HTTP `Cache-Control: max-age=N` headers when fetching agent documents to dynamically adjust LRU cache TTLs.
- **Provenance & Reversibility Guard**: Fail-closed `ProvenanceGuard` ensuring un-bound tool self-assertions resolve to `IRREVERSIBLE` (OWASP AISVS v1.0 C9.2.3 canonicalization).
- **Ledger Chain Verification**: Independent `LedgerChainVerifier` querying `/ledger/chain/{chain_id}` to prevent self-referential payload truncation during reduction.
- **Discovery API**: Directly fetch and parse an agent's `creduent.json` (with legacy `agent.json` fallback) from their well-known endpoint without needing the registry.
- **Framework Integrations**: Native middleware/tools for **CrewAI**, **LangGraph**, **AutoGen**, **LangChain**, **LlamaIndex**, **Microsoft Semantic Kernel**, and **Google ADK**.
- **Identity-Based Rate Limiting (IBRL / CREDUENT-008)**: Enforce request throttling per cryptographically verified `agent_id` using `IBRLMiddleware` (FastAPI / Starlette) with Redis sliding window logs and in-memory LRU fallback.
- **Cryptographic Delegation & PoP Verification (CREDUENT-007)**: Issue attenuated Creduent Delegation Tokens (`sign_delegation`), verify multi-hop delegation chains (`verify_delegation_chain`), and bind Proof-of-Possession (`sign_pop_header`, `verify_pop_header`) to stop token replay vulnerabilities.
- **Code-Execution Sandbox Guard (`evaluate_sandbox_call`)**: Host-side enforcement for sandboxed code execution combining `verify_document`, optional `verify_delegation_chain`, `assert_safe_target_url` SSRF IP-pinning, `evaluate_admission` gating, and host-signed `PoP` headers (`examples/sandbox_guard.py`).
- **Cross-Registry Root-and-Node Trust & Federated Attestation (`CREDUENT-005`)**: Verify 2-hop `Root -> Node -> Agent` attestation chains (`verify_federated_attestation`), fetch `/.well-known/creduent-registry.json` metadata (`fetch_registry_metadata`), and sign/verify third-party endorsements (`sign_third_party_attestation`, `verify_third_party_attestation`).
- **StatusList Bitstring Revocation (`CREDUENT-010`)**: Encode and check compressed `gzip+base64url` revocation bitvectors (`encode_status_list`, `check_status_list`) in $O(1)$ offline time.
- **W3C VC v2.0 Export & Verification (`CREDUENT-011`)**: Export attestations and endorsements as W3C Verifiable Credentials v2.0 (`export_verifiable_credential`) and verify `eddsa-jcs-2022` proofs (`verify_verifiable_credential`).
- **Least-Disclosure Capability Discovery (`CREDUENT-012`)**: Query `GET /agents?capability=...` via `discover_agents()` with minimal projection, SSRF validation, and PoP headers for `fleet` visibility.
- **Ephemeral Subagent Pointers (`CREDUENT-013`)**: Mint, verify, and resolve short-lived (`<= 3600s`) CDT-bound `#ephemeral:<nonce>` pointers anchored to DNSSEC-verified parent keys (`create_ephemeral_pointer`, `verify_ephemeral_pointer`, `resolve_ephemeral_pointer`).
- **Interoperable Agent Metadata Exporter**: Project manifests and attestations to NANDA `AgentFacts`, OASF, and W3C VC v2.0 (`export_agent_facts`).
- **Unified CLI `creduent`**: Out-of-the-box CLI commands for CRD scaffolding, signing, and capability discovery.

---

## Protocol Standards

- **Protocol overview**: [idevsec.com/creduent](https://idevsec.com/creduent)
- **URI scheme**: `creduent://` (IANA CRI Scheme Number 1045)
- **Technical reference**: [idevsec.com/creduent/docs](https://idevsec.com/creduent/docs)
- **Standards documents**: [github.com/idevsec/creduent](https://github.com/idevsec/creduent) (CREDUENT-001 through CREDUENT-008)
- **CI & Supply-Chain Security**: Automated DCO enforcement (`.github/workflows/dco.yml`) and credential-free PyPI OIDC Trusted Publishing with digital attestations (`.github/workflows/release.yml`).

---

## Installation

```bash
pip install creduent
```

To install with specific framework integration support:
```bash
pip install "creduent[crewai]"
pip install "creduent[langgraph]"
pip install "creduent[autogen]"
pip install "creduent[langchain]"
pip install "creduent[llamaindex]"
pip install "creduent[all]"
```

---

## Agent Framework Integrations

Creduent provides native verification adapters for major AI agent frameworks, ensuring you can verify another agent's identity before interacting with it.

### CrewAI
```python
from creduent.integrations.crewai import CreduentVerificationTool
from crewai import Agent, Task, Crew

verify_tool = CreduentVerificationTool()

security_agent = Agent(
    role='Security Verifier',
    goal='Verify the identity of external agents before interacting',
    backstory='You are a strict security officer enforcing the Creduent protocol.',
    tools=[verify_tool]
)
```

### LangGraph
```python
from creduent.integrations.langgraph import create_verification_node
from langgraph.graph import StateGraph

def my_agent_node(state):
    # your logic
    pass

workflow = StateGraph(MyState)
# Insert verification middleware before interaction
workflow.add_node("verify_agent", create_verification_node("creduent://example/target_agent"))
workflow.add_node("interact", my_agent_node)
workflow.add_edge("verify_agent", "interact")
```

### AutoGen
```python
from creduent.integrations.autogen import CreduentAgentMiddleware
import autogen

# Wrap your assistant to automatically verify incoming/outgoing agent messages
secure_assistant = CreduentAgentMiddleware(
    autogen.AssistantAgent(name="assistant", llm_config=llm_config)
)
```

---

## Command Line Interface (CLI v2)

The new unified `creduent` CLI uses a YAML-first CRD (Custom Resource Definition) approach to manage your agent identities.

### 1. Scaffold `agent.yaml`
```bash
creduent init
```
*Creates a draft `agent.yaml` in the current directory.*

### 2. Generate Keys
```bash
creduent keygen
```
*Generates Ed25519 keys inside `.creduent/keys/` and prints your public key.*

### 3. Build & Sign `agent.json`
```bash
creduent build
```
*Reads `agent.yaml` and `.creduent/keys/private.pem` (or `CREDUENT_PRIVATE_KEY` env var) and compiles a fully canonicalized, signed `agent.json` ready for deployment.*

### 4. Discover Agent Capabilities
```bash
# Public discovery
creduent discover creduent://idevsec/steward

# Authenticated discovery (presents your agent identity)
creduent discover creduent://idevsec/steward --as creduent://my_org/my_agent
```

---

## API Reference

### `compute_next_key_hash(next_public_key: str) -> str`
Computes a `sha256:<64-hex>` pre-rotation commitment for an `ed25519:<base64>` public key.

### `verify_key_rotation(previous_doc: dict, rotated_doc: dict) -> tuple[bool, Optional[str]]`
Verifies that `rotated_doc` passes cryptographic verification and that at least one active public key in `rotated_doc` matches the pre-committed `next_key_hash` in `previous_doc`.

### `compute_tool_schema_hash(tools: list) -> str`
Computes a deterministic `sha256:<64-hex>` hash over RFC 8785 JCS canonicalized tool definitions.

### `verify_tool_schema_pin(doc: dict, observed_tools: list) -> tuple[bool, Optional[str]]`
Verifies observed MCP/agent tool definitions against the pinned `tool_schema_hash` in a signed manifest (`MCP03` rug-pull protection).

### `evaluate_admission(...) -> AdmissionResult`
Deterministic single-call Policy Enforcement Point returning `"allow"`, `"require_approval"`, or `"deny"` across identity, DNSSEC, tool-schema pinning, CDT delegation, and `ProvenanceGuard` reversibility.

### `discover(target_agent_id: str, my_agent_id: str = None, private_key_pem: str = None) -> DiscoveryResult`
Resolves an agent's URL from the registry, fetches their `agent.json`, verifies its cryptographic signature and DNS bindings offline, and returns their capabilities. Can optionally perform authenticated discovery using your own key.

### `sign(draft: dict, private_key_pem: str) -> dict`
Signs a draft agent document using JCS canonicalization (RFC 8785) + Ed25519. Returns signed document with the `keys` and `signature` fields.

### `verify(target: str | dict) -> VerifyResult`
Verifies a self-signed agent.json. Accepts dict, HTTPS URL, domain, local path, or `creduent://` URI.
- `result.valid`: bool
- `result.agent_id`, `result.keys`, `result.endpoint`, `result.capabilities`
- `result.error`: str or None

### `register(agent_id, domain, agent_json_url, registry_url?) -> RegisterResult`
Registers an agent with the Creduent registry.
- `result.success`: bool
- `result.attestation`: dict (level, issued_at, expires_at, ...)

### `attest(agent_id, registry_url?) -> AttestResult`
Fetches attestation status for an agent from the registry.

### `agent_to_did(agent_uri: str, scheme: str = "creduent") -> str`
Converts an `creduent://` URI into a standard `did:creduent` or `did:web` identifier string.

### `did_to_agent(did_uri: str) -> str`
Converts a `did:creduent` or `did:web` identifier back to an `creduent://` URI.

### `agent_to_did_document(agent_doc: dict, scheme: str = "creduent") -> dict`
Generates a standard W3C DID Document (JSON-LD compliant) containing `verificationMethod` and `authentication` assertions from an agent identity document.

### `IBRLMiddleware(app, limiter=None)`
Starlette / FastAPI middleware enforcing Identity-Based Rate Limiting per cryptographically verified `agent_id` or IP address.
```python
from fastapi import FastAPI
from creduent import IBRLMiddleware

app = FastAPI()
app.add_middleware(IBRLMiddleware)
```

### Delegation & Proof-of-Possession (CREDUENT-007)
Issue time-bound, capability-attenuated delegation tokens and verify delegation chains:
```python
from creduent import sign_delegation, verify_delegation_chain, sign_pop_header

# 1. Parent issues a delegation token (CDT) to a child agent
cdt = sign_delegation(
    delegator_private_key=parent_private_pem,
    delegator_uri="creduent://corp/orchestrator",
    delegate_uri="creduent://corp/researcher",
    delegate_public_key="ed25519:<child_pubkey>",
    constraints={"allowed_capabilities": ["scan", "query"], "max_reversibility": "reversible"},
    ttl_seconds=1800,
)

# 2. Child signs short-lived Proof-of-Possession (PoP) header for a downstream request
pop_sig, pop_ts = sign_pop_header(
    delegate_private_key=child_private_pem,
    http_method="POST",
    uri_path="/api/v1/search",
    token_id=cdt["token_id"],
)

# 3. Gateway verifies delegation chain, constraint narrowing, and PoP key binding
result = verify_delegation_chain(
    cdt_chain=[cdt],
    target_action="search",
    required_capability="scan",
    pop_signature=pop_sig,
    pop_timestamp=pop_ts,
    http_method="POST",
    uri_path="/api/v1/search",
    trusted_public_keys={"creduent://corp/orchestrator": "ed25519:<parent_pubkey>"},
)
assert result.valid is True
```

---

### Code-Execution Sandbox Guard (`evaluate_sandbox_call`)

Enforce host-side Creduent verification, SSRF target URL validation, admission gating, and Proof-of-Possession (`PoP`) header minting around sandboxed code execution (`examples/sandbox_guard.py`):

```python
from creduent import evaluate_sandbox_call

guard = evaluate_sandbox_call(
    agent_doc=agent_doc,
    target_url="https://api.example.com/v1/search",
    tool_name="search_docs",
    expected_agent_id="creduent://example.com/bot",
    reversibility_class="read_only",
    observed_tools=tools,
    is_registry_bound=True,
    host_private_key=private_pem,
    http_method="POST",
    token_id="sandbox-call-1",
)
assert guard.allowed is True
```

---

## Contributing
Bugs, feature requests, and pull requests welcome via [GitHub Issues](https://github.com/idevsec/creduent/issues).

## Security & Hardening

The Creduent Python SDK enforces key safety and signature verification practices:

- **Strict Key Storage Permissions:** Key generation commands (`creduent keygen` in the CLI and `creduent-sign generate-keys` in the signing tool) automatically restrict the saved private key file's permissions to `0o600` (read/write by owner only) on Unix-based systems.
- **Fail-Closed Verification:** Any validation parsing error or timestamp format discrepancy defaults to marking the verification or attestation status as invalid, guarding against format injection attacks.

---

## License

Licensed under the **[Apache License 2.0](LICENSE)**. See the [LICENSE](LICENSE) file for the full legal text.

<!-- mcp-name: io.github.idevsec/creduent -->
