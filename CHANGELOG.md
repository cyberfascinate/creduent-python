# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),

## [2.9.0] - 2026-12-18

### Added
- **Two-Tier Delegation Grants & Two-Issuer Authority (`CREDUENT-007` §12)**: Added `issue_consent_grant()`, `evaluate_effective_authority()`, `verify_two_tier_delegation()`, and `TwoTierDelegationResult` in `creduent/delegation.py`.
- **In-Process Policy Enforcement (`CREDUENT-014`)**: Added `AgentPolicyObject`, `PolicyRule`, `PolicyContext`, `PolicyDecision`, and `evaluate_policy()` in `creduent/policy.py`.
- **Wire-Level HTTP Message Signatures (`CREDUENT-015`)**: Added `sign_http_request()`, `verify_http_request()`, `compute_content_digest()`, and `HttpSignatureResult` in `creduent/http_signatures.py` with mandatory anti-replay nonce enforcement when `seen_nonces` is enabled.
- **RFC 8693 OAuth 2.0 Token Exchange & CIMD (`CREDUENT-016`)**: Added `build_token_exchange_request()`, `issue_enterprise_jwt()`, `verify_enterprise_jwt()`, and `export_cimd_metadata()` in `creduent/oauth_bridge.py`.
- **Zero-Trust Gateway & MCP Marketplace Integrations**: Added `verify_gateway_request()` / `create_asgi_gateway_middleware()` in `creduent/integrations/gateway.py` and `verify_mcp_marketplace_server()` / `build_mcp_marketplace_metadata()` in `creduent/integrations/mcp_marketplace.py`.

## [2.8.2] - 2026-12-10

### Fixed
- **PowerShell 5.1 Direct Invocation & Protected `Documents` Resilience (`creduent/protocol.py`)**: Updated `build_powershell_hook_block()` to invoke `creduent open $target` directly (avoiding `Start-Process` `ShellExecute` errors in PowerShell 5.1), added `OneDrive`/`OneDriveConsumer` `Documents` detection, and wrapped `$PROFILE` writes in `try/except OSError` so protected/missing `Documents` folders never crash `creduent protocol install`.

## [2.8.1] - 2026-12-10

### Added
- **OS `creduent://` Protocol Handler (`creduent/protocol.py`)**: Added `creduent protocol install|uninstall|status [--no-powershell]` and `creduent open <uri> [--cli]` to `creduent/cli.py` for Windows Registry + PowerShell `$PROFILE`, macOS `Info.plist`, and Linux `.desktop` registration (`tests/test_protocol.py`).

## [2.8.0] - 2026-12-08

### Added
- **Least-Disclosure Capability Discovery (`CREDUENT-012`)**: Added `discover_agents()`, `LeastDisclosureAgent`, and `CapabilityDiscoveryResult` in `creduent/discovery.py` with SSRF URL validation and PoP header support for `fleet` queries (`tests/test_discovery.py`).
- **Ephemeral Subagent Pointers (`CREDUENT-013`)**: Added `create_ephemeral_pointer()`, `verify_ephemeral_pointer()`, `resolve_ephemeral_pointer()`, `EphemeralVerifyResult`, and `MAX_EPHEMERAL_TTL_SECONDS` in `creduent/ephemeral.py` with `CREDUENT-007` CDT binding, 3600s max TTL, capability attenuation, and DNSSEC enforcement (`tests/test_ephemeral.py`).
- **Interoperable Agent Metadata Exporter**: Added `export_agent_facts()` in `creduent/facts.py` projecting Creduent manifests/attestations to NANDA `AgentFacts`, OASF, and W3C VC v2.0 (`tests/test_facts.py`).

## [2.7.0] - 2026-12-08

### Added
- **Cross-Registry Root-and-Node Trust & Federated Attestation (`CREDUENT-005`)**: Added `creduent/federation.py` (`verify_federated_attestation`, `fetch_registry_metadata`, `FederatedVerifyResult`, `DEFAULT_ROOT_REGISTRY_ID`, `sign_third_party_attestation`, `verify_third_party_attestation`, `ThirdPartyAttestationResult`) for 2-hop Root -> Node -> Agent verification, Explicit Allowlist fallback, and signed third-party endorsements, with unit tests in `tests/test_federation.py`.
- **StatusList Bitstring Revocation (`CREDUENT-010`)**: Added `creduent/statuslist.py` (`encode_status_list`, `check_status_list`, `StatusListResult`) for constant-time $O(1)$ edge revocation checks (`tests/test_statuslist.py`).
- **W3C VC v2.0 Export & Verification (`CREDUENT-011`)**: Added `creduent/vc.py` (`export_verifiable_credential`, `verify_verifiable_credential`, `VcVerifyResult`, `W3C_VC_V2_CONTEXT`) with `eddsa-jcs-2022` proof support (`tests/test_vc.py`).

## [2.6.0] - 2026-12-07

### Added
- **Code-Execution Sandbox Guard (`creduent/sandbox.py`)**: Added `evaluate_sandbox_call`, `assert_safe_target_url`, and `SandboxCallResult` to enforce host-side `verify_document`, optional `verify_delegation_chain`, SSRF URL checks, `evaluate_admission` gating, and host-signed `PoP` headers for sandboxed code execution.
- **Runnable Sandbox Example (`examples/sandbox_guard.py`)**: Demonstrates host-side enforcement for `read_only` and `irreversible` tool calls.

## [2.5.0] - 2026-12-06

### Added
- **Pre-Rotation Key Commitment (`next_key_hash`)**: Added `compute_next_key_hash(next_public_key)` in `creduent/crypto.py`, `next_key_hash` format validation (`^sha256:[a-f0-9]{64}$`) and `verify_key_rotation(previous_doc, rotated_doc)` in `creduent/verify.py`, plus unit tests in `tests/test_sdk.py`.
- **Tool-Schema Hash Pinning (`tool_schema_hash`)**: Added `compute_tool_schema_hash(tools)` in `creduent/crypto.py`, `tool_schema_hash` validation and `verify_tool_schema_pin(doc, observed_tools)` in `creduent/verify.py` for `MCP03` rug-pull protection.
- **Deterministic Admission Gate (`evaluate_admission`)**: Added `creduent/admission.py` (`evaluate_admission(...)`) returning `"allow"`, `"require_approval"`, or `"deny"` across identity, DNSSEC, tool-schema pinning, CDT delegation, and `ProvenanceGuard` reversibility.
- **OIDC Trusted Publishing (`release.yml`)**: Added GitHub Actions workflow `.github/workflows/release.yml` for credential-free PyPI publishing with digital attestations on `v*` tags.
- **Automated DCO Enforcement (`dco.yml`)**: Added `.github/workflows/dco.yml` to verify `Signed-off-by` trailers on all `main` pushes and pull requests.

### Changed
- **Documentation**: Updated `README.md` to reference `creduent.json` (with legacy `agent.json` fallback), the IANA-registered `creduent://` URI scheme (CRI Scheme Number 1045), and CI/supply-chain workflows.

## [2.4.1] - 2026-11-28

### Added
- **Official MCP Registry Ownership Metadata**: Added `mcp-name: io.github.idevsec/creduent` to `README.md` for Model Context Protocol Registry package verification.

## [2.4.0] - 2026-11-28

### Changed
- **IANA `creduent://` URI Migration**: Updated `creduent.did`, `creduent.verify`, `creduent.delegation`, `creduent.challenge`, `creduent.cli`, and framework integrations to use `creduent://` and `/.well-known/creduent.json` as the primary canonical URI scheme and discovery path while preserving backward compatibility for legacy `agent://` URIs and `/.well-known/agent.json` endpoints (with HTTP 404 fallback).

## [2.3.0] - 2026-11-10

### Added
- **Cryptographic Delegation & PoP Verification (CREDUENT-007)**: Added `creduent.delegation` module implementing Creduent Delegation Token (CDT) issuance (`sign_delegation`), recursive multi-hop delegation chain verification (`verify_delegation_chain`), and Proof-of-Possession header signing/verification (`sign_pop_header`, `verify_pop_header`). Enforces capability attenuation, AISVS reversibility level ceilings, clock-skew bounds, and maximum chain depth ($\le 8$).

## [2.2.1] - 2026-09-15

### Added
- **Path Traversal Guard**: Hardened `verify.py` resolution by rejecting target path sequences containing `../` or `..\`, throwing `ValueError` on path traversal attempts.
- **Owner Scheme Validation**: Added strict validation in `verify.py` enforcing `mailto:` or `https://` schemes for `identity.owner`.
- **DNSSEC Verification**: Added `verify_dnssec()` DoH lookup helper in `creduent/utils.py` and appended `dnssec_verified` (boolean) to `VerifyResult`.
- **Dynamic Cache-Control Max-Age**: Enhanced SDK resolution cache to parse HTTP `max-age` directives from CDN response headers and dynamically tune LRU cache TTLs.

## [2.1.2] - 2026-09-10

### Added
- **Identity-Based Rate Limiting (IBRL / CREDUENT-008)**: Added `IdentityRateLimiter`, Starlette/FastAPI `IBRLMiddleware`, and `@rate_limit_by_agent` decorator supporting Redis sliding window logs and in-memory LRU fallback. Enforces agent-level throttling and emits standard headers (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, `Retry-After`).
- **DID Interoperability (`did:creduent`)**: Added W3C DID Document conversion and resolution helpers (`to_did_document()`, `from_did_uri()`) mapping `agent://` URIs bidirectionally to `did:creduent` identifiers.
- **Delegation Token (CDT / CREDUENT-007)**: Added cryptographic delegation primitives `sign_delegation()` and `verify_delegation()` for multi-agent delegation chains, constraint attenuation, and intent binding.

## [2.1.1-hotfix] - 2026-08-06

### Added
- **ProvenanceGuard**: Added `creduent.provenance.ProvenanceGuard` enforcing adapter boundary validation. Un-bound tool self-assertions default fail-closed to `IRREVERSIBLE` unless bound by a trusted Creduent policy or registry.
- **LedgerChainVerifier**: Added `creduent.ledger.LedgerChainVerifier` querying independent Ledger API (`/ledger/chain/{chain_id}`) step counts to prevent self-referential payload truncation during reduction.
- **AISVS C9.2.3 Vocabulary Normalization**: Added canonicalization mapping for OWASP AISVS v1.0 reversibility classes (`read_only`, `reversible`, `external_reversible`, `irreversible`).

## [2.1.0] - 2026-07-31

### Added
- **Native Framework Integrations**: Added native Creduent zero-trust identity verification adapters for **LangChain** (`creduent.integrations.langchain`), **LlamaIndex** (`creduent.integrations.llamaindex`), **Microsoft Semantic Kernel** (`creduent.integrations.semantic_kernel`), and **Google Agent Development Kit (ADK)** (`creduent.integrations.google_adk`).
- **Complete Framework Coverage**: Achieved 100% native verification coverage across CrewAI, LangGraph, AutoGen, LangChain, LlamaIndex, Semantic Kernel, and Google ADK.

## [2.0.10] - 2026-07-21

### Added
- **HMAC Webhook Verification**: Added `verify_webhook_signature(secret, signature_hex, timestamp, payload)` function to `creduent/webhook.py` (exported from the package root). Uses `hmac.compare_digest` for timing-safe signature matching.
- **Contributing Guidelines**: Added Project Roadmap & Wanted Features hotspots section to `CONTRIBUTING.md`.

## [2.0.9] - 2026-07-12

### Changed
- **Community Standards:** Added a direct link to `CODE_OF_CONDUCT.md` at the top of `CONTRIBUTING.md` so contributors are directed to it before participating.

## [2.0.8] - 2026-07-12

### Changed
- **Contributing Guidelines:** Added Developer Certificate of Origin (DCO) sign-off requirement and Conventional Commits message conventions to `CONTRIBUTING.md`.

## [2.0.7] - 2026-07-10


### Changed
- **Copywriting cleanup**: Replaced `utilize` with `use` in `CONTRIBUTING.md` to comply with the project's plain-language writing guidelines.

## [2.0.6] - 2026-07-09

### Changed
- **Authorship Alignment**: Updated SDK readme to reflect that the Creduent Protocol was originally created by Kashish Kanojia and is stewarded by IDevSec.
- **Resolver Fallbacks**: Swapped legacy `reconbot` test agent references with the authoritative `steward` agent URI.
- **Capabilities Standardization**: Updated test suite capability tags to standard strings (`"query"`, `"resolve"`, `"verify"`) to align with v2.0 schema validator.

## [2.0.4] - 2026-07-05

### Changed

- **Documentation & Examples:** Updated the canonical example agent identity in all documentation and docstrings. Replaced the `reconbot` test agent with `agent://idevsec/steward` to align with the authoritative registry.
- **Test Suite Updates:** Refactored unit and integration tests to validate against the authoritative `steward` agent URI instead of legacy testing stubs.

## [2.0.3] - 2026-07-04

### Fixed
- **CI Test Suite Isolation:** Wrapped FastAPI and local registry imports in `try-except` blocks inside `tests/test_challenge.py`, allowing integration tests to be skipped cleanly in remote VM environments where sibling workspaces (`creduent-vercel`) do not exist.

### Added
- **Community Standards & Styling:** Integrated `CODE_OF_CONDUCT.md`, `SECURITY.md`, `CONTRIBUTING.md`, `.editorconfig`, and `.pre-commit-config.yaml` utilizing Ruff hooks.
- **CI Workflows:** Set up automated Ruff styling checks and publication actions.

## [2.0.2] - 2026-06-27

### Changed
- **Unified Domain Name Migration:** Standardized default registry URL on `creduent.idevsec.com` across all SDK methods, default arguments, and environment configurations.

## [2.0.1] - 2026-06-27

### Fixed
- **Strict Key Storage Permissions:** Enforced owner-only read/write access (`0o600` permissions via `os.chmod`) on generated private key files in both `creduent-sign` (`sign.py`) and standard `creduent keygen` CLI (`cli.py`).

## [2.0.0] - 2026-06-23

### Added
- **v2.0 Schema Split Support**: Added dynamic parsing and version-gating for the v2.0 schema structure separating `identity`, `policy`, and `signature` blocks.
- **DNS Recovery Override Endpoint Support**: Updated SDK resolver to support recovery overrides.
- **Multisig Quorum Authorization Support**: Implemented threshold signature verification client support.
- **Expiry Enforcements**: Synced verification pipeline to handle the shortened 30-day attestation windows.

### Fixed
- **HTTP 410 Revoked Response Handling**: Fixed `attest` to cleanly catch HTTP 410 (revoked) registry status codes and return `AttestResult` with `attested=False` and `level="revoked"` instead of throwing a raw `AttestationError`.

## [0.5.0] - 2026-06-19

### Added
- **Multi-key Support**: Support for rotating signing keys via `keys` array in `agent.json` without losing historical attestation data.
- **Capability-level Attestations**: Support for `capabilities` defined as complex objects (`name` and `schema` properties).
- **Organization Namespaces**: Namespace validation allowing organizations to claim `agent://<org_name>/*` scopes.
- **Discovery API**: Native `discover()` API with support for authenticated, private capability sharing.
- **Creduent CLI v2**: Revamped CLI with `init`, `keygen`, `build`, and `discover` tools.
- **CRD Shorthand**: Support for declarative Kubernetes-style `agent.yaml` for generating `agent.json` documents.
- **Integrations**: Native verification tools/nodes for CrewAI, LangGraph, and AutoGen in `creduent.integrations`.

## [0.4.8] - 2026-06-13

### Changed
- Migrated default registry URL from `api.idevsec.com` to `creduent.idevsec.com`.

## [0.4.7] - 2026-06-11

### Fixed
- Cleaned up and consolidated public release history to remove internal packaging/deployment details.

## [0.4.6] - 2026-06-11

### Changed
- Documentation updates and formatting fixes in `README.md`.

## [0.4.3] - [0.4.5] - 2026-06-11

### Changed
- **Infrastructure:** Updated project repository URL and configured token-based PyPI publishing.
- **Maintenance:** Internal version bumps to align with registry `1.0.3` deployment and resolve publishing metadata (no public API changes).

## [0.4.2] - 2026-06-08

### Added
- Dynamic public key pinning verification support in `challenge.verify_proof` via optional argument or `CREDUENT_REGISTRY_PUBKEY` environment variable.
- Outbound IPv6 DNS resolution support in `utils.resolve_ips` using `socket.getaddrinfo`.

### Changed
- Standardized the base exception class name from `CreduEntError` to `CreduentError` for symmetry with JS/CLI, maintaining `CreduEntError` as a backward-compatible alias.

## [0.4.1] - 2026-06-02

### Fixed
- Normalized `pyproject.toml` line endings from CRLF (`\r\n`) to LF (`\n`) to look clean in diffs.
- Fixed metadata inconsistency by adding `python_requires=">=3.10"` to `setup.py` (matching `pyproject.toml`).
- Replaced the invalid `{text = "Apache-2.0 OR Commercial"}` SPDX expression in `pyproject.toml` with `license-files` declaration to properly package `LICENSE`, `LICENSE-APACHE`, and `LICENSE-COMMERCIAL` for PyPI.

### Added
- Created initial `CHANGELOG.md` for project version and release history tracking.

## [0.4.0] - 2026-06-02

### Changed
- Changed project license from MIT to Dual Licensing (Apache-2.0 and Commercial License).
- Updated package author metadata to IDevSec.
- Removed FastAPI dependency from client SDK/CLI.
- Added dynamic public key query endpoint `/registry/public-key` to registry.
- Added outbound SSRF-protected POST helper `safe_requests_post`.

### Added
- Added Challenge-Response Authentication feature: `challenge.create_proof` and `challenge.verify_proof`.

## [0.2.3] - 2026-05-31

### Changed
- Refactored `safe_requests_get` to fetch the original URL directly with `verify=True` enabled for secure SSL verification.
- Synced the SSRF safety request client between the Vercel registry server and Python SDK.

## [0.2.2] - 2026-05-30

### Added
- Added custom headers support (`User-Agent` and `Accept: application/json`) to the registry's agent verification fetch requests.

## [0.2.1] - 2026-05-29

### Added
- Complete registration guide added to README: 6-step pipeline, DNS TXT setup, error table, and checklist.

### Fixed
- Fixed function name documentation (register, attest, verify, sign).

## [0.2.0] - 2026-05-28

### Changed
- Replaced `requests.get` with `safe_requests_get` for SSRF protection.
- Updated documentation and simplified CLI usage.

### Added
- Added comprehensive Google-style docstrings and type hints.

## [0.1.5] - 2026-05-27

### Added
- Internal beta release with security features and docstring polish.

## [0.1.2] - 2026-05-26

### Added
- Initial release: core signing, verification, and registration logic.
