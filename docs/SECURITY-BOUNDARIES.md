# Security Boundaries — CloudChainPay API MVP

## Trust boundaries

1. Merchant client: untrusted request source. Validate every field and enforce merchant ownership.
2. Merchant API key: authenticates API access only. Store a one-way cryptographic hash; support scope, expiry, rotation, and revocation. Never log or return a stored secret.
3. Merchant signing key: remains under merchant control. The service verifies signatures and must never request or store merchant private keys.
4. Database: trusted for durable application state but not a substitute for blockchain evidence or Registry proof. Enforce uniqueness and transaction boundaries.
5. RPC/indexing providers: external, potentially faulty or malicious evidence sources. Record provider identity and raw evidence references; a provider response alone is not independent corroboration.
6. Public blockchains: transaction execution and inclusion are not automatically equivalent to finality. Apply chain-specific policies.
7. Receipt issuer/service: an issuer signature establishes provenance/integrity, not truth of the underlying payment. Preserve evidence required for independent checking.
8. Deployment environment: secrets, RPC credentials, database credentials, TLS keys, and operational access must be managed outside source code and chat.

## Mandatory controls

- Hash API keys using a suitable one-way keyed or salted construction; compare safely and support immediate revocation.
- Use least-privilege scopes, merchant ownership checks, request size limits, input validation, rate limits, and abuse-resistant authentication.
- Never store merchant private signing keys.
- Use parameterized database access, migrations, least-privilege DB roles, backups, and tested restore procedures.
- Keep secrets out of logs, exception traces, API responses, Git history, and test fixtures.
- Use idempotency and database uniqueness constraints to prevent duplicate intent creation, verification races, and transfer reuse.
- Preserve raw chain evidence or content-addressed references with hashes and source metadata.
- Validate chain ID/network identity and asset contract identity. Never identify an asset by symbol alone.
- Use integer smallest-unit amounts; reject floating-point monetary values.
- Distinguish RPC query success, transaction execution success, block inclusion, confirmation threshold, and protocol finality.
- Treat unavailable, unsupported, ambiguous, or insufficiently corroborated evidence as INDETERMINATE, not VERIFIED.
- Return REJECTED only for deterministic invalidity or protocol conflict.
- Do not invent Registry addresses, claims, deployment state, or Registry-backed proof.

## Ethereum and TRON separation

Ethereum Mainnet and TRON Mainnet require separate adapters, transaction identity parsing, receipt/log decoding, address handling, and finality policies. A generic EVM implementation must not be applied to TRON. EVM extensibility for BNB Smart Chain does not imply BNB support in the MVP.

## Verification limitations to disclose

A single RPC provider can be unavailable, dishonest, stale, or backed by shared infrastructure. A successful response does not prove source independence. If the implementation cannot authenticate/corroborate evidence sources or establish required finality, it must disclose that limitation and return INDETERMINATE.

A transaction receipt or decoded transfer event supplied by a caller is not independently authenticated chain evidence. Test fixtures validate code paths, not live-chain truth.

## Operational security

- Require HTTPS in production and secure database/network configuration.
- Keep configuration in environment/secret management; commit only .env.example with placeholders.
- Pin dependency versions and scan dependencies.
- Use structured logs with sensitive-field redaction and correlation IDs.
- Restrict CORS, admin routes, database access, and deployment permissions.
- Define backup, recovery, incident response, key rotation, and vulnerability-reporting procedures.
- Do not deploy to production or change DNS/TLS without explicit owner authorization and verified access.

## Explicit non-goals for the first MVP

- Custody or signing on behalf of merchants.
- Merchant private-key collection.
- Protocol Registry deployment or Registry security claims.
- Claiming complete independent verification where evidence acquisition, source assurance, profile freeze, or finality checks are incomplete.
- Treating API/database state as on-chain proof.
