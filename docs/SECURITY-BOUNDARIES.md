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


## Implemented MVP controls and current limitations

- Merchant API keys are generated with cryptographically secure randomness. Only a SHA-256 digest and non-secret prefix are persisted. The raw key is returned once at creation.
- API key scopes are enforced on merchant, Payment Intent, verification, and Receipt routes. Keys can be listed, created, and revoked by a key with api_key:manage.
- Merchant signing private keys are never requested. Registration accepts a canonical Base64 Ed25519 public key. Merchant domain identity remains UNVERIFIED.
- Payment Intent requests reject duplicate JSON object keys, unknown protocol fields, floating-point values, unsafe integers, malformed nonces, invalid Payment IDs, invalid profile hashes, and invalid Ed25519 signatures.
- Payment Intent canonicalization and hashing use RFC 8785 JCS and explicit domain separation.
- Candidate Chain/Asset Profiles are not eligible for production verification. The verification service returns INDETERMINATE before querying RPC when a required profile is not frozen.
- EVM and TRON adapters are read-only. They require two configured endpoints, compare observations, and report source independence as UNASSESSED. Matching RPC responses alone cannot produce VERIFIED.
- Receipt manifests bind the signed Intent, merchant signature, and submitted settlement locator. The settlement locator remains explicitly UNVERIFIED until independent chain evidence is acquired.
- The public Receipt verifier validates receipt structure, embedded Intent signature, Payment ID, profile references, and manifest integrity. It does not yet independently validate domain ownership, Registry state, or chain finality.
- Registry claims are marked UNAVAILABLE. No Registry contract address or claim is fabricated.
- Request IDs, unified error responses, response no-store headers, and a process-local per-IP rate limiter are implemented. The limiter is not distributed and must be replaced or fronted by a shared gateway policy for multi-worker production.
- Docker applies Alembic migrations before starting the API. Production DNS, TLS, hosting, monitoring, secret management, and live RPC credentials are not configured by this repository workflow.


## Receipt issuer controls

- Receipt JSON is validated against the vendored CloudChainPay Protocol v0.1 Payment Receipt JSON Schema.
- Receipt content hashes use RFC 8785 canonicalization and the protocol-defined domain separator. A detached Ed25519 Receipt Issuer signature binds the canonical content hash, issuer ID, and key ID.
- The Receipt Issuer private key is separate from merchant signing keys and must be supplied through a secret manager as RECEIPT_ISSUER_PRIVATE_KEY_HEX. There is no generated or hard-coded production key. Receipt issuance returns 503 when issuer configuration is absent or invalid.
- The public key is embedded in issuer key-status evidence so the signature can be checked cryptographically. That embedded key is not a trust anchor; issuer authority remains INDETERMINATE until an independent issuer-key registry or equivalent trust source exists.
- Receipt evidence manifests bind the canonical Intent, merchant signature, and settlement locator. The verifier checks item IDs, safe relative paths, byte lengths, and SHA-256 hashes.


## Request and verification audit controls

- Payment Intent bodies are streamed with a 64 KiB limit. Receipt verification bodies are streamed with a 2 MiB limit; oversized requests are rejected before full buffering.
- Each Payment Intent verification attempt is persisted with option, chain, transaction locator, status, reason code, and structured report. The API exposes a bounded merchant-scoped verification history endpoint.
- A receipt selects the latest verification attempt for its own Payment Option; it does not accidentally attach another chain option's report.


## API key expiration

Merchant API keys may be issued with an explicit lifetime from 60 seconds through 365 days. Expiration is checked on every authenticated request. Key listing exposes expiry and revocation timestamps; raw key material is never retrievable after creation.


## Merchant domain-control challenge

The initial merchant API key is management-only while the merchant remains PENDING. Domain control requires the same 256-bit challenge value in DNS TXT and an HTTPS well-known document. HTTPS redirects are rejected; TLS certificate validation is enabled; DNS answers must be public IPs; the connected peer IP must match the prevalidated DNS answer; and response bodies are limited to 16 KiB. The challenge value is stored only as a SHA-256 hash and expires after 15 minutes.

A successful domain-control challenge does not set identity_status=VERIFIED and does not activate the merchant. Full activation remains gated on the signed identity record and Registry authority/finality verification.
