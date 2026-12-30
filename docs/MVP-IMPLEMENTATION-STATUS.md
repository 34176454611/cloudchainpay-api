# MVP Implementation Status

Updated: 2026-12-29

This status is based on committed code and GitHub Actions evidence. A component is not complete merely because its directory or interface exists.

| Deliverable | Status | Implementation evidence / remaining boundary |
|---|---|---|
| FastAPI service | PARTIALLY COMPLETED | Application, routes, OpenAPI, request IDs, unified errors. Production runtime not deployed. |
| PostgreSQL schema | PARTIALLY COMPLETED | Merchant, API key, Payment Intent, Receipt, identity challenge, and order-idempotency migrations. CI applies migrations and checks ORM metadata. |
| Merchant authentication | PARTIALLY COMPLETED | API key hash storage, Bearer authentication, scopes, create/list/revoke, expiring keys, and paired DNS TXT/HTTPS domain-control challenge. Registration remains PENDING after domain control; signed Merchant Identity Record schema/signature/history validation is available through the public verifier; trusted anchor bootstrap and Registry authority/finality proof are not implemented. |
| Merchant Identity Record verification | PARTIALLY COMPLETED | Protocol v0.1 schema, Ed25519 anchor signature, identity history continuity, authority epoch, signing-key lifecycle, Intent signer authorization against historical key state, and latest live domain challenge reacquisition. Latest unexpired DNS/HTTPS evidence can be reacquired; anchor bootstrap, expired historical evidence, and Registry event/finality remain INDETERMINATE. |
| Payment Intent | PARTIALLY COMPLETED | Protocol v0.1 field checks, CP-ENC-1, recipient commitment, JCS, Intent Hash, Ed25519 verification, exact candidate profile hashes, persisted per-option verification history, monotonic alternative-option status aggregation, and per-merchant order_reference idempotency. |
| EVM verification | PARTIALLY COMPLETED | Read-only RPC adapter and ERC-20 receipt/log decoder. Production profile remains candidate; source/finality policy gates block VERIFIED. |
| TRON verification | PARTIALLY COMPLETED | Read-only SolidityNode observation, Base58Check and TRC-20 event decoder. Production profile remains candidate; event-index/finality/source policy gates block VERIFIED. |
| Receipt generation | PARTIALLY COMPLETED | Protocol JSON Schema validation, JCS content hash, Ed25519 Receipt Issuer signature, evidence manifest hashes, and explicit unavailable evidence states. Issuer authority and settlement proof are not yet independently established. |
| Third-party verification | PARTIALLY COMPLETED | Public endpoint validates Receipt Schema, content hash, issuer signature, merchant Intent signature, Payment ID, profile references, and manifest, and can reacquire chain observations when profiles are eligible. Current candidate profiles gate chain queries; issuer authority, merchant identity, Registry, source independence, and finality remain unresolved. |
| Test suite | PARTIALLY COMPLETED | 45 automated tests pass in GitHub Actions run #52778356725, including public aggregate analytics and CORS allowlist tests, including protocol crypto vectors, profile freeze gates, Receipt Schema/signature/manifest, EVM/TRON decoding, merchant-to-receipt integration, paired DNS/HTTPS domain-control checks, signed Merchant Identity Record/history verification, pending-domain collision handling, signed Payment Intent replay/conflict idempotency, alternative-option verification aggregation, and request limits. Live RPC conformance remains. |
| Docker deployment | PARTIALLY COMPLETED | Non-root Docker image, loopback-bound Compose ports, Compose health checks, automatic Alembic migration, CI image build, and Compose/PostgreSQL startup-readiness smoke test. No production host deployment. |
| Public analytics | IMPLEMENTED IN DEVELOPMENT BRANCH | Unauthenticated aggregate counters for verified merchants, Payment Intents, verification attempts, and receipts; identifiers and transaction details are excluded. Official website CORS allowlist is configurable. Production API deployment and live data connection remain pending. |
| OpenAPI | COMPLETED FOR CURRENT API SURFACE | Generated from FastAPI routes; endpoint behavior remains subject to current limitations. |
| Merchant integration docs | PARTIALLY COMPLETED | Registration, API keys, signed Intent, verification, preliminary Receipt examples. |
| API examples | PARTIALLY COMPLETED | JSON request examples in docs/MERCHANT-INTEGRATION.md. |
| Security boundaries | PARTIALLY COMPLETED | Security boundary document plus process-local rate limiting and scope enforcement. Distributed rate limiting and domain identity proof remain. |
| Java migration architecture | COMPLETED AS DESIGN DOCUMENT | docs/JAVA-MIGRATION-ARCHITECTURE.md. Java implementation is not part of this Python MVP. |

## Blocking production verification gates

- The vendored Ethereum Mainnet, TRON Mainnet, Ethereum USDT, and TRON USDT profile artifacts are still status=candidate in the protocol repository.
- Ethereum genesis/network identity, finalized checkpoint acquisition, and independent source thresholds require conformance evidence.
- TRON solidified receipt acquisition and canonical log event-index mapping require cross-provider conformance vectors.
- Asset decimals require direct on-chain reads and independent corroboration before profile freeze.
- Paired DNS TXT and HTTPS domain-control proofs are implemented. Full signed Merchant Identity Record, Registry Authority/transaction/finality verification, periodic revalidation, and legal-entity/KYB remain unimplemented.
- No production Registry deployment is configured; no Registry claim is emitted or implied.
- RPC URLs must be configured outside source control. Two endpoint observations do not by themselves prove independent operators.
- Production DNS, TLS, hosting, monitoring, and secret-management credentials are not available in this repository workflow.

No result is labelled VERIFIED while any mandatory gate is unresolved.
