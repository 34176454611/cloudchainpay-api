# Java Backend Migration Architecture

## Objective

The Python service is the first executable MVP. The second-stage Java backend must preserve the externally observable API, database semantics, protocol byte encodings, and receipt formats. Migration is an implementation replacement, not a protocol redesign.

## Compatibility invariants

1. Keep the same versioned HTTP paths, JSON field names, validation rules, status codes, and error envelope.
2. Preserve PostgreSQL identifiers, column types, constraints, indexes, timestamp semantics, and JSONB document shapes.
3. Reproduce Payment ID CP-ENC-1 byte-for-byte.
4. Reproduce recipient commitment CP-RC-1 byte-for-byte.
5. Reproduce RFC 8785 canonicalization, Intent Hash domain separation, and Ed25519 signing-message construction exactly.
6. Preserve the distinction between REJECTED, INDETERMINATE, and VERIFIED. A Java implementation must not promote missing evidence to VERIFIED.
7. Preserve exact Chain Profile and Asset Profile version/hash resolution. Do not silently select a newer profile.
8. Preserve receipt manifest hashing over canonical evidence bytes and raw file bytes according to the manifest rule.

## Suggested Java runtime

- Java 21 LTS.
- Spring Boot 3.x for HTTP and dependency injection.
- Bean Validation for request validation.
- Jackson configured for strict duplicate-key rejection and bounded numeric handling.
- PostgreSQL JDBC with Flyway or Liquibase migrations.
- A reviewed RFC 8785 JCS implementation.
- A reviewed Ed25519 implementation from the JDK cryptographic provider or a vetted provider.
- WebClient/HTTP client adapters for EVM JSON-RPC and TRON FullNode/SolidityNode APIs.

Dependency versions should be pinned and reviewed when the Java phase begins.

## Module boundaries

- api: controllers, HTTP request/response DTOs, error mapping, OpenAPI compatibility.
- application: merchant, API-key, payment-intent, verification, and receipt use cases.
- domain: protocol value objects, state transitions, verification outcomes, and policy decisions.
- protocol: Payment ID, recipient commitment, JCS, Intent Hash, Ed25519, profile resolution, receipt manifest.
- chain-evm: EVM JSON-RPC acquisition and receipt/log decoding.
- chain-tron: TRON HTTP acquisition, Base58Check, transaction-info/log decoding, solidified receipt handling.
- persistence: PostgreSQL repositories and transaction boundaries.
- operations: readiness, request IDs, metrics, structured logs, and rate-limit integration.

Chain adapters must remain separate. TRON must not be modeled as an EVM network.

## Database migration

Use the existing PostgreSQL schema as the compatibility baseline. Before switching production traffic:

1. Generate Java ORM/record mappings from the current schema.
2. Run migration validation against a clean PostgreSQL database.
3. Run schema-diff checks between Python metadata and Java migration metadata.
4. Run read-only compatibility tests against anonymized Python-created records.
5. Verify JSONB serialization and timestamp timezone behavior.
6. Do not run Python and Java writers concurrently until transaction ownership and deployment cutover are explicitly designed.

## Conformance and test strategy

The protocol repository's published vectors are normative test inputs. Java CI must run the same vectors as Python for:

- CP-ENC-1 Payment ID preimage and output.
- Recipient commitment preimage and output.
- RFC 8785 canonical Intent bytes.
- Intent Hash.
- Ed25519 signing message and signature verification.
- Exact Chain/Asset Profile content hashes.
- ERC-20 and TRC-20 transfer decoding.
- Receipt manifest byte lengths and SHA-256 values.
- Verification state mapping and negative cases.

Add cross-language tests in which Python creates an Intent/Receipt and Java verifies it, and vice versa. Test malformed JSON, duplicate keys, integer boundaries, invalid Base64, wrong key IDs, profile substitution, chain mismatch, event mismatch, reorg/provisional finality, missing source records, and conflicting RPC observations.

## Cutover

The Java service should first run in shadow/read-only mode against a copy of production data. Compare deterministic outputs and structured verification reports. Switch traffic only after conformance tests pass and rollback is proven. Keep the Python implementation available until the cutover window and data compatibility checks are complete.

The Java phase does not remove the need to freeze Chain/Asset/Finality Profiles, complete merchant identity verification, or define source-independence thresholds.
