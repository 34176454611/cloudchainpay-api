# Existing Protocol Compatibility Audit

**Purpose:** record only the compatibility constraints the API MVP must preserve. This is not a protocol-development workstream and does not block API delivery.

## Observed repository state

The separate cloudchainpay-protocol repository contains v0.1 draft specifications, Python reference modules, JavaScript and Go interoperability material, Solidity Registry contracts and tests, candidate chain/asset profiles, and CI validation. Its own release gates describe the specifications and implementation as draft/not production-ready. This API repository will not modify that repository.

## API-relevant constraints

- A Payment Intent is a merchant-authorized payment obligation, not proof of settlement.
- Payment ID is distinct from a transaction hash, address, or event identifier.
- The v0.1 draft defines RFC 8785 JCS canonicalization and Ed25519 signing. The API must use the exact applicable vectors and key/identity rules; it must not invent a replacement format.
- Amounts are positive integer strings in the asset's smallest unit. Floating-point monetary values and symbol-only asset identification are invalid.
- Chain references identify a specific network; asset identity is chain-specific. Ethereum Mainnet and TRON Mainnet are both required for MVP.
- A transfer must match chain, exact asset, recipient, amount, and an unambiguous transfer locator.
- Verification distinguishes RPC availability, transaction execution, block inclusion, confirmation policy, and protocol finality.
- VERIFIED is prohibited when mandatory evidence, source assurance, finality, or another required predicate is missing. Missing evidence is INDETERMINATE; deterministic invalidity is REJECTED.
- A Receipt is a portable evidence object, not merely a transaction-hash JSON response.

## Reusable reference material (not production claims)

The protocol repository includes reference helpers and test vectors for Payment ID, Intent cryptography, identity records, recipient commitments, transfer locators, EVM/TRON transfer decoding, receipt integrity/cryptography, profile resolution, RPC observations, Registry claims, and verification-report outcome selection.

These are compatibility references. Their presence does not establish a complete production verifier, authenticated RPC provenance, independently corroborated finality, frozen production profiles, or deployed Registry state.

## Explicitly out of MVP critical path

- Protocol specification consolidation, amendment, or refactoring.
- Registry contract deployment or Registry Claim implementation.
- Protocol repository changes.
- BNB Smart Chain production support (retain extensible EVM architecture only).
- Claims of a fully independent verifier beyond the predicates actually implemented.

## Compatibility risks

1. Protocol v0.1 is draft and has open chain/asset profile gates.
2. Registry identity bootstrap has a documented first-registration squatting risk; do not depend on it for initial API delivery.
3. The protocol release gates state that complete independent verification and finality evaluation are incomplete.
4. Candidate asset profiles must not be treated as production-frozen without required on-chain corroboration.

## Execution decision

Build the API service first. Implement a bounded off-chain MVP with Ethereum Mainnet and TRON Mainnet adapters, explicit profile configuration, strict evidence handling, and fail-closed outcomes. Keep Registry integration behind a future adapter boundary. Do not modify or deploy protocol contracts as part of API delivery.
