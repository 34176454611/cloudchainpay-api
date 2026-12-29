# Merchant Integration Guide

## 1. Register a merchant

Generate an Ed25519 signing key pair in your own secure environment. Only submit the public key. Never send a private key to CloudChainPay.

Request: POST /api/v1/merchants

    {
      "display_name": "Example Merchant",
      "domain": "merchant.example.com",
      "signing_key_id": "primary-2026",
      "signing_public_key": "<base64-encoded-32-byte-Ed25519-public-key>"
    }

The response contains an API key exactly once. Store it in a secret manager. The database stores only its SHA-256 hash. Registration returns status=PENDING and identity_status=UNVERIFIED; no payment or ordinary merchant operation is enabled until domain control is proven.

## 2. Authenticate

Send the API key as a Bearer token in the Authorization header. API keys have explicit scopes: merchant:read, merchant:manage, payment_intent:create, payment_intent:read, payment_intent:verify, receipt:create, receipt:read, and api_key:manage.

## 3. Manage merchant status

The merchant can suspend or reactivate its API access using a key with the merchant:manage scope.

Request: POST /api/v1/merchants/me/status

    {"status": "SUSPENDED"}

Allowed values are ACTIVE and SUSPENDED. A suspended merchant can use only the merchant:manage scope to reactivate itself. Other API operations are denied while suspended.

## 4. Create a Payment Intent

The signed envelope must follow CloudChainPay Protocol v0.1. The inner intent object includes protocol_version, merchant_id, payment_id, order_reference, 16-byte order_nonce, 16-byte payment_nonce, payment_options, issued_at, and expires_at.

Each payment option binds an exact Chain Profile reference, Asset Profile reference, chain reference, recipient, positive integer amount_base_units, binding/finality profile names, and a chain-scoped recipient commitment. The API resolves the exact profile document and verifies its domain-separated content hash. The merchant signs the RFC 8785 JCS Intent Hash using Ed25519 and the protocol-defined signing message.

Request: POST /api/v1/payments/intents

    {
      "intent": {
        "protocol_version": "0.1",
        "merchant_id": "dns:merchant.example.com",
        "payment_id": "ccp1_<64-lowercase-hex>",
        "order_reference": "order-2026-0001",
        "order_nonce": "<32-lowercase-hex>",
        "payment_nonce": "<32-lowercase-hex>",
        "payment_options": ["<one-to-sixteen-protocol-conformant-options>"],
        "issued_at": "2026-12-29T00:00:00Z",
        "expires_at": "2026-12-29T00:15:00Z"
      },
      "signature": {
        "signature_version": "0.1",
        "signature_algorithm": "Ed25519",
        "key_id": "primary-2026",
        "intent_hash": "<64-lowercase-hex>",
        "signature": "<canonical-base64-ed25519-signature>"
      }
    }

The placeholders are not literal protocol values. Derive Payment ID, recipient commitment, Intent Hash, and signature using the protocol algorithms and actual profile references. The signed `order_reference` is the merchant order idempotency key and is unique per merchant. Replaying the identical signed Intent returns the original Payment Intent with HTTP 200; submitting a different signed Intent for the same order_reference returns HTTP 409 `ORDER_REFERENCE_CONFLICT`. A duplicate Payment ID also returns HTTP 409.

## 5. Verify a submitted transaction

Request: POST /api/v1/payments/{payment_id}/verify

    {
      "option_id": "ethereum-usdt",
      "transaction_id": "0x<64-hex-transaction-hash>",
      "event_index": 0
    }

Ethereum uses JSON-RPC. TRON uses FullNode/SolidityNode HTTP endpoints. Configure at least two endpoints for the relevant chain using ETHEREUM_RPC_URLS or TRON_RPC_URLS (comma-separated). The adapters check network identity, transaction/receipt data, exact transfer contract, recipient, raw amount, event index, and chain-specific finality observations.

A matching RPC observation is not sufficient to return VERIFIED. The current vendored profiles are candidates and source independence/finality policy gates remain open. The current expected result for these profiles is INDETERMINATE. The latest verification report is persisted on the Payment Intent. GET /api/v1/payments/{payment_id}/status returns intent_status, verification_status, and payment_status. GET /api/v1/payments/{payment_id}/verifications returns the persisted verification-attempt history for each Payment Option. payment_status remains UNCONFIRMED unless a Payment Option reaches VERIFIED after every mandatory verification gate. Overall verification is aggregated across alternative options: any VERIFIED option keeps the payment VERIFIED; REJECTED is returned only when every option has a latest REJECTED result; otherwise an attempted but unresolved payment remains INDETERMINATE.

## 6. Issue and verify a preliminary receipt

Request: POST /api/v1/receipts/payments/{payment_id}

    {
      "option_id": "ethereum-usdt",
      "transaction_id": "0x<64-hex-transaction-hash>",
      "event_index": 0
    }

Receipt issuance requires a persistent Receipt Issuer Ed25519 key configured through RECEIPT_ISSUER_ID, RECEIPT_ISSUER_KEY_ID, and RECEIPT_ISSUER_PRIVATE_KEY_HEX. Keep the private key in a secret manager; do not commit it. The Receipt is validated against the protocol v0.1 JSON Schema and carries a JCS content hash plus a detached Ed25519 Receipt Issuer signature. The embedded issuer public key permits cryptographic checking but is not independently anchored to a trusted issuer registry. The current receipt remains a preliminary portable evidence container. It includes the signed Intent, merchant key reference, manifest hashes, submitted settlement locator, and explicit missing Registry/finality/chain evidence states. It is not proof that funds were transferred.

A third party can submit the receipt to POST /api/v1/receipts/verify. This implementation independently checks the embedded Intent signature, Payment ID derivation, exact profile references, and manifest integrity. It reacquires chain observations from configured RPC endpoints when the referenced profiles are eligible. The current profiles are candidates, so no chain query is performed. It still does not independently verify merchant domain identity or Registry state, and source independence/finality policies remain open; it therefore returns INDETERMINATE, not VERIFIED.

## 7. Operational notes

- Keep signing private keys and API keys outside this service.
- Rotate and revoke API keys through the key-management endpoints.
- Use HTTPS in production.
- The process-local rate limiter is a development baseline, not a distributed rate-limit solution.
- Do not treat an API status as a substitute for independently checking receipt evidence.


## TRON Mainnet option

A TRON payment option uses the protocol's TRON Mainnet Chain Profile and TRON USDT Asset Profile. Its chain reference is `tron:728126428`, its asset standard is `trc20`, and the recipient must use the profile's accepted canonical representation. The profile identifier is `tron.mainnet`; the USDT asset profile identifier is `asset.usdt.tron`. The profile version and content hash must be copied from the exact vendored profile documents and computed using the protocol-defined domain-separated JCS content-hash algorithm. Do not copy a guessed hash.

The option uses a TRC-20 transfer binding profile and the TRON solidified-block finality profile. Configure two TRON RPC base URLs in `TRON_RPC_URLS`. The current profile remains `candidate`, so the verification API intentionally returns `INDETERMINATE` until the profile is frozen and source/finality policies are approved.


API key expiry: when creating a key through POST /api/v1/merchants/me/api-keys, include `expires_in_seconds` (60–31536000). The response includes `expires_at`. Omit the field only when a non-expiring key is intentionally required.


## Merchant domain-control proof

Protocol v0.1 requires both HTTPS and DNS TXT challenges to contain the same unique 256-bit value.

1. Call `POST /api/v1/merchants/me/identity-challenges`. The response includes a 64-character hexadecimal `txt_value`, the DNS `txt_name`, an HTTPS URL, and a 15-minute expiry.
2. Publish the exact `txt_value` as the TXT record at the returned `txt_name`.
3. Publish the following JSON document at `https://[merchant-domain]/.well-known/cloudchainpay-challenge`:

    {
      "protocol": "cloudchainpay",
      "protocol_version": "0.1",
      "merchant_id": "dns:merchant.example.com",
      "challenge": "[same 64-character txt_value]",
      "challenge_expires_at": "[exact expires_at returned by API]",
      "registration_context": "[challenge_id returned by API]"
    }

4. Call `POST /api/v1/merchants/me/identity-challenges/{challenge_id}/verify` with `{"challenge_value":"[same 64-character value]"}`.

The verifier requires the DNS TXT value and HTTPS document to match the same stored challenge. Unless DNSSEC is separately validated, the DNS response is not a cryptographically authenticated DNS proof. HTTPS verification requires a valid TLS certificate, a public DNS destination, no redirects, a response peer IP matching the prevalidated DNS answers, and the expected document fields. Responses are limited to 16 KiB.

Successful dual proof sets `identity_status=DOMAIN_CONTROL_VERIFIED`; the merchant remains `PENDING`. This is intentional. Full protocol identity verification still requires a signed Merchant Identity Record, Registry Authority proof, a verifiable Registry transaction, and Registry finality. Those steps are not yet implemented, so domain control alone cannot activate payment operations. DNS/HTTPS observations also do not establish legal-entity ownership or permanent domain control.

Only a SHA-256 hash of the challenge value is stored. New challenges supersede earlier pending challenges.


## Third-party Merchant Identity Record verification

Submit an ordered identity record history to `POST /api/v1/merchants/identity/verify`. Optionally include `intent` and `signature` together to verify that the Intent signing key was authorized by the anchor-signed identity snapshot at `issued_at`:

    {
      "records": [
        {"record_version": "0.1", "...": "<signed record fields>"},
        {"record_version": "0.1", "...": "<next signed record fields>"}
      ]
    }

The verifier validates the published JSON Schema, Ed25519 identity-anchor signatures, record hashes, contiguous identity versions, predecessor links, authority epoch transitions, domain-challenge non-reuse, and merchant signing-key lifecycle. When an Intent is supplied, it also checks the Intent signature against the signing-key state in the latest identity snapshot issued no later than the Intent’s asserted `issued_at`. Invalid schema, signatures, or history return a structured `REJECTED` report.

A cryptographically valid history returns `INDETERMINATE`, not `VERIFIED`. The endpoint attempts to reacquire the latest record’s DNS TXT and HTTPS challenge while that challenge remains unexpired. It does not bootstrap trust in a self-declared identity anchor, make `issued_at` a trusted timestamp, authenticate a Registry deployment, verify historical domain evidence after challenge expiry, or prove Registry event inclusion/finality. It also does not establish legal-entity/KYB identity. Consumers must preserve these unresolved checks.
