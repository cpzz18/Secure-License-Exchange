# Secure License Exchange — Design

**Status:** Awaiting user review  
**Date:** 2026-12-15

## Goal

Build a local Python CLI that demonstrates the course's Secure Data Exchange requirements using a fictional enterprise software license as the payload. The CLI must show the sender-to-recipient flow, AES confidentiality, SHA-256 integrity comparison, RSA digital signature verification, and clear results for valid and invalid cases.

This is an educational simulation, not a production license enforcement system. The proposed case remains subject to instructor approval.

## Scope

### Included

- Python CLI with Rich output and menu options following the PRD roadmap.
- RSA-2048 key pairs for the simulated Vendor and Client, stored as PEM files and generated only when missing. Resetting keys is an explicit action.
- Canonical JSON serialization, SHA-256 digest, RSA-PSS signature, AES-256-GCM payload encryption, and RSA-OAEP wrapping of the AES session key.
- Vendor send and Client receive flows with structured verification results.
- All five PRD scenarios: normal, inner-package tampering, forged Vendor signature, wrong recipient key/corrupt ciphertext, and hardware-MAC mismatch.
- Pytest unit and integration coverage using fictional data and an injected hardware-MAC value.

### Out of scope

- Production deployment, secure remote key provisioning, key rotation/revocation services, hardware attestation, and legal non-repudiation.
- Use of real bank, customer, or machine identifiers.
- Guaranteeing that a MAC address cannot be spoofed or cloned.

## Architecture

The project follows the PRD's module boundaries:

- `src/models.py`: license and verification result types.
- `src/crypto_utils.py`: canonical serialization, key generation/loading, SHA-256, RSA-PSS, RSA-OAEP, AES-GCM, and Base64 helpers.
- `src/vendor.py`: license creation, signing, bundle encryption, and bundle writing.
- `src/client.py`: bundle parsing/decryption, hash and signature verification, expiry and MAC checks.
- `src/attack_simulator.py`: deterministic construction of the five demo scenarios.
- `src/ui.py`: Rich panels, tables, previews, and decision banners.
- `main.py`: menu and orchestration.
- `tests/test_secure_exchange.py`: focused unit and end-to-end tests.

## Cryptographic contract and data flow

1. The Vendor validates a fictional license object and serializes the signed claims as UTF-8 canonical JSON (`sort_keys=True`, compact separators). The signed claims contain `license_data`, `issued_at` in UTC, and a schema version.
2. The Vendor hashes those exact bytes with SHA-256. It signs the 32-byte digest using RSA-PSS with MGF1-SHA256 and `Prehashed(SHA256)`.
3. The Vendor serializes an inner package containing the signed claims, digest in hex, signature in Base64, and the required verification metadata.
4. The Vendor creates a fresh 32-byte AES key and 12-byte nonce, then encrypts the inner package using AES-256-GCM. Bundle metadata is used as GCM associated data.
5. The Vendor wraps the AES key with the Client's RSA public key using RSA-OAEP with SHA-256/MGF1-SHA256 and writes the outer JSON bundle with binary values Base64-encoded.
6. The Client strictly parses and validates the bundle, unwraps the AES key with its private key, and decrypts/authenticates the ciphertext with AES-GCM.
7. The Client reconstructs the same canonical signed claims, computes SHA-256 again, compares the digest, and verifies the RSA-PSS signature against the recomputed digest and Vendor public key.
8. The Client independently evaluates expiry and the injected/local MAC value. Activation succeeds only when cryptographic and business checks pass.

The signature authenticates the signed claims; the stored hash is shown for learning and comparison, not treated as an authenticator by itself. AES-GCM failures stop inner-package verification because the payload was not authenticated/decrypted.

## Keys and local files

- `keys/vendor_private.pem` and `keys/vendor_public.pem` represent the Vendor.
- `keys/client_private.pem` and `keys/client_public.pem` represent the Client.
- `output/license_bundle.enc.json` stores the generated bundle.
- Private keys are never embedded in source. This local co-location models two roles for a classroom demonstration and is not a production key-custody design.

## Results and error handling

`VerificationResult` reports separate outcomes for decryption, hash comparison, RSA signature, expiry, and hardware binding, along with a final decision and human-readable reasons. A failed check must not be presented as a successful activation. Expected failures such as malformed input, missing key files, RSA decryption failure, AES-GCM authentication failure, and invalid RSA signatures are returned as explicit results; unexpected programming errors are not silently swallowed.

The CLI displays the canonical plaintext only in the demo flow, truncated ciphertext/signature previews, both SHA-256 values, per-check status, and a final success/rejection banner. All example identities and license data are fictional.

## Scenario and test contract

| Case | Expected observation |
|---|---|
| TC-01 Normal | Decryption, digest, signature, expiry, and MAC checks pass. |
| TC-02 Tampering | Alter `license_data`, retain the original digest/signature, and re-encrypt to the Client. AES-GCM passes; digest comparison and Vendor signature verification fail. |
| TC-03 Forged signature | Create a license and signature using a rogue key. The digest matches, but verification with the trusted Vendor public key fails. |
| TC-04 Unauthorized/corrupt bundle | A wrong Client private key fails OAEP unwrapping; a modified ciphertext fails AES-GCM authentication. Test these as distinct failure paths. |
| TC-05 Cloning simulation | A cryptographically valid license with a different injected MAC is rejected at hardware binding. |

Tests assert the individual result fields and final decision, not merely that the CLI exits. Randomized encryption is tested by round-trip and tamper behavior rather than fixed ciphertext values.

## Acceptance criteria

- `pytest` passes for the five scenarios and focused crypto/helper cases.
- The normal CLI demo shows the sender and recipient flow and ends in activation success.
- The tampering demo shows a digest mismatch and invalid Vendor signature without an unhandled traceback.
- Each other scenario reports the stage that failed, and no rejected license is shown as activated.
- The implementation remains a local educational simulation and uses only fictional example data.

## Course alignment

The implementation satisfies the PDF's minimum functions: create/accept study-case data, AES encrypt/decrypt for the authorized simulated recipient, show SHA-256, RSA sign/verify, demonstrate normal and invalid behavior, and present understandable CLI output. Hybrid key wrapping, the five-scenario matrix, Rich UI, and modular structure are roadmap enhancements from the PRD.
