# Secure License Exchange Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a local Python CLI that demonstrates the course's Secure Data Exchange requirements with a fictional software license and the complete PRD roadmap.

**Architecture:** Keep crypto primitives, Vendor packaging, Client verification, attack scenarios, and Rich CLI in separate modules. Use canonical signed claims, RSA-PSS/SHA-256, AES-256-GCM, and RSA-OAEP to wrap the one-time AES key; test every verification stage independently.

**Tech Stack:** Python 3.10+, `cryptography`, `rich`, `pytest`.

**Spec:** `docs/superpowers/specs/2026-12-15-secure-license-exchange-design.md`

## Global Constraints

- Python 3.10+; use `cryptography`, `rich`, and `pytest`.
- RSA key pairs use 2048-bit keys; RSA-PSS and RSA-OAEP use SHA-256/MGF1-SHA256.
- AES uses a 32-byte session key and a 12-byte nonce with GCM authentication.
- All example license/customer data is fictional; never hardcode private key material.
- The project is a local educational simulation, not production license enforcement.
- Current workspace is not a Git repository; do not add commit steps or initialize Git as part of implementation.

## Review Focus

- Missing fields, wrong JSON types, malformed Base64, or unsupported bundle versions must be rejected explicitly rather than crashing.
- Invalid ciphertext, nonce, or wrapped-key lengths must fail at the correct GCM/OAEP boundary.
- A license remains valid through its `expiry_date` in UTC; it expires when the UTC date is later than that date.
- MAC comparison is case-insensitive for the canonical colon-separated format; malformed MAC values are rejected.
- A one-sided/missing key pair must not silently regenerate and invalidate existing bundles; require an explicit reset with a clear message.

---

## File Structure

- `requirements.txt`: runtime and test dependencies.
- `main.py`: menu orchestration and executable entry point.
- `src/__init__.py`: package marker.
- `src/models.py`: `LicenseData`, `VerificationResult`, and license/MAC validation.
- `src/crypto_utils.py`: key, serialization, digest, signature, encryption, key-wrapping, and Base64 primitives.
- `src/vendor.py`: signed inner package and encrypted bundle creation.
- `src/client.py`: bundle validation, decryption, digest/signature checks, expiry, and MAC checks.
- `src/attack_simulator.py`: deterministic construction of TC-02 through TC-05.
- `src/ui.py`: Rich menu, phase panels, previews, verification table, and final banner.
- `tests/test_secure_exchange.py`: focused unit and integration tests.
- `README.md`: installation, run instructions, demo scenarios, and educational-scope disclaimer.
- `keys/` and `output/`: runtime artifacts created by the CLI; do not commit private keys or generated bundles.

## Task 1: Project Bootstrap and Models

**Files:**
- Create: `requirements.txt`
- Create: `src/__init__.py`
- Create: `src/models.py`
- Create: `tests/test_secure_exchange.py`

**Interfaces:**
- Produces `LicenseData(license_id: str, client_name: str, modules: list[str], max_customers: int, expiry_date: str, hardware_mac: str)`.
- Produces `VerificationResult(decryption_success: bool, hash_matches: bool | None, signature_valid: bool | None, hardware_matches: bool | None, expiry_valid: bool | None, activated: bool, license_data: LicenseData | None, errors: list[str], package_hash: str | None, recomputed_hash: str | None)`.
- Produces `validate_license_data(data: LicenseData) -> None` and `normalize_mac(value: str) -> str`; invalid data raises `ValueError`.

- [ ] **Step 1: Add failing model tests** named `test_license_data_validation`, `test_normalize_mac_uppercase`, and `test_malformed_mac_rejected`. Assert valid fictional data is accepted, empty fields/nonpositive `max_customers`/invalid ISO date/malformed MAC raise `ValueError`, and lowercase colon-separated MAC is normalized to uppercase.
- [ ] **Step 2: Run `pytest tests/test_secure_exchange.py -q`** and confirm the model tests fail because the model API is absent.
- [ ] **Step 3: Add the dependency manifest** with `cryptography`, `rich`, and `pytest`; create the package marker and implement the dataclasses plus validation functions.
- [ ] **Step 4: Install from the changed manifest and run `pytest tests/test_secure_exchange.py -q`**; all model tests must pass.

## Task 2: Cryptographic Primitives and Key Files

**Files:**
- Create: `src/crypto_utils.py`
- Modify: `tests/test_secure_exchange.py`

**Interfaces:**
- Consumes: `LicenseData` validation is not required by these primitives.
- Produces:
  - `canonical_json_bytes(value: Mapping[str, object]) -> bytes`
  - `sha256_hex(data: bytes) -> str`
  - `generate_rsa_key_pair(private_path: Path, public_path: Path) -> tuple[RSAPrivateKey, RSAPublicKey]`
  - `load_private_key(path: Path) -> RSAPrivateKey` and `load_public_key(path: Path) -> RSAPublicKey`
  - `sign_digest(private_key: RSAPrivateKey, digest: bytes) -> bytes`
  - `verify_digest(public_key: RSAPublicKey, digest: bytes, signature: bytes) -> bool`
  - `generate_aes_key() -> bytes`
  - `encrypt_aes_gcm(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]` returning `(nonce, ciphertext_with_tag)`
  - `decrypt_aes_gcm(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes`
  - `wrap_aes_key(public_key: RSAPublicKey, key: bytes) -> bytes` and `unwrap_aes_key(private_key: RSAPrivateKey, wrapped_key: bytes) -> bytes`
  - `encode_base64(data: bytes) -> str` and `decode_base64(value: str) -> bytes`

- [ ] **Step 1: Add failing primitive tests** named `test_canonical_json_is_stable`, `test_sha256_hex`, `test_rsa_pem_round_trip`, `test_rsa_pss_sign_and_verify`, `test_aes_gcm_round_trip_and_reject_tampering`, `test_oaep_round_trip_and_wrong_key`, and `test_base64_rejects_invalid_input`. Assert exact SHA-256 hex length/value, signature rejection for a wrong digest, GCM rejection for modified AAD, OAEP failure with another key, and rejection of malformed Base64, AES key/nonce, and wrapped-key lengths.
- [ ] **Step 2: Run the targeted tests** and confirm they fail because the functions are absent.
- [ ] **Step 3: Implement primitives** using RSA-2048, PSS with MGF1-SHA256 and `PSS.MAX_LENGTH`, `utils.Prehashed(SHA256)`, OAEP with SHA256/MGF1-SHA256 and `label=None`, AESGCM, and strict Base64 validation. Save private keys as unencrypted PKCS8 PEM and public keys as SubjectPublicKeyInfo PEM.
- [ ] **Step 4: Run the targeted crypto tests** and confirm all pass, including wrong-key and authentication-failure cases.

## Task 3: Vendor Packaging and Client Verification

**Files:**
- Create: `src/vendor.py`
- Create: `src/client.py`
- Modify: `tests/test_secure_exchange.py`

**Interfaces:**
- Consumes: crypto primitives and model APIs from Tasks 1–2.
- Produces:
  - `create_bundle(license_data: LicenseData, client_public_key: RSAPublicKey, vendor_private_key: RSAPrivateKey, issued_at: datetime | None = None) -> dict[str, object]`
  - `create_bundle_with_details(license_data: LicenseData, client_public_key: RSAPublicKey, vendor_private_key: RSAPrivateKey, issued_at: datetime | None = None) -> tuple[dict[str, object], str, str]` returning the bundle, signed-claims SHA-256, and Base64 signature for the sender's demo display.
  - `verify_bundle(bundle: Mapping[str, object], client_private_key: RSAPrivateKey, vendor_public_key: RSAPublicKey, expected_hardware_mac: str, today: date | None = None) -> VerificationResult`
  - `write_bundle(bundle: Mapping[str, object], path: Path) -> None` and `read_bundle(path: Path) -> dict[str, object]`

- [ ] **Step 1: Add failing integration tests** named `test_valid_bundle_activates`, `test_expiry_date_is_inclusive_utc`, `test_mac_mismatch_rejects`, `test_bundle_round_trip_json`, and `test_malformed_bundle_returns_rejection`. Assert a license is valid through its expiry date and expires the next UTC date; malformed/missing fields, wrong field types, unsupported version, or invalid Base64 return a rejected result without an unhandled traceback.
- [ ] **Step 2: Run the integration tests** and confirm they fail because Vendor and Client APIs are absent.
- [ ] **Step 3: Implement Vendor packaging**: sign canonical JSON claims containing `license_data`, UTC `issued_at`, and schema version; include the digest/signature in the inner package; encrypt it with AES-GCM; wrap the session key with the Client public key; bind canonical bundle metadata as GCM AAD.
- [ ] **Step 4: Implement Client verification**: validate outer field types/version/Base64; unwrap and decrypt; independently compare the stored digest against the recomputed digest and verify RSA-PSS against the recomputed digest; check expiry and normalized MAC; return each stage in `VerificationResult`.
- [ ] **Step 5: Run integration tests** and confirm valid activation, case-insensitive MAC match, and expected individual status fields for expired/MAC-mismatch cases.

## Task 4: Attack Simulator and Required Scenarios

**Files:**
- Create: `src/attack_simulator.py`
- Modify: `tests/test_secure_exchange.py`

**Interfaces:**
- Consumes: bundle creation, crypto primitives, and `verify_bundle`.
- Produces:
  - `tamper_license_bundle(bundle: Mapping[str, object], client_private_key: RSAPrivateKey, client_public_key: RSAPublicKey) -> dict[str, object]`
  - `create_forged_bundle(license_data: LicenseData, client_public_key: RSAPublicKey, attacker_private_key: RSAPrivateKey) -> dict[str, object]`
  - `corrupt_ciphertext(bundle: Mapping[str, object]) -> dict[str, object]`

- [ ] **Step 1: Add failing tests** named `test_tampering_reports_hash_and_signature_failure`, `test_forged_signature_has_matching_hash`, `test_wrong_recipient_key_rejects`, `test_corrupt_ciphertext_rejects`, and `test_hardware_mismatch_rejects`. Cover TC-02 (alter expiry but retain original digest/signature, then re-encrypt), TC-03 (rogue signing key but matching digest), TC-04a (wrong Client private key), TC-04b (ciphertext bit flip), and TC-05 (valid bundle with a different expected MAC).
- [ ] **Step 2: Run only the attack tests** and confirm the simulator functions are absent.
- [ ] **Step 3: Implement scenario helpers** with deterministic edits and fresh encryption randomness; keep attacker keys/data local to tests/demo.
- [ ] **Step 4: Run attack tests** and assert TC-02 reports digest mismatch and invalid signature, TC-03 reports matching digest but invalid signature, TC-04 fails at OAEP or GCM as appropriate, and TC-05 fails only hardware binding after crypto succeeds.

## Task 5: Rich CLI, Menu, and User Documentation

**Files:**
- Create: `src/ui.py`
- Create: `main.py`
- Create: `README.md`
- Modify: `tests/test_secure_exchange.py`

**Interfaces:**
- Consumes: Vendor, Client, attack-simulator, models, and crypto APIs.
- Produces:
  - `show_menu(console: Console) -> None`
  - `show_verification_result(console: Console, result: VerificationResult) -> None`
  - `run_cli(console: Console | None = None, input_fn: Callable[[str], str] | None = None) -> None`
  - Menu choices matching PRD: key generation/reset, normal flow, custom license, each attack, full demo, and exit.

- [ ] **Step 1: Add failing CLI tests** named `test_cli_exit`, `test_cli_normal_demo_succeeds`, `test_cli_rejects_invalid_custom_license`, `test_cli_does_not_regenerate_incomplete_key_pair`, `test_cli_attack_output`, and `test_cli_full_demo_runs_all_scenarios`. Assert incomplete key pairs produce an explicit error and are not overwritten.
- [ ] **Step 2: Run the CLI tests** and confirm they fail because the UI and entry point are absent.
- [ ] **Step 3: Implement Rich UI and orchestration**. Show sender/recipient phases, fictional plaintext, truncated Base64 previews, both digest values, per-check status, and a final activation/rejection banner. Generate key pairs when absent; reject an incomplete key pair with a clear message and require explicit reset.
- [ ] **Step 4: Document setup and usage** in `README.md`, including the educational-only caveat and the requirement to use fictional data.
- [ ] **Step 5: Run `pytest -q`** and execute `python main.py` through the normal, tampering, and full-demo menu paths; confirm there are no unhandled tracebacks and rejected licenses never activate.

## Completion Gate

- All five PRD scenarios and the course minimum are covered by automated tests.
- `pytest -q` passes.
- Manual CLI verification confirms the normal activation and a rejection scenario are understandable in a terminal demo.
- Generated private keys and bundles remain runtime artifacts, not tracked project files.
