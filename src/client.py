"""Client-side license bundle decryption and verification."""

import hmac
import json
from collections.abc import Mapping
from datetime import date, datetime, timezone
from typing import cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from .crypto_utils import (
    canonical_json_bytes,
    decode_base64,
    decrypt_aes_gcm,
    sha256_hex,
    unwrap_aes_key,
    verify_digest,
)
from .models import (
    BUNDLE_ALGORITHM,
    BUNDLE_VERSION,
    CLAIMS_SCHEMA_VERSION,
    LicenseData,
    VerificationResult,
    normalize_mac,
    validate_license_data,
)


def verify_bundle(
    bundle: Mapping[str, object],
    client_private_key: RSAPrivateKey,
    vendor_public_key: RSAPublicKey,
    expected_hardware_mac: str,
    today: date | None = None,
) -> VerificationResult:
    """Decrypt a bundle, verify its signature, and evaluate license constraints."""

    result = VerificationResult()
    try:
        metadata, encrypted_key, nonce, ciphertext = _parse_outer_bundle(bundle)
        aad = canonical_json_bytes(metadata)
        session_key = unwrap_aes_key(client_private_key, encrypted_key)
        plaintext = decrypt_aes_gcm(session_key, nonce, ciphertext, aad)
        inner = json.loads(plaintext)
    except InvalidTag:
        result.errors.append("AES-GCM authentication failed; bundle may be corrupted or altered")
        return result
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError) as error:
        result.errors.append(f"Unable to decrypt or parse bundle: {error}")
        return result

    result.decryption_success = True
    if not isinstance(inner, dict):
        result.errors.append("Decrypted package must be a JSON object")
        return result

    try:
        signed_claims = _parse_signed_claims(inner)
        claims_bytes = canonical_json_bytes(signed_claims)
        recomputed_digest = bytes.fromhex(sha256_hex(claims_bytes))
        stored_hash = inner["sha256_hash"]
        if not isinstance(stored_hash, str) or len(stored_hash) != 64:
            raise ValueError("sha256_hash must be a 64-character hexadecimal string")
        try:
            stored_digest = bytes.fromhex(stored_hash)
        except ValueError as error:
            raise ValueError("sha256_hash must contain hexadecimal characters") from error

        result.package_hash = stored_digest.hex()
        result.recomputed_hash = recomputed_digest.hex()
        result.hash_matches = hmac.compare_digest(stored_digest, recomputed_digest)
        signature = decode_base64(_required_string(inner, "signature"))
        result.signature_valid = verify_digest(vendor_public_key, recomputed_digest, signature)

        license_data = _parse_license_data(signed_claims["license_data"])
        result.license_data = license_data
    except (KeyError, TypeError, ValueError) as error:
        result.errors.append(f"Invalid signed license data: {error}")
        return result

    if result.hash_matches is False:
        result.errors.append("SHA-256 hash mismatch")
    if result.signature_valid is False:
        result.errors.append("RSA signature is not valid for the signed claims")

    try:
        current_date = today or datetime.now(timezone.utc).date()
        result.expiry_valid = current_date <= date.fromisoformat(license_data.expiry_date)
    except ValueError as error:
        result.expiry_valid = False
        result.errors.append(f"Invalid expiry date: {error}")

    try:
        result.hardware_matches = normalize_mac(expected_hardware_mac) == normalize_mac(
            license_data.hardware_mac
        )
    except ValueError as error:
        result.hardware_matches = False
        result.errors.append(f"Invalid hardware MAC: {error}")

    if result.expiry_valid is False:
        result.errors.append("License has expired")
    if result.hardware_matches is False:
        result.errors.append("Server MAC address does not match the license")

    result.activated = all(
        (
            result.decryption_success,
            result.hash_matches,
            result.signature_valid,
            result.expiry_valid,
            result.hardware_matches,
        )
    )
    return result


def _parse_outer_bundle(
    bundle: Mapping[str, object],
) -> tuple[dict[str, str], bytes, bytes, bytes]:
    """Validate bundle metadata and decode its required binary fields."""

    if not isinstance(bundle, Mapping):
        raise ValueError("License bundle must be a JSON object")
    metadata_value = bundle.get("metadata")
    if not isinstance(metadata_value, Mapping):
        raise ValueError("metadata must be an object")
    metadata = {
        "algorithm": _required_string(metadata_value, "algorithm"),
        "version": _required_string(metadata_value, "version"),
    }
    if metadata["algorithm"] != BUNDLE_ALGORITHM:
        raise ValueError("Unsupported bundle algorithm")
    if metadata["version"] != BUNDLE_VERSION:
        raise ValueError("Unsupported bundle version")

    return (
        metadata,
        decode_base64(_required_string(bundle, "encrypted_aes_key")),
        decode_base64(_required_string(bundle, "nonce")),
        decode_base64(_required_string(bundle, "ciphertext")),
    )


def _parse_signed_claims(inner: Mapping[str, object]) -> dict[str, object]:
    """Extract and validate the exact fields covered by the Vendor signature."""

    if inner.get("schema_version") != CLAIMS_SCHEMA_VERSION:
        raise ValueError("Unsupported signed-claims schema version")
    license_data = inner.get("license_data")
    if not isinstance(license_data, Mapping):
        raise ValueError("license_data must be an object")
    issued_at = _required_string(inner, "issued_at")
    _validate_issued_at(issued_at)
    return {
        "license_data": dict(license_data),
        "issued_at": issued_at,
        "schema_version": CLAIMS_SCHEMA_VERSION,
    }


def _parse_license_data(value: object) -> LicenseData:
    """Build and validate LicenseData from a decrypted JSON object."""

    if not isinstance(value, Mapping):
        raise ValueError("license_data must be an object")
    required_fields = {
        "license_id",
        "client_name",
        "modules",
        "max_customers",
        "expiry_date",
        "hardware_mac",
    }
    if set(value) != required_fields:
        raise ValueError("license_data fields do not match the supported schema")
    data = LicenseData(
        license_id=cast(str, value["license_id"]),
        client_name=cast(str, value["client_name"]),
        modules=cast(list[str], value["modules"]),
        max_customers=cast(int, value["max_customers"]),
        expiry_date=cast(str, value["expiry_date"]),
        hardware_mac=cast(str, value["hardware_mac"]),
    )
    validate_license_data(data)
    return data


def _required_string(mapping: Mapping[str, object], key: str) -> str:
    """Return a required string-valued mapping field."""

    value = mapping.get(key)
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    return value


def _validate_issued_at(value: str) -> None:
    """Require an ISO-8601 timestamp that identifies a UTC time."""

    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("issued_at must be an ISO-8601 timestamp") from error
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError("issued_at must use UTC")
