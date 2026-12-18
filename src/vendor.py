"""Vendor-side license signing and encrypted bundle creation."""

import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from .crypto_utils import (
    canonical_json_bytes,
    encode_base64,
    encrypt_aes_gcm,
    generate_aes_key,
    sha256_hex,
    sign_digest,
    wrap_aes_key,
)
from .models import (
    BUNDLE_ALGORITHM,
    BUNDLE_VERSION,
    CLAIMS_SCHEMA_VERSION,
    LicenseData,
    validate_license_data,
)


def create_bundle(
    license_data: LicenseData,
    client_public_key: RSAPublicKey,
    vendor_private_key: RSAPrivateKey,
    issued_at: datetime | None = None,
) -> dict[str, object]:
    """Create a signed, encrypted license bundle for the intended Client."""

    bundle, _, _ = create_bundle_with_details(
        license_data,
        client_public_key,
        vendor_private_key,
        issued_at,
    )
    return bundle


def create_bundle_with_details(
    license_data: LicenseData,
    client_public_key: RSAPublicKey,
    vendor_private_key: RSAPrivateKey,
    issued_at: datetime | None = None,
) -> tuple[dict[str, object], str, str]:
    """Create a bundle and return its digest and signature for sender-side display."""

    validate_license_data(license_data)
    issue_time = issued_at or datetime.now(timezone.utc)
    if issue_time.tzinfo is None or issue_time.utcoffset() is None:
        raise ValueError("issued_at must include a timezone")
    issued_at_utc = issue_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    signed_claims: dict[str, object] = {
        "license_data": asdict(license_data),
        "issued_at": issued_at_utc,
        "schema_version": CLAIMS_SCHEMA_VERSION,
    }
    digest = bytes.fromhex(sha256_hex(canonical_json_bytes(signed_claims)))
    signature = sign_digest(vendor_private_key, digest)
    inner_package = {
        **signed_claims,
        "sha256_hash": digest.hex(),
        "signature": encode_base64(signature),
    }

    metadata = {"algorithm": BUNDLE_ALGORITHM, "version": BUNDLE_VERSION}
    aad = canonical_json_bytes(metadata)
    session_key = generate_aes_key()
    nonce, ciphertext = encrypt_aes_gcm(
        session_key,
        json.dumps(inner_package, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        aad,
    )

    bundle = {
        "metadata": metadata,
        "encrypted_aes_key": encode_base64(wrap_aes_key(client_public_key, session_key)),
        "nonce": encode_base64(nonce),
        "ciphertext": encode_base64(ciphertext),
    }
    return bundle, digest.hex(), encode_base64(signature)


def write_bundle(bundle: Mapping[str, object], path: Path) -> None:
    """Write an encrypted bundle as UTF-8 JSON."""

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")


def read_bundle(path: Path) -> dict[str, object]:
    """Read a JSON bundle and reject non-object top-level values."""

    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"Unable to read license bundle: {error}") from error
    if not isinstance(value, dict):
        raise ValueError("License bundle must be a JSON object")
    return value
