"""Local, deterministic tampering scenarios for the classroom demo."""

import json
from collections.abc import Mapping

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from .crypto_utils import (
    canonical_json_bytes,
    decode_base64,
    decrypt_aes_gcm,
    encode_base64,
    encrypt_aes_gcm,
    generate_aes_key,
    unwrap_aes_key,
    wrap_aes_key,
)
from .models import BUNDLE_ALGORITHM, BUNDLE_VERSION, LicenseData
from .vendor import create_bundle


def tamper_license_bundle(
    bundle: Mapping[str, object],
    client_private_key: RSAPrivateKey,
    client_public_key: RSAPublicKey,
) -> dict[str, object]:
    """Change an inner license claim while retaining the Vendor digest and signature."""

    metadata = _bundle_metadata(bundle)
    aad = canonical_json_bytes(metadata)
    session_key = unwrap_aes_key(
        client_private_key,
        decode_base64(_required_string(bundle, "encrypted_aes_key")),
    )
    plaintext = decrypt_aes_gcm(
        session_key,
        decode_base64(_required_string(bundle, "nonce")),
        decode_base64(_required_string(bundle, "ciphertext")),
        aad,
    )
    inner = json.loads(plaintext)
    if not isinstance(inner, dict) or not isinstance(inner.get("license_data"), dict):
        raise ValueError("Bundle has no mutable license_data object")

    inner["license_data"]["expiry_date"] = "2099-12-31"
    tampered_bytes = json.dumps(inner, sort_keys=True, separators=(",", ":")).encode("utf-8")
    new_session_key = generate_aes_key()
    nonce, ciphertext = encrypt_aes_gcm(new_session_key, tampered_bytes, aad)

    return {
        "metadata": metadata,
        "encrypted_aes_key": encode_base64(wrap_aes_key(client_public_key, new_session_key)),
        "nonce": encode_base64(nonce),
        "ciphertext": encode_base64(ciphertext),
    }


def create_forged_bundle(
    license_data: LicenseData,
    client_public_key: RSAPublicKey,
    attacker_private_key: RSAPrivateKey,
) -> dict[str, object]:
    """Create a self-consistent license signed by a non-Vendor key."""

    return create_bundle(license_data, client_public_key, attacker_private_key)


def corrupt_ciphertext(bundle: Mapping[str, object]) -> dict[str, object]:
    """Flip one ciphertext bit to trigger AES-GCM authentication failure."""

    corrupted = dict(bundle)
    ciphertext = bytearray(decode_base64(_required_string(bundle, "ciphertext")))
    if not ciphertext:
        raise ValueError("Ciphertext must not be empty")
    ciphertext[0] ^= 1
    corrupted["ciphertext"] = encode_base64(bytes(ciphertext))
    return corrupted


def _bundle_metadata(bundle: Mapping[str, object]) -> dict[str, str]:
    """Return supported bundle metadata for reconstructing GCM associated data."""

    metadata = bundle.get("metadata")
    if not isinstance(metadata, Mapping):
        raise ValueError("metadata must be an object")
    algorithm = _required_string(metadata, "algorithm")
    version = _required_string(metadata, "version")
    if algorithm != BUNDLE_ALGORITHM or version != BUNDLE_VERSION:
        raise ValueError("Unsupported bundle metadata")
    return {"algorithm": algorithm, "version": version}


def _required_string(mapping: Mapping[str, object], key: str) -> str:
    """Return a required string-valued bundle field."""

    value = mapping.get(key)
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    return value


__all__ = [
    "corrupt_ciphertext",
    "create_forged_bundle",
    "tamper_license_bundle",
]
