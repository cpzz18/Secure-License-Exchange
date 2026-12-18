"""Cryptographic primitives used by the secure license exchange demo."""

import base64
import binascii
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_RSA_KEY_SIZE = 2048
_AES_KEY_SIZE = 32
_GCM_NONCE_SIZE = 12
_SHA256_DIGEST_SIZE = 32


def canonical_json_bytes(value: Mapping[str, object]) -> bytes:
    """Serialize a mapping consistently for hashing and signatures."""

    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return a SHA-256 digest as lowercase hexadecimal."""

    return hashlib.sha256(data).hexdigest()


def generate_rsa_key_pair(
    private_path: Path,
    public_path: Path,
) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Create and persist a new RSA-2048 key pair without overwriting files."""

    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    if private_path.exists() or public_path.exists():
        raise FileExistsError("Key file already exists; use the explicit reset flow first")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=_RSA_KEY_SIZE)
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    _write_new_file(private_path, private_bytes, private=True)
    _write_new_file(public_path, public_bytes, private=False)
    return private_key, public_key


def _write_new_file(path: Path, data: bytes, *, private: bool) -> None:
    """Create a PEM file exclusively, using restrictive permissions for private keys."""

    mode = 0o600 if private else 0o644
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as file:
        file.write(data)


def load_private_key(path: Path) -> rsa.RSAPrivateKey:
    """Load an unencrypted RSA private key from PEM."""

    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError(f"{path} does not contain an RSA private key")
    return key


def load_public_key(path: Path) -> rsa.RSAPublicKey:
    """Load an RSA public key from PEM."""

    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError(f"{path} does not contain an RSA public key")
    return key


def sign_digest(private_key: rsa.RSAPrivateKey, digest: bytes) -> bytes:
    """Sign a precomputed SHA-256 digest using RSA-PSS."""

    if len(digest) != _SHA256_DIGEST_SIZE:
        raise ValueError("SHA-256 digest must be exactly 32 bytes")
    return private_key.sign(
        digest,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        utils.Prehashed(hashes.SHA256()),
    )


def verify_digest(
    public_key: rsa.RSAPublicKey,
    digest: bytes,
    signature: bytes,
) -> bool:
    """Verify an RSA-PSS signature over a precomputed SHA-256 digest."""

    if len(digest) != _SHA256_DIGEST_SIZE:
        raise ValueError("SHA-256 digest must be exactly 32 bytes")
    try:
        public_key.verify(
            signature,
            digest,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            utils.Prehashed(hashes.SHA256()),
        )
    except InvalidSignature:
        return False
    return True


def generate_aes_key() -> bytes:
    """Generate a fresh 256-bit AES session key."""

    return secrets.token_bytes(_AES_KEY_SIZE)


def encrypt_aes_gcm(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt plaintext with AES-256-GCM and return its random nonce and ciphertext."""

    if len(key) != _AES_KEY_SIZE:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    nonce = secrets.token_bytes(_GCM_NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_aes_gcm(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Authenticate and decrypt AES-256-GCM ciphertext."""

    if len(key) != _AES_KEY_SIZE:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    if len(nonce) != _GCM_NONCE_SIZE:
        raise ValueError("AES-GCM nonce must be exactly 12 bytes")
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def wrap_aes_key(public_key: rsa.RSAPublicKey, key: bytes) -> bytes:
    """Wrap an AES-256 session key with RSA-OAEP and SHA-256."""

    if len(key) != _AES_KEY_SIZE:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    return public_key.encrypt(
        key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def unwrap_aes_key(private_key: rsa.RSAPrivateKey, wrapped_key: bytes) -> bytes:
    """Unwrap an AES session key with RSA-OAEP and SHA-256."""

    key = private_key.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    if len(key) != _AES_KEY_SIZE:
        raise ValueError("Unwrapped key is not a 32-byte AES-256 key")
    return key


def encode_base64(data: bytes) -> str:
    """Encode binary data as ASCII Base64."""

    return base64.b64encode(data).decode("ascii")


def decode_base64(value: str) -> bytes:
    """Decode Base64 strictly, rejecting non-alphabet characters and bad padding."""

    if not isinstance(value, str):
        raise ValueError("Base64 value must be a string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as error:
        raise ValueError("Invalid Base64 value") from error


__all__ = [
    "canonical_json_bytes",
    "decode_base64",
    "decrypt_aes_gcm",
    "encode_base64",
    "encrypt_aes_gcm",
    "generate_aes_key",
    "generate_rsa_key_pair",
    "load_private_key",
    "load_public_key",
    "sha256_hex",
    "sign_digest",
    "unwrap_aes_key",
    "verify_digest",
    "wrap_aes_key",
]
