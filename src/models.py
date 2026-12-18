"""Data models and validation for the secure license exchange demo."""

from dataclasses import dataclass, field
from datetime import date
import re


_MAC_PATTERN = re.compile(r"^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
BUNDLE_ALGORITHM = "AES-256-GCM + RSA-2048-OAEP + RSA-2048-PSS + SHA-256"
BUNDLE_VERSION = "1.0"
CLAIMS_SCHEMA_VERSION = "1.0"


@dataclass
class LicenseData:
    """Fictional license claims exchanged by the demo."""

    license_id: str
    client_name: str
    modules: list[str]
    max_customers: int
    expiry_date: str
    hardware_mac: str


@dataclass
class VerificationResult:
    """Outcome of the independent bundle and business checks."""

    decryption_success: bool = False
    hash_matches: bool | None = None
    package_hash: str | None = None
    recomputed_hash: str | None = None
    signature_valid: bool | None = None
    hardware_matches: bool | None = None
    expiry_valid: bool | None = None
    activated: bool = False
    license_data: LicenseData | None = None
    errors: list[str] = field(default_factory=list)


def normalize_mac(value: str) -> str:
    """Validate a colon-separated MAC address and normalize it to uppercase."""

    if not isinstance(value, str) or not _MAC_PATTERN.fullmatch(value):
        raise ValueError("MAC address must use the format AA:BB:CC:DD:EE:FF")
    return value.upper()


def validate_license_data(data: LicenseData) -> None:
    """Validate required license claims before serialization."""

    for field_name in ("license_id", "client_name"):
        value = getattr(data, field_name)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{field_name} must be a non-empty string")

    if not isinstance(data.modules, list) or not data.modules:
        raise ValueError("modules must be a non-empty list")
    if any(not isinstance(module, str) or not module.strip() for module in data.modules):
        raise ValueError("each module must be a non-empty string")
    if isinstance(data.max_customers, bool) or not isinstance(data.max_customers, int) or data.max_customers <= 0:
        raise ValueError("max_customers must be a positive integer")
    if not isinstance(data.expiry_date, str):
        raise ValueError("expiry_date must be an ISO date string")
    try:
        parsed_date = date.fromisoformat(data.expiry_date)
    except ValueError as error:
        raise ValueError("expiry_date must use YYYY-MM-DD format") from error
    if parsed_date.isoformat() != data.expiry_date:
        raise ValueError("expiry_date must use YYYY-MM-DD format")
    normalize_mac(data.hardware_mac)
