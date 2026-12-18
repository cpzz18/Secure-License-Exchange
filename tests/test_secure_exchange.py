from __future__ import annotations

from datetime import date, datetime, timezone
from importlib import import_module, util
from dataclasses import replace
import json

import pytest
from cryptography.exceptions import InvalidTag

crypto_utils = import_module("src.crypto_utils") if util.find_spec("src.crypto_utils") else None
vendor_module = import_module("src.vendor") if util.find_spec("src.vendor") else None
client_module = import_module("src.client") if util.find_spec("src.client") else None
attack_module = import_module("src.attack_simulator") if util.find_spec("src.attack_simulator") else None
main_module = import_module("main") if util.find_spec("main") else None

try:
    from src.models import LicenseData, normalize_mac, validate_license_data
except ModuleNotFoundError as error:
    if error.name not in {"src", "src.models"}:
        raise
    LicenseData = None
    normalize_mac = None
    validate_license_data = None


@pytest.fixture
def valid_license() -> LicenseData | None:
    if LicenseData is None:
        return None
    return LicenseData(
        license_id="CBS-7781-ALPHA",
        client_name="Bank Nusantara Sejahtera",
        modules=["core_transaction", "loan_management"],
        max_customers=10_000_000,
        expiry_date="2027-12-31",
        hardware_mac="00:1A:2B:3C:4D:5E",
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"license_id": ""},
        {"client_name": " "},
        {"modules": []},
        {"max_customers": 0},
        {"expiry_date": "2027-02-30"},
        {"hardware_mac": "not-a-mac"},
    ],
)
def test_license_data_validation(valid_license: LicenseData | None, changes: dict[str, object]) -> None:
    assert LicenseData is not None, "src.models.LicenseData is not implemented"
    assert validate_license_data is not None, "src.models.validate_license_data is not implemented"
    assert valid_license is not None, "valid license fixture is unavailable"
    with pytest.raises(ValueError):
        validate_license_data(replace(valid_license, **changes))


def test_normalize_mac_uppercase() -> None:
    assert normalize_mac is not None, "src.models.normalize_mac is not implemented"
    assert normalize_mac("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:DD:EE:FF"


def test_malformed_mac_rejected() -> None:
    assert normalize_mac is not None, "src.models.normalize_mac is not implemented"
    with pytest.raises(ValueError):
        normalize_mac("AA-BB-CC-DD-EE-FF")


def _crypto():
    assert crypto_utils is not None, "src.crypto_utils is not implemented"
    return crypto_utils


def test_canonical_json_is_stable() -> None:
    crypto = _crypto()
    assert crypto.canonical_json_bytes({"b": 2, "a": 1}) == b'{"a":1,"b":2}'
    assert crypto.canonical_json_bytes({"a": 1, "b": 2}) == b'{"a":1,"b":2}'


def test_sha256_hex() -> None:
    crypto = _crypto()
    assert crypto.sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223"
        "b00361a396177a9cb410ff61f20015ad"
    )


def test_rsa_pem_round_trip(tmp_path) -> None:
    crypto = _crypto()
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    private_key, public_key = crypto.generate_rsa_key_pair(private_path, public_path)

    loaded_private = crypto.load_private_key(private_path)
    loaded_public = crypto.load_public_key(public_path)
    digest = bytes(range(32))
    signature = crypto.sign_digest(loaded_private, digest)

    assert private_key.key_size == public_key.key_size == 2048
    assert crypto.verify_digest(loaded_public, digest, signature)


def test_rsa_pss_sign_and_verify(tmp_path) -> None:
    crypto = _crypto()
    private_key, public_key = crypto.generate_rsa_key_pair(
        tmp_path / "vendor-private.pem",
        tmp_path / "vendor-public.pem",
    )
    digest = bytes(range(32))
    signature = crypto.sign_digest(private_key, digest)

    assert crypto.verify_digest(public_key, digest, signature)
    assert not crypto.verify_digest(public_key, b"x" * 32, signature)


def test_aes_gcm_round_trip_and_reject_tampering() -> None:
    crypto = _crypto()
    key = crypto.generate_aes_key()
    nonce, ciphertext = crypto.encrypt_aes_gcm(key, b"license payload", b"metadata")

    assert len(key) == 32
    assert len(nonce) == 12
    assert crypto.decrypt_aes_gcm(key, nonce, ciphertext, b"metadata") == b"license payload"
    with pytest.raises(InvalidTag):
        crypto.decrypt_aes_gcm(key, nonce, ciphertext, b"changed")
    with pytest.raises(ValueError):
        crypto.encrypt_aes_gcm(b"short", b"payload", b"")
    with pytest.raises(ValueError):
        crypto.decrypt_aes_gcm(key, b"short", ciphertext, b"metadata")


def test_oaep_round_trip_and_wrong_key(tmp_path) -> None:
    crypto = _crypto()
    private_key, public_key = crypto.generate_rsa_key_pair(
        tmp_path / "client-private.pem",
        tmp_path / "client-public.pem",
    )
    wrong_private_key, _ = crypto.generate_rsa_key_pair(
        tmp_path / "other-private.pem",
        tmp_path / "other-public.pem",
    )
    session_key = crypto.generate_aes_key()
    wrapped_key = crypto.wrap_aes_key(public_key, session_key)

    assert crypto.unwrap_aes_key(private_key, wrapped_key) == session_key
    with pytest.raises(ValueError):
        crypto.unwrap_aes_key(wrong_private_key, wrapped_key)
    with pytest.raises(ValueError):
        crypto.unwrap_aes_key(private_key, b"invalid")


def test_base64_rejects_invalid_input() -> None:
    crypto = _crypto()
    encoded = crypto.encode_base64(b"binary")
    assert crypto.decode_base64(encoded) == b"binary"
    with pytest.raises(ValueError):
        crypto.decode_base64("%%%")


@pytest.fixture
def key_pairs(tmp_path):
    crypto = _crypto()
    vendor_private, vendor_public = crypto.generate_rsa_key_pair(
        tmp_path / "vendor-private.pem",
        tmp_path / "vendor-public.pem",
    )
    client_private, client_public = crypto.generate_rsa_key_pair(
        tmp_path / "client-private.pem",
        tmp_path / "client-public.pem",
    )
    return vendor_private, vendor_public, client_private, client_public


def _exchange_modules():
    assert vendor_module is not None, "src.vendor is not implemented"
    assert client_module is not None, "src.client is not implemented"
    return vendor_module, client_module


def test_valid_bundle_activates(valid_license: LicenseData, key_pairs) -> None:
    vendor, client = _exchange_modules()
    vendor_private, _, client_private, client_public = key_pairs
    bundle = vendor.create_bundle(
        valid_license,
        client_public,
        vendor_private,
        issued_at=datetime(2026, 10, 29, 10, 0, tzinfo=timezone.utc),
    )

    result = client.verify_bundle(
        bundle,
        client_private,
        key_pairs[1],
        valid_license.hardware_mac,
        today=date(2027, 1, 1),
    )

    assert result.activated
    assert result.decryption_success
    assert result.hash_matches
    assert result.signature_valid
    assert result.hardware_matches
    assert result.expiry_valid
    assert result.license_data == valid_license
    assert result.package_hash == result.recomputed_hash


def test_expiry_date_is_inclusive_utc(valid_license: LicenseData, key_pairs) -> None:
    vendor, client = _exchange_modules()
    vendor_private, vendor_public, client_private, client_public = key_pairs
    bundle = vendor.create_bundle(valid_license, client_public, vendor_private)

    on_expiry = client.verify_bundle(
        bundle, client_private, vendor_public, valid_license.hardware_mac, today=date(2027, 12, 31)
    )
    after_expiry = client.verify_bundle(
        bundle, client_private, vendor_public, valid_license.hardware_mac, today=date(2028, 1, 1)
    )

    assert on_expiry.expiry_valid and on_expiry.activated
    assert not after_expiry.expiry_valid
    assert not after_expiry.activated


def test_mac_mismatch_rejects(valid_license: LicenseData, key_pairs) -> None:
    vendor, client = _exchange_modules()
    vendor_private, vendor_public, client_private, client_public = key_pairs
    bundle = vendor.create_bundle(valid_license, client_public, vendor_private)

    result = client.verify_bundle(
        bundle, client_private, vendor_public, "AA:BB:CC:DD:EE:FF", today=date(2027, 1, 1)
    )

    assert result.decryption_success
    assert result.hash_matches
    assert result.signature_valid
    assert result.hardware_matches is False
    assert not result.activated


def test_bundle_round_trip_json(valid_license: LicenseData, key_pairs, tmp_path) -> None:
    assert vendor_module is not None, "src.vendor is not implemented"
    vendor_private, _, _, client_public = key_pairs
    bundle = vendor_module.create_bundle(valid_license, client_public, vendor_private)
    bundle_path = tmp_path / "bundle.json"

    vendor_module.write_bundle(bundle, bundle_path)

    assert json.loads(bundle_path.read_text(encoding="utf-8")) == bundle
    assert vendor_module.read_bundle(bundle_path) == bundle


@pytest.mark.parametrize(
    "bundle",
    [
        {},
        {"metadata": {"algorithm": "unsupported", "version": "99"}, "encrypted_aes_key": "AA==", "nonce": "AA==", "ciphertext": "AA=="},
        {"metadata": {"algorithm": "AES-256-GCM + RSA-2048-OAEP + RSA-2048-PSS + SHA-256", "version": "1.0"}, "encrypted_aes_key": "%%%", "nonce": "%%%", "ciphertext": "%%%"},
    ],
)
def test_malformed_bundle_returns_rejection(bundle, key_pairs) -> None:
    _, client = _exchange_modules()
    _, vendor_public, client_private, _ = key_pairs

    result = client.verify_bundle(
        bundle, client_private, vendor_public, "00:1A:2B:3C:4D:5E", today=date(2027, 1, 1)
    )

    assert not result.activated
    assert not result.decryption_success
    assert result.errors


def _attack_simulator():
    assert attack_module is not None, "src.attack_simulator is not implemented"
    return attack_module


def test_tampering_reports_hash_and_signature_failure(valid_license: LicenseData, key_pairs) -> None:
    vendor, client = _exchange_modules()
    attacks = _attack_simulator()
    vendor_private, vendor_public, client_private, client_public = key_pairs
    bundle = vendor.create_bundle(valid_license, client_public, vendor_private)

    tampered_bundle = attacks.tamper_license_bundle(bundle, client_private, client_public)
    result = client.verify_bundle(
        tampered_bundle,
        client_private,
        vendor_public,
        valid_license.hardware_mac,
        today=date(2027, 1, 1),
    )

    assert result.decryption_success
    assert result.hash_matches is False
    assert result.signature_valid is False
    assert result.package_hash != result.recomputed_hash
    assert not result.activated


def test_forged_signature_has_matching_hash(valid_license: LicenseData, key_pairs, tmp_path) -> None:
    _, client = _exchange_modules()
    attacks = _attack_simulator()
    _, vendor_public, client_private, client_public = key_pairs
    attacker_private, _ = _crypto().generate_rsa_key_pair(
        tmp_path / "attacker-private.pem",
        tmp_path / "attacker-public.pem",
    )
    forged_bundle = attacks.create_forged_bundle(
        valid_license,
        client_public,
        attacker_private,
    )

    result = client.verify_bundle(
        forged_bundle,
        client_private,
        vendor_public,
        valid_license.hardware_mac,
        today=date(2027, 1, 1),
    )

    assert result.decryption_success
    assert result.hash_matches
    assert result.signature_valid is False
    assert not result.activated


def test_wrong_recipient_key_rejects(valid_license: LicenseData, key_pairs, tmp_path) -> None:
    vendor, client = _exchange_modules()
    vendor_private, vendor_public, _, client_public = key_pairs
    wrong_private, _ = _crypto().generate_rsa_key_pair(
        tmp_path / "wrong-private.pem",
        tmp_path / "wrong-public.pem",
    )
    bundle = vendor.create_bundle(valid_license, client_public, vendor_private)

    result = client.verify_bundle(
        bundle,
        wrong_private,
        vendor_public,
        valid_license.hardware_mac,
        today=date(2027, 1, 1),
    )

    assert not result.decryption_success
    assert not result.activated
    assert result.errors


def test_corrupt_ciphertext_rejects(valid_license: LicenseData, key_pairs) -> None:
    vendor, client = _exchange_modules()
    attacks = _attack_simulator()
    vendor_private, vendor_public, client_private, client_public = key_pairs
    bundle = vendor.create_bundle(valid_license, client_public, vendor_private)
    corrupted_bundle = attacks.corrupt_ciphertext(bundle)

    result = client.verify_bundle(
        corrupted_bundle,
        client_private,
        vendor_public,
        valid_license.hardware_mac,
        today=date(2027, 1, 1),
    )

    assert not result.decryption_success
    assert any("AES-GCM authentication failed" in error for error in result.errors)
    assert not result.activated


def test_hardware_mismatch_rejects(valid_license: LicenseData, key_pairs) -> None:
    vendor, client = _exchange_modules()
    vendor_private, vendor_public, client_private, client_public = key_pairs
    bundle = vendor.create_bundle(valid_license, client_public, vendor_private)

    result = client.verify_bundle(
        bundle,
        client_private,
        vendor_public,
        "AA:BB:CC:DD:EE:FF",
        today=date(2027, 1, 1),
    )

    assert result.hash_matches
    assert result.signature_valid
    assert result.hardware_matches is False
    assert not result.activated


def _run_cli(*choices: str, chdir, monkeypatch) -> str:
    from io import StringIO

    assert main_module is not None, "main.run_cli is not implemented"
    monkeypatch.chdir(chdir)
    output = StringIO()
    console = main_module.Console(file=output, force_terminal=False, color_system=None)
    values = iter(choices)
    main_module.run_cli(console=console, input_fn=lambda _prompt: next(values))
    return output.getvalue()


def test_cli_exit(tmp_path, monkeypatch) -> None:
    output = _run_cli("0", chdir=tmp_path, monkeypatch=monkeypatch)
    assert "Secure License Exchange" in output
    assert "Keluar" in output


def test_cli_normal_demo_succeeds(tmp_path, monkeypatch) -> None:
    output = _run_cli("2", "0", chdir=tmp_path, monkeypatch=monkeypatch)
    assert "FASE VENDOR" in output
    assert "FASE KLIEN" in output
    assert "LISENSI VALID" in output


def test_cli_normal_demo_displays_crypto_evidence(tmp_path, monkeypatch) -> None:
    output = _run_cli("2", "0", chdir=tmp_path, monkeypatch=monkeypatch)
    assert "SHA-256 Hash (Dari Paket)" in output
    assert "SHA-256 Hash (Hitung Ulang Klien)" in output
    assert "Digital Signature" in output
    assert "Ciphertext" in output


def test_cli_rejects_invalid_custom_license(tmp_path, monkeypatch) -> None:
    output = _run_cli(
        "3",
        "CBS-CUSTOM",
        "Bank Demo",
        "core_transaction",
        "not-a-number",
        "2027-12-31",
        "00:1A:2B:3C:4D:5E",
        "0",
        chdir=tmp_path,
        monkeypatch=monkeypatch,
    )
    assert "max_customers" in output
    assert "Input tidak valid" in output


def test_cli_does_not_regenerate_incomplete_key_pair(tmp_path, monkeypatch) -> None:
    private_path = tmp_path / "keys" / "vendor_private.pem"
    private_path.parent.mkdir()
    private_path.write_bytes(b"existing private key")

    output = _run_cli("2", "0", chdir=tmp_path, monkeypatch=monkeypatch)

    assert "Key files are incomplete" in output
    assert private_path.read_bytes() == b"existing private key"
    assert not (tmp_path / "keys" / "vendor_public.pem").exists()
    assert not (tmp_path / "keys" / "client_private.pem").exists()


def test_cli_attack_output(tmp_path, monkeypatch) -> None:
    output = _run_cli("4", "0", chdir=tmp_path, monkeypatch=monkeypatch)
    assert "TC-02" in output
    assert "AKTIVASI DITOLAK" in output


def test_cli_full_demo_runs_all_scenarios(tmp_path, monkeypatch) -> None:
    output = _run_cli("8", "0", chdir=tmp_path, monkeypatch=monkeypatch)
    for scenario_id in ("TC-01", "TC-02", "TC-03", "TC-04", "TC-05"):
        assert scenario_id in output
