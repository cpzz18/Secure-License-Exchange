"""Interactive entry point for the Secure License Exchange demonstration."""

from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from rich.console import Console

from src import attack_simulator, client, vendor
from src.crypto_utils import generate_rsa_key_pair, load_private_key, load_public_key
from src.models import LicenseData, VerificationResult, validate_license_data
from src.ui import show_menu, show_sender_details, show_verification_result


_KEY_FILES = {
    "vendor_private": Path("keys/vendor_private.pem"),
    "vendor_public": Path("keys/vendor_public.pem"),
    "client_private": Path("keys/client_private.pem"),
    "client_public": Path("keys/client_public.pem"),
}
_BUNDLE_PATH = Path("output/license_bundle.enc.json")
_DEMO_LICENSE = LicenseData(
    license_id="CBS-7781-ALPHA",
    client_name="Bank Nusantara Sejahtera",
    modules=["core_transaction", "loan_management", "anti_fraud_system"],
    max_customers=10_000_000,
    expiry_date="2027-12-31",
    hardware_mac="00:1A:2B:3C:4D:5E",
)


def run_cli(
    console: Console | None = None,
    input_fn: Callable[[str], str] | None = None,
) -> None:
    """Run the interactive menu until the user selects exit."""

    console = console or Console()
    read_input = input_fn or input
    console.print("[bold cyan]Secure License Exchange[/bold cyan]")

    while True:
        show_menu(console)
        try:
            choice = read_input("Pilih menu: ").strip()
        except EOFError:
            console.print("Input berakhir. Keluar.")
            return

        if choice == "0":
            console.print("Keluar.")
            return
        try:
            _dispatch_choice(choice, console, read_input)
        except (OSError, TypeError, ValueError) as error:
            console.print(f"[bold red]Input tidak valid / operasi gagal:[/bold red] {error}")


def _dispatch_choice(
    choice: str,
    console: Console,
    read_input: Callable[[str], str],
) -> None:
    """Run one menu action and report unsupported selections."""

    if choice == "1":
        _reset_or_create_keys(console, read_input)
    elif choice == "2":
        _run_normal_demo(console, _DEMO_LICENSE)
    elif choice == "3":
        _run_custom_demo(console, read_input)
    elif choice == "4":
        _run_tampering_demo(console)
    elif choice == "5":
        _run_forgery_demo(console)
    elif choice == "6":
        _run_unauthorized_demo(console)
    elif choice == "7":
        _run_cloning_demo(console)
    elif choice == "8":
        _run_full_demo(console)
    else:
        console.print("[yellow]Pilihan menu tidak dikenal.[/yellow]")


def _load_or_create_keys() -> tuple[RSAPrivateKey, RSAPublicKey, RSAPrivateKey, RSAPublicKey]:
    """Load complete role key pairs or create both pairs on a clean first run."""

    paths = tuple(_KEY_FILES.values())
    present = tuple(path.exists() for path in paths)
    if any(present) and not all(present):
        raise FileNotFoundError(
            "Key files are incomplete; use menu [1] to explicitly reset or complete them."
        )
    if not any(present):
        generate_rsa_key_pair(_KEY_FILES["vendor_private"], _KEY_FILES["vendor_public"])
        generate_rsa_key_pair(_KEY_FILES["client_private"], _KEY_FILES["client_public"])

    return (
        load_private_key(_KEY_FILES["vendor_private"]),
        load_public_key(_KEY_FILES["vendor_public"]),
        load_private_key(_KEY_FILES["client_private"]),
        load_public_key(_KEY_FILES["client_public"]),
    )


def _reset_or_create_keys(console: Console, read_input: Callable[[str], str]) -> None:
    """Create missing keys or explicitly confirm before replacing existing key files."""

    existing = [path for path in _KEY_FILES.values() if path.exists()]
    if existing:
        confirmation = read_input("Hapus dan buat ulang semua kunci? [y/N]: ").strip().lower()
        if confirmation not in {"y", "yes"}:
            console.print("Reset kunci dibatalkan.")
            return
        for path in existing:
            path.unlink()
    _load_or_create_keys()
    console.print("[green]Pasangan kunci Vendor dan Klien siap.[/green]")


def _run_normal_demo(console: Console, license_data: LicenseData) -> None:
    """Run a successful Vendor-to-Client license exchange."""

    console.print("[bold]TC-01 - Proses Normal (Valid)[/bold]")
    keys = _load_or_create_keys()
    bundle, package_hash, signature = vendor.create_bundle_with_details(
        license_data,
        keys[3],
        keys[0],
        issued_at=datetime.now(timezone.utc),
    )
    vendor.write_bundle(bundle, _BUNDLE_PATH)
    show_sender_details(console, license_data, package_hash, signature, bundle)
    result = client.verify_bundle(
        bundle,
        keys[2],
        keys[1],
        license_data.hardware_mac,
    )
    show_verification_result(console, result)


def _run_custom_demo(console: Console, read_input: Callable[[str], str]) -> None:
    """Collect and validate a custom fictional license before exchanging it."""

    license_id = read_input("ID lisensi: ").strip()
    client_name = read_input("Nama bank fiktif: ").strip()
    modules = [
        item.strip()
        for item in read_input("Modul (pisahkan dengan koma): ").split(",")
        if item.strip()
    ]
    raw_max_customers = read_input("Batas nasabah: ").strip()
    try:
        max_customers = int(raw_max_customers)
    except ValueError as error:
        raise ValueError("max_customers must be a positive integer") from error

    license_data = LicenseData(
        license_id=license_id,
        client_name=client_name,
        modules=modules,
        max_customers=max_customers,
        expiry_date=read_input("Tanggal kedaluwarsa (YYYY-MM-DD): ").strip(),
        hardware_mac=read_input("MAC server simulasi (AA:BB:CC:DD:EE:FF): ").strip(),
    )
    validate_license_data(license_data)
    _run_normal_demo(console, license_data)


def _run_tampering_demo(console: Console) -> None:
    """Demonstrate an altered inner license re-encrypted for the Client."""

    console.print("[bold]TC-02 - Data Tampering[/bold]")
    keys = _load_or_create_keys()
    bundle, package_hash, signature = vendor.create_bundle_with_details(
        _DEMO_LICENSE, keys[3], keys[0]
    )
    show_sender_details(console, _DEMO_LICENSE, package_hash, signature, bundle)
    tampered = attack_simulator.tamper_license_bundle(bundle, keys[2], keys[3])
    _show_client_result(console, tampered, keys, _DEMO_LICENSE.hardware_mac)


def _run_forgery_demo(console: Console) -> None:
    """Demonstrate a license signed by a rogue key pair."""

    console.print("[bold]TC-03 - Forged Keygen[/bold]")
    keys = _load_or_create_keys()
    with TemporaryDirectory(prefix="secure-license-attacker-") as temp_dir:
        attacker_private, _ = generate_rsa_key_pair(
            Path(temp_dir) / "attacker-private.pem",
            Path(temp_dir) / "attacker-public.pem",
        )
        forged, package_hash, signature = vendor.create_bundle_with_details(
            _DEMO_LICENSE,
            keys[3],
            attacker_private,
        )
    show_sender_details(console, _DEMO_LICENSE, package_hash, signature, forged)
    _show_client_result(console, forged, keys, _DEMO_LICENSE.hardware_mac)


def _run_unauthorized_demo(console: Console) -> None:
    """Demonstrate a wrong recipient key and a corrupted ciphertext separately."""

    console.print("[bold]TC-04 - Unauthorized Access / Ciphertext Rusak[/bold]")
    keys = _load_or_create_keys()
    bundle, package_hash, signature = vendor.create_bundle_with_details(
        _DEMO_LICENSE, keys[3], keys[0]
    )
    show_sender_details(console, _DEMO_LICENSE, package_hash, signature, bundle)

    with TemporaryDirectory(prefix="secure-license-wrong-client-") as temp_dir:
        wrong_private, _ = generate_rsa_key_pair(
            Path(temp_dir) / "wrong-private.pem",
            Path(temp_dir) / "wrong-public.pem",
        )
        wrong_key_result = client.verify_bundle(
            bundle,
            wrong_private,
            keys[1],
            _DEMO_LICENSE.hardware_mac,
        )
    console.print("[bold]TC-04a - Private key penerima salah[/bold]")
    show_verification_result(console, wrong_key_result)

    corrupted = attack_simulator.corrupt_ciphertext(bundle)
    console.print("[bold]TC-04b - Ciphertext diubah[/bold]")
    _show_client_result(console, corrupted, keys, _DEMO_LICENSE.hardware_mac)


def _run_cloning_demo(console: Console) -> None:
    """Demonstrate a valid signed license rejected for a different simulated MAC."""

    console.print("[bold]TC-05 - License Cloning[/bold]")
    keys = _load_or_create_keys()
    bundle, package_hash, signature = vendor.create_bundle_with_details(
        _DEMO_LICENSE, keys[3], keys[0]
    )
    show_sender_details(console, _DEMO_LICENSE, package_hash, signature, bundle)
    _show_client_result(console, bundle, keys, "AA:BB:CC:DD:EE:FF")


def _run_full_demo(console: Console) -> None:
    """Run the normal flow and every PRD attack scenario."""

    _run_normal_demo(console, _DEMO_LICENSE)
    _run_tampering_demo(console)
    _run_forgery_demo(console)
    _run_unauthorized_demo(console)
    _run_cloning_demo(console)


def _show_client_result(
    console: Console,
    bundle: dict[str, object],
    keys: tuple[RSAPrivateKey, RSAPublicKey, RSAPrivateKey, RSAPublicKey],
    expected_hardware_mac: str,
) -> VerificationResult:
    """Verify a bundle and render the Client-side result."""

    result = client.verify_bundle(
        bundle,
        keys[2],
        keys[1],
        expected_hardware_mac,
    )
    show_verification_result(console, result)
    return result


def main() -> None:
    """Start the interactive CLI."""

    run_cli()


if __name__ == "__main__":
    main()
