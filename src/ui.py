"""Rich terminal presentation for the secure license exchange demo."""

import json
from dataclasses import asdict
from typing import Mapping

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .crypto_utils import decode_base64
from .models import LicenseData, VerificationResult


def show_menu(console: Console) -> None:
    """Display the interactive CLI menu."""

    console.print(
        Panel(
            "[1] Generate / Reset Kunci RSA\n"
            "[2] Simulasi Alur Normal\n"
            "[3] Input Data Lisensi Kustom\n"
            "[4] Simulasi Data Tampering\n"
            "[5] Simulasi Forged Signature\n"
            "[6] Simulasi Penyadapan / Ciphertext Rusak\n"
            "[7] Simulasi License Cloning\n"
            "[8] Jalankan Demo Lengkap\n"
            "[0] Keluar",
            title="Secure License Exchange",
            border_style="cyan",
        )
    )


def show_sender_details(
    console: Console,
    license_data: LicenseData,
    package_hash: str,
    signature: str,
    bundle: Mapping[str, object],
) -> None:
    """Display fictional sender plaintext and concise cryptographic previews."""

    console.print(Panel("[bold cyan]FASE VENDOR - PENGIRIM[/bold cyan]"))
    console.print(
        Panel(
            json.dumps(asdict(license_data), indent=2, ensure_ascii=False),
            title="Plaintext lisensi",
        )
    )
    console.print(f"SHA-256 (signed claims): {package_hash}")
    signature_bytes = decode_base64(signature)
    console.print(
        f"Digital Signature: {signature[:64]}... [total {len(signature_bytes)} bytes]"
    )

    ciphertext_value = bundle.get("ciphertext")
    if not isinstance(ciphertext_value, str):
        raise ValueError("Bundle ciphertext must be Base64 text")
    ciphertext = decode_base64(ciphertext_value)
    preview = ciphertext_value[:64]
    console.print(f"Ciphertext: {preview}... [total {len(ciphertext)} bytes]")


def show_verification_result(console: Console, result: VerificationResult) -> None:
    """Display hash, signature, business checks, and final activation decision."""

    console.print(Panel("[bold cyan]FASE KLIEN - PENERIMA[/bold cyan]"))
    table = Table(title="Pemeriksaan lisensi")
    table.add_column("Pemeriksaan")
    table.add_column("Nilai / Status")
    table.add_row("SHA-256 Hash (Dari Paket)", result.package_hash or "BELUM TERSEDIA")
    table.add_row("SHA-256 Hash (Hitung Ulang Klien)", result.recomputed_hash or "BELUM TERSEDIA")
    table.add_row("Status Hash", _status(result.hash_matches, "MATCH", "MISMATCH"))
    table.add_row("Status RSA Signature", _status(result.signature_valid, "VALID", "INVALID"))
    table.add_row("Status Hardware MAC", _status(result.hardware_matches, "MATCH", "MISMATCH"))
    table.add_row("Status Masa Berlaku", _status(result.expiry_valid, "VALID", "EXPIRED"))
    console.print(table)

    if result.activated:
        console.print(
            Panel("[bold green]LISENSI VALID - SISTEM DIAKTIVASI[/bold green]")
        )
    else:
        reasons = "; ".join(result.errors) or "Pemeriksaan keamanan tidak terpenuhi"
        console.print(
            Panel(f"[bold red]AKTIVASI DITOLAK - ALASAN: {reasons}[/bold red]")
        )


def _status(value: bool | None, success: str, failure: str) -> str:
    """Format a tri-state verification result with a clear label."""

    if value is None:
        return "TIDAK DIPERIKSA"
    return f"[green]{success}[/green]" if value else f"[red]{failure}[/red]"
