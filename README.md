# Secure License Exchange

CLI Python lokal untuk mendemonstrasikan pertukaran data lisensi perangkat lunak fiktif dari Vendor ke Klien. Proyek ini dibuat untuk pembelajaran Kriptografi dan Keamanan Informasi, bukan untuk mengaktifkan lisensi atau melindungi sistem produksi.

## Menjalankan

Gunakan Python 3.10 atau lebih baru:

```bash
python -m pip install -r requirements.txt
python main.py
```

Tes otomatis:

```bash
python -m pytest -q
```

Pada penggunaan pertama, aplikasi membuat key pair RSA Vendor dan Klien di `keys/`. Bundle terenkripsi disimpan di `output/license_bundle.enc.json`. Menu `[1]` membuat kunci bila belum ada atau meminta konfirmasi sebelum reset; jika hanya sebagian file kunci tersedia, aplikasi menolak membuat ulang diam-diam.

## Alur keamanan

- **AES-256-GCM** mengenkripsi paket lisensi dan memeriksa autentikasi ciphertext.
- **RSA-OAEP dengan SHA-256** membungkus session key AES untuk public key Klien.
- **SHA-256** menghasilkan digest dari klaim lisensi kanonis.
- **RSA-PSS dengan SHA-256** menandatangani klaim; Klien memverifikasinya dengan public key Vendor.

CLI menampilkan fase Vendor dan Klien, preview ciphertext/signature, perbandingan hash, status signature dan pemeriksaan bisnis, serta keputusan aktivasi.

## Skenario demo

- `[2]` alur normal.
- `[3]` input lisensi fiktif.
- `[4]` perubahan data lisensi, hash dan signature asli dipertahankan.
- `[5]` signature dengan private key palsu.
- `[6]` private key penerima salah dan ciphertext rusak sebagai dua jalur kegagalan.
- `[7]` MAC simulasi berbeda.
- `[8]` menjalankan semua skenario.

Data, MAC, dan key pair lokal hanya untuk demonstrasi. Pemeriksaan MAC bukan bukti anti-cloning, dan penempatan private key Vendor/Klien pada satu komputer bukan desain deployment produksi. Gunakan hanya data fiktif.
