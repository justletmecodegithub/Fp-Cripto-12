# Fp-Cripto-12 · SecureECC Document Signer

Aplikasi command line untuk **menandatangani dan memverifikasi dokumen digital** dengan ECDSA pada kurva NIST P-256 (SHA-256). Proyek ini juga berisi **demo serangan nonce reuse** yang menunjukkan bagaimana kunci privat ECDSA bisa dicuri jika nonce dipakai ulang, beserta cara mencegahnya dengan RFC 6979 dan Ed25519.

> Final Project mata kuliah Kriptografi, topik Elliptic Curve Cryptography (ECC). Kelompok 12.

---

## Daftar Isi

- [Fitur](#fitur)
- [Cara Kerja Singkat](#cara-kerja-singkat)
- [Kebutuhan Sistem](#kebutuhan-sistem)
- [Instalasi](#instalasi)
- [Mulai Cepat](#mulai-cepat)
- [Referensi Perintah](#referensi-perintah)
- [Format File Tanda Tangan](#format-file-tanda-tangan)
- [Demo Serangan Nonce Reuse](#demo-serangan-nonce-reuse)
- [Kurva Mainan](#kurva-mainan)
- [Pengujian](#pengujian)
- [Benchmark](#benchmark)
- [Antarmuka Web](#antarmuka-web)
- [Struktur Repository](#struktur-repository)
- [Analisis Keamanan dan Batasan](#analisis-keamanan-dan-batasan)
- [Troubleshooting](#troubleshooting)
- [Anggota Kelompok](#anggota-kelompok)

---

## Fitur

| ID | Fitur | Perintah |
|----|-------|----------|
| F1 | Membuat pasangan kunci (kunci privat terenkripsi password) | `ecsign keygen` |
| F2 | Keyring kunci publik tepercaya | `ecsign trust` |
| F3 | Menandatangani dokumen apa pun (PDF, DOCX, gambar, TXT, dll.) | `ecsign sign` |
| F4 | Verifikasi dengan alasan kegagalan yang spesifik | `ecsign verify` |
| F5 | Banyak penanda tangan per dokumen (pembuat dan penyetuju) | `ecsign sign` berulang |
| F6 | Demo serangan nonce reuse sampai pemalsuan dokumen | `ecsign attack nonce-reuse` |
| F7 | Antarmuka web untuk verifikasi (Streamlit) | `streamlit run app.py` |
| F8 | Demo matematika ECC di kurva kecil (mod 17) | `ecsign toy` |
| F9 | Mode Ed25519 sebagai pembanding | `ecsign keygen --alg ed25519` |
| F10 | Benchmark P-256, Ed25519, RSA-3072 | `ecsign bench` |

---

## Cara Kerja Singkat

**Tanda tangan.** Program menghitung SHA-256 dokumen, lalu menyusun *pesan kanonik*: JSON dengan kunci terurut dan tanpa spasi, berisi hash dokumen, nama file, ukuran, nama penanda tangan, peran, fingerprint kunci, dan waktu. Pesan inilah yang ditandatangani dengan ECDSA P-256, sehingga **metadata ikut terlindungi**. Hasilnya disimpan di file terpisah `<dokumen>.sig.json`. Dokumen aslinya tidak diubah.

**Verifikasi.** Setiap tanda tangan diperiksa berurutan, dan pemeriksaan berhenti di kegagalan pertama:

1. Hash dokumen sekarang sama dengan hash yang ditandatangani
2. Fingerprint kunci ada di keyring verifikator
3. Algoritma cocok dengan kunci di keyring
4. Nilai s berada di rentang *low-s* (mencegah malleability)
5. Tanda tangan ECDSA valid terhadap pesan kanonik
6. Nama penanda tangan sama dengan label di keyring

**Nonce.** Nonce k dibuat deterministik dengan **RFC 6979**, sehingga keamanannya tidak bergantung pada generator bilangan acak.

---

## Kebutuhan Sistem

- Python **3.10** atau lebih baru
- Windows, macOS, atau Linux
- `cryptography` **>= 43**, yang dibutuhkan untuk tanda tangan deterministik RFC 6979

---

## Instalasi

```bash
git clone https://github.com/justletmecodegithub/Fp-Cripto-12.git
cd Fp-Cripto-12

python -m venv .venv
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
```

Cek instalasi:

```bash
ecsign --help
```

> Jika PowerShell menolak menjalankan `Activate.ps1`, jalankan sekali:
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

---

## Mulai Cepat

Skenario: **Alice** (kaprodi) membuat surat, **Carol** (dekan) menyetujui, dan **Bob** (bagian akademik) memverifikasi.

Kunci dan keyring disimpan di folder yang ditunjuk variabel `ECSIGN_HOME`. Setiap orang memakai foldernya sendiri.

### macOS / Linux

```bash
mkdir -p demo && echo "Surat keterangan mahasiswa aktif" > demo/surat.txt

# 1. Alice dan Carol membuat kunci (akan diminta password)
ECSIGN_HOME=demo/alice ecsign keygen --name alice
ECSIGN_HOME=demo/carol ecsign keygen --name carol

# 2. Bob mempercayai kunci publik mereka
ECSIGN_HOME=demo/bob ecsign trust demo/alice/alice.pub.pem --as "Alice (Kaprodi)"
ECSIGN_HOME=demo/bob ecsign trust demo/carol/carol.pub.pem --as "Carol (Dekan)"

# 3. Alice dan Carol menandatangani
ECSIGN_HOME=demo/alice ecsign sign demo/surat.txt --key alice --role pembuat   --as "Alice (Kaprodi)"
ECSIGN_HOME=demo/carol ecsign sign demo/surat.txt --key carol --role penyetuju --as "Carol (Dekan)"

# 4. Bob memverifikasi
ECSIGN_HOME=demo/bob ecsign verify demo/surat.txt
```

### Windows (PowerShell)

```powershell
mkdir demo; "Surat keterangan mahasiswa aktif" | Out-File -Encoding utf8 demo\surat.txt

$env:ECSIGN_HOME="demo\alice"; ecsign keygen --name alice
$env:ECSIGN_HOME="demo\carol"; ecsign keygen --name carol

$env:ECSIGN_HOME="demo\bob"
ecsign trust demo\alice\alice.pub.pem --as "Alice (Kaprodi)"
ecsign trust demo\carol\carol.pub.pem --as "Carol (Dekan)"

$env:ECSIGN_HOME="demo\alice"; ecsign sign demo\surat.txt --key alice --role pembuat   --as "Alice (Kaprodi)"
$env:ECSIGN_HOME="demo\carol"; ecsign sign demo\surat.txt --key carol --role penyetuju --as "Carol (Dekan)"

$env:ECSIGN_HOME="demo\bob"; ecsign verify demo\surat.txt
```

### Keluaran yang diharapkan

```
Dokumen : surat.txt (33 byte)
SHA-256 : 5d07f25323e59cd6...2f989cc5
----------------------------------------------------------------------
[VALID]   Alice (Kaprodi)      | pembuat   | 2026-12-16T09:30:00+07:00
[VALID]   Carol (Dekan)        | penyetuju | 2026-12-16T10:02:00+07:00
----------------------------------------------------------------------
HASIL: DOKUMEN VALID (2/2 tanda tangan sah)
```

Ukuran dan hash di atas hanya contoh. Coba ubah isi `surat.txt` lalu verifikasi lagi. Hasilnya akan **DOKUMEN TIDAK VALID** dengan alasan hash tidak cocok.

---

## Referensi Perintah

### `ecsign keygen`

```bash
ecsign keygen --name <nama> [--alg p256|ed25519]
```

Membuat `<nama>.priv.pem` (terenkripsi password) dan `<nama>.pub.pem` di `$ECSIGN_HOME`, lalu mencetak fingerprint SHA-256 kunci publik. Default algoritma: `p256`.

### `ecsign trust`

```bash
ecsign trust <file.pub.pem> --as "<Nama (Jabatan)>"
ecsign trust --list
```

Menambahkan kunci publik ke `$ECSIGN_HOME/keyring.json`. Satu label hanya boleh dipakai satu kunci.

### `ecsign sign`

```bash
ecsign sign <dokumen> --key <nama> --role pembuat|penyetuju [--as "<Nama>"] [--sig <path>]
```

Menulis atau menambahkan tanda tangan ke `<dokumen>.sig.json`. Tanda tangan baru ditolak jika dokumen sudah berubah sejak tanda tangan sebelumnya, atau jika kunci yang sama sudah menandatangani dengan peran yang sama.

### `ecsign verify`

```bash
ecsign verify <dokumen> [--sig <path>]
```

| Exit code | Arti |
|-----------|------|
| 0 | Semua tanda tangan VALID |
| 1 | Ada tanda tangan INVALID |
| 2 | Error input (file tidak ada, password salah, dll.) |

Kemungkinan alasan INVALID:

| Alasan | Penyebab |
|--------|----------|
| Hash dokumen tidak cocok | Isi dokumen diubah, atau `.sig.json` milik dokumen lain |
| Kunci tidak dikenal | Fingerprint tidak ada di keyring verifikator |
| Algoritma tidak cocok | Kolom `alg` berbeda dengan kunci di keyring |
| Format tanda tangan rusak | Base64 atau DER tidak valid |
| Nilai s di luar rentang low-s | Tanda tangan dimanipulasi (s diganti n − s) |
| Tanda tangan tidak cocok | Metadata diubah atau tanda tangan palsu |
| Nama penanda tangan tidak sesuai keyring | Nama di file berbeda dengan label tepercaya |

### Perintah lain

```bash
ecsign attack nonce-reuse [--pause] [--workdir attack_demo]
ecsign toy
ecsign bench [--iterations 100]
```

### Variabel lingkungan

| Variabel | Fungsi | Default |
|----------|--------|---------|
| `ECSIGN_HOME` | Folder kunci dan keyring | `./.ecsign` |
| `ECSIGN_PASSWORD` | Password kunci tanpa prompt (**hanya untuk skrip demo**) | tidak di-set |

---

## Format File Tanda Tangan

`surat.pdf.sig.json`:

```json
{
  "version": 1,
  "document": {"name": "surat.pdf", "size": 48213, "sha256": "9f2c..."},
  "signatures": [
    {
      "signer": "Alice (Kaprodi)",
      "role": "pembuat",
      "alg": "ECDSA-P256-SHA256",
      "key_fingerprint": "SHA256:4b7e...",
      "signed_at": "2026-12-16T09:30:00+07:00",
      "signature": "MEUCIQ..."
    }
  ]
}
```

- `signature`: tanda tangan ECDSA (r, s) dalam DER, dikodekan base64. Untuk Ed25519 berupa 64 byte mentah.
- `key_fingerprint`: `SHA256:` + base64 dari SHA-256 kunci publik (DER SubjectPublicKeyInfo).
- **Pesan yang ditandatangani** untuk setiap entri adalah JSON kanonik (`sort_keys=True`, tanpa spasi, UTF-8) dari semua kolom entri **kecuali** `signature`, ditambah objek `document`.

---

## Demo Serangan Nonce Reuse

```bash
ecsign attack nonce-reuse --pause
```

ECDSA menghitung `s = k⁻¹(z + r·d) mod n`. Jika dua dokumen ditandatangani dengan **nonce k yang sama**, nilai r juga sama, dan siapa pun yang hanya memegang dua tanda tangan publik bisa menghitung:

```
k = (z₁ − z₂) / (s₁ − s₂)  mod n
d = (s₁·k − z₁) / r        mod n
```

Alur demo:

1. Alice memakai implementasi ECDSA **cacat** (k tetap) untuk menandatangani `surat_A` dan `surat_B`.
2. Eve hanya membaca kedua file `.sig.json` dan menemukan r yang sama.
3. Eve menghitung k dan kunci privat d.
4. Bukti: `d·G` sama dengan kunci publik Alice di keyring.
5. Eve menandatangani `surat_palsu` dan verifikasi menyatakannya **VALID atas nama Alice**.
6. Pencegahan: diulang dengan ECDSA RFC 6979 dan Ed25519. Nilai r berbeda, sehingga serangan gagal.

> Karena tanda tangan dinormalkan ke low-s, salah satu s bisa sudah diganti menjadi n − s (setara nonce −k). Karena itu pemulihan mencoba keempat kombinasi tanda dan memilih yang cocok dengan kunci publik.

Kasus nyata: penandatanganan firmware Sony PS3 (2010) dan bug generator acak Android yang membocorkan kunci dompet Bitcoin (2013).

Implementasi ECDSA cacat ada di `ecsign/attacks/ecdsa_manual.py` dan **hanya dipakai untuk demo**.

---

## Kurva Mainan

```bash
ecsign toy
```

Menjelaskan matematika ECC dengan angka kecil yang bisa dihitung tangan:

- Kurva: `y² = x³ + 2x + 2 (mod 17)`, generator `G = (5, 1)`, orde `n = 19` (prima)
- Langkah penjumlahan dan penggandaan titik (λ, x₃, y₃)
- Semua kelipatan G sampai 19G = O
- ECDSA lengkap: d = 7, k = 3, z = 10 menghasilkan (r, s) = (10, 14), lalu diverifikasi
- Nonce reuse dengan z₂ = 5 memulihkan d = 7

---

## Pengujian

```bash
pytest -v
```

| ID | Skenario | Hasil yang diharapkan |
|----|----------|-----------------------|
| T1 | Kurva mainan dan ECDSA manual dibandingkan dengan library | Angka sama, tanda tangan terverifikasi |
| T2 | Dokumen asli 1 KB, 1 MB, 50 MB, dan Ed25519 | VALID |
| T3 | 1 byte dokumen diubah | INVALID: hash tidak cocok |
| T4 | `signer`, `signed_at`, atau `role` diubah | INVALID: tanda tangan tidak cocok |
| T5 | `.sig.json` disalin ke dokumen lain | INVALID: hash tidak cocok |
| T6 | Kunci Eve mengaku Alice | INVALID: kunci tidak dikenal |
| T7 | s diganti n − s | INVALID: di luar low-s |
| T8 | Nonce reuse | d pulihan = d asli, dokumen palsu VALID |
| T9 | RFC 6979 dan Ed25519 | r berbeda, serangan gagal |
| T10 | Benchmark | Tabel 3 algoritma |

Hasil: **20 passed** (10 file tes, beberapa berisi lebih dari satu kasus). Semua tes berjalan tanpa konfigurasi tambahan, dan setiap tes memakai folder sementara sendiri.

---

## Benchmark

```bash
ecsign bench
```

Mengukur rata-rata waktu keygen, sign, dan verify (pesan 1 KB), serta ukuran kunci publik dan tanda tangan untuk ECDSA P-256, Ed25519, dan RSA-3072. Hasilnya disimpan ke `bench/results.csv`. Keygen RSA-3072 hanya diulang 10 kali karena jauh lebih lambat.

---

## Antarmuka Web

```bash
# macOS / Linux
ECSIGN_HOME=demo/bob streamlit run app.py
# Windows
$env:ECSIGN_HOME="demo\bob"; streamlit run app.py
```

Buka `http://localhost:8501`, unggah dokumen beserta `.sig.json`, lalu klik **Verifikasi**. Hasil ditampilkan hijau (VALID) atau merah (INVALID) beserta alasannya. Folder keyring bisa diganti dari sidebar.

---

## Struktur Repository

```
Fp-Cripto-12/
├── README.md
├── requirements.txt
├── pyproject.toml
├── pytest.ini
├── .gitignore
├── app.py                    # F7: antarmuka Streamlit
├── ecsign/
│   ├── cli.py                # perintah ecsign
│   ├── config.py             # folder kerja ($ECSIGN_HOME)
│   ├── params.py             # konstanta kurva P-256
│   ├── canonical.py          # hash file + pesan kanonik
│   ├── keys.py               # F1: kunci dan fingerprint
│   ├── keyring.py            # F2: keyring.json
│   ├── signer.py             # F3, F5: tanda tangan + low-s
│   ├── verifier.py           # F4: verifikasi
│   ├── toy_curve.py          # F8: kurva mod 17
│   ├── bench.py              # F10: benchmark
│   └── attacks/
│       ├── ecdsa_manual.py   # ECDSA P-256 dengan k yang bisa dipaksa
│       └── nonce_reuse.py    # F6: pemulihan kunci + pemalsuan
├── tests/                    # T1–T10
├── samples/                  # contoh dokumen
├── bench/                    # hasil benchmark (CSV)
└── docs/
    ├── PRD.md                # dokumen kebutuhan produk
    └── laporan.pdf           # laporan final project
```

---

## Analisis Keamanan dan Batasan

**Model ancaman:** penyerang bisa membaca dan mengubah dokumen serta file tanda tangan, tetapi tidak punya akses ke kunci privat.

| Ancaman | Pertahanan | Tes |
|---------|------------|-----|
| Isi dokumen diubah | Hash SHA-256 dokumen ada di dalam pesan yang ditandatangani | T3 |
| Metadata diubah | Metadata ikut ditandatangani dalam JSON kanonik | T4 |
| Tanda tangan disalin ke dokumen lain | Tanda tangan terikat pada hash dokumen asli | T5 |
| Penanda tangan palsu | Fingerprint dicocokkan dengan keyring | T6 |
| Malleability | Normalisasi low-s saat sign, penolakan high-s saat verify | T7 |
| Nonce berulang | RFC 6979 (deterministik) dan Ed25519 | T8, T9 |
| Brute force kunci | ECDLP di P-256 sekitar 2¹²⁸ operasi | – |
| Kunci privat dicuri dari disk | Kunci disimpan terenkripsi password (PKCS#8) | – |

**Temuan implementasi:**

- Library `cryptography` memakai nonce acak secara default. RFC 6979 harus diaktifkan eksplisit dengan `ec.ECDSA(hashes.SHA256(), deterministic_signing=True)`.
- Library **menerima** tanda tangan dengan s tinggi, jadi pemeriksaan low-s harus ditulis sendiri di verifier (dibuktikan di T7).

**Batasan:**

- Tidak ada PKI atau sertifikat X.509. Kepercayaan pada kunci publik bergantung pada keyring yang diisi manual.
- Waktu tanda tangan diambil dari jam lokal dan bisa diatur oleh penanda tangan. Bukti waktu yang kuat membutuhkan TSA.
- Tidak ada mekanisme pencabutan kunci.
- Tanda tangan bersifat *detached* (file terpisah), tidak disisipkan ke dalam PDF.
- Perlindungan side-channel diserahkan pada `cryptography`/OpenSSL. Kode ECDSA manual dan kurva mainan **tidak aman** dan hanya untuk edukasi.

---

## Troubleshooting

| Masalah | Solusi |
|---------|--------|
| `ecsign: command not found` | Aktifkan venv, lalu jalankan `pip install -e .` |
| `unexpected keyword argument 'deterministic_signing'` | Upgrade: `pip install -U "cryptography>=43"` |
| `Password kunci privat salah` | Periksa password, atau buat ulang kunci dengan `keygen` |
| `Kunci privat 'x' tidak ada` | `ECSIGN_HOME` menunjuk ke folder yang salah |
| `Label ... sudah dipakai kunci lain` | Hapus entri lama di `keyring.json`, atau pakai label lain |
| Warna tidak muncul di Windows | Gunakan Windows Terminal atau PowerShell versi terbaru |
| `ModuleNotFoundError: helpers` saat pytest | Jalankan `pytest` dari root repo (yang berisi `pytest.ini`) |

---

## Anggota Kelompok

| Nama | NRP |
|------|-----|
| M.Ahsani Rakhman | 5027241099 |
| M.Ziddan Habibi | 502724122 |
| M.Faqih Ridho | 502724123 | 

Mata kuliah Kriptografi · Final Project topik ECC · Desember 2026
