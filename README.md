# Fp-Cripto-12 · SecureECC Document Signer

SecureECC membantu pengguna menandatangani dokumen, memeriksa siapa yang menandatanganinya, dan mendeteksi perubahan isi. Aplikasi menggunakan **ECDSA P-256 dengan SHA-256** dan mendukung **Ed25519**. Dokumen asli tetap dapat dibaca. Tanda tangan disimpan terpisah dalam berkas `.sig.json`.

Untuk melihat alur tanpa menyiapkan kunci, ikuti [instalasi](#instalasi) lalu buka [Demo lengkap](#01-demo-lengkap). Untuk mencoba dokumen sendiri, ikuti [panduan sembilan menu](#antarmuka-web) atau [contoh CLI](#mulai-cepat).

> Final Project mata kuliah Kriptografi, topik Elliptic Curve Cryptography (ECC). Kelompok 12.

---

## Daftar Isi

- [Fitur](#fitur)
- [Cara Kerja Singkat](#cara-kerja-singkat)
- [Kebutuhan Sistem](#kebutuhan-sistem)
- [Instalasi](#instalasi)
- [Panduan sembilan menu GUI](#antarmuka-web)
  - [Pemutar dan 48 langkah demo](#01-demo-lengkap)
  - [Verifikasi dan tab penanda tangan](#06-verifikasi)
- [Mulai cepat dengan CLI](#mulai-cepat)
- [Referensi Perintah](#referensi-perintah)
- [Format File Tanda Tangan](#format-file-tanda-tangan)
- [Demo Serangan Nonce Reuse](#demo-serangan-nonce-reuse)
- [Kurva Mainan](#kurva-mainan)
- [Pengujian](#pengujian)
- [Benchmark](#benchmark)
- [Berkas lokal dan Git](#berkas-lokal-dan-git)
- [Struktur Repository](#struktur-repository)
- [Analisis Keamanan dan Batasan](#analisis-keamanan-dan-batasan)
- [Troubleshooting](#troubleshooting)
- [Anggota Kelompok](#anggota-kelompok)

---

## Fitur

| ID | Fungsi | Menu GUI | Perintah CLI |
|---|---|---|---|
| F1 | Membuat pasangan kunci dan mengenkripsi kunci privat dengan kata sandi | [Buat kunci](#02-buat-kunci) | `ecsign keygen` |
| F2 | Mengaitkan identitas dengan kunci publik dan meninjau daftar kepercayaan | [Registrasi kunci](#03-registrasi-kunci) dan [Kunci tepercaya](#04-kunci-tepercaya) | `ecsign trust`, `ecsign trust --list` |
| F3 | Menandatangani isi dan metadata dokumen, termasuk PDF, gambar, DOCX dan TXT | [Tanda tangan](#05-tanda-tangan) | `ecsign sign` |
| F4 | Menilai setiap tanda tangan dan menunjukkan alasan kegagalan | [Verifikasi](#06-verifikasi) | `ecsign verify` |
| F5 | Menambahkan beberapa tanda tangan independen pada dokumen yang sama | [Tanda tangan](#05-tanda-tangan) → **Hasil terakhir** | Ulangi `ecsign sign` dengan kunci lain |
| F6 | Menunjukkan risiko penggunaan ulang nonce pada data latihan | [Simulasi nonce](#08-simulasi-nonce) | `ecsign attack nonce-reuse` |
| F7 | Memutar proses kriptografi langkah demi langkah | [Demo lengkap](#01-demo-lengkap) | Jalankan GUI dengan `python -m streamlit run app.py` |
| F8 | Menjelaskan operasi titik dan ECDSA dengan angka kecil | [Matematika ECC](#07-matematika-ecc) | `ecsign toy` |
| F9 | Menandatangani dan memverifikasi dokumen dengan Ed25519 | [Buat kunci](#02-buat-kunci) → **Ed25519** | `ecsign keygen --name dina --alg ed25519` |
| F10 | Membandingkan waktu operasi dan ukuran data tiga algoritma | [Benchmark](#09-benchmark) | `ecsign bench` |

## Cara Kerja Singkat

1. **Pemilik kunci** menyimpan kunci privat dan membagikan kunci publik. Verifikator mencocokkan *fingerprint* atau sidik jari kunci dengan pemiliknya, lalu menyimpan kunci dan label identitas dalam *keyring* lokal.
2. **Penanda tangan** menghitung SHA-256 dari isi dokumen. Aplikasi menyusun hash, nama dan ukuran dokumen beserta metadata penanda tangan menjadi JSON kanonik. Urutan kunci dan format penulisan JSON dibuat konsisten agar kedua pihak memproses byte yang sama.
3. **Aplikasi** menandatangani pesan kanonik menggunakan kunci privat. Pada ECDSA P-256, aplikasi mengaktifkan nonce deterministik RFC 6979 dan normalisasi *low-s*. Pada Ed25519, aplikasi menyerahkan pesan kanonik langsung ke algoritma tersebut.
4. **Verifikator** menerima dokumen beserta `.sig.json`, menghitung ulang hash dokumen dan menggunakan kunci publik tepercaya untuk [enam pemeriksaan](#06-verifikasi). Ia tidak memerlukan kata sandi atau kunci privat penanda tangan.

---

## Kebutuhan Sistem

- Python **3.10** atau lebih baru
- Windows, macOS, atau Linux
- Streamlit **>= 1.56** untuk GUI dan pemutar demo
- `cryptography` **>= 43**, yang dibutuhkan untuk tanda tangan deterministik RFC 6979

---

## Instalasi

Jika repo sudah tersedia, buka terminal di direktori yang berisi `app.py`. Untuk salinan baru, jalankan perintah berikut.

```bash
git clone https://github.com/justletmecodegithub/Fp-Cripto-12.git
cd Fp-Cripto-12
```

Buat lingkungan virtual sekali dan aktifkan sesuai sistem operasi.

**macOS dan Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Windows PowerShell**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Pasang dependensi dan paket CLI dari direktori utama repo.

```bash
python -m pip install -r requirements.txt
python -m pip install -e .
ecsign --help
```

## Antarmuka Web

```bash
python -m streamlit run app.py
```

Buka [127.0.0.1:8501](http://127.0.0.1:8501). Aplikasi dikonfigurasi untuk satu pengguna di komputer lokal. Pilih menu di sisi kiri. Bagian **Folder lokal** menunjukkan lokasi kunci dan keyring untuk operasi manual.

### 01 Demo lengkap

Gunakan menu ini untuk merekam video tanpa mengunggah dokumen atau memasukkan kata sandi. Aplikasi menyiapkan surat latihan, kunci sementara Alice dan Carol, serta keyring tersendiri. Kunci latihan tidak ditambahkan ke daftar kunci lokal.

| Langkah | Apa yang terlihat | Hal yang bisa dijelaskan |
|---|---|---|
| 01–06 | Surat `Nilai 80`, pembangkitan dua kunci dan registrasi | Bob mengenali kunci publik Alice dan Carol melalui fingerprint. |
| 07–12 | Hash dokumen, JSON kanonik dan tanda tangan kedua pihak | Keduanya menandatangani dokumen yang sama dengan kunci dan metadata masing-masing. |
| 13–26 | Verifikasi Alice dan Carol, lalu **VALID 2/2** | Jeda di tahap **18** atau **24** untuk membandingkan koordinat titik dengan nilai `r`. |
| 27–30 | Isi berubah menjadi `Nilai 90` dan hasil menjadi **TIDAK VALID 0/2** | Panjang berkas tetap sama. Perubahan satu byte membuat hash berbeda. |
| 31–36 | Kurva latihan modulo 17 | Ikuti pembentukan kunci publik serta perhitungan dan verifikasi tanda tangan. |
| 37–43 | Simulasi nonce dan pembanding | Lihat dampak penggunaan ulang nonce, ringkasan uji P-256, serta perbandingan dua pesan uji. |
| 44–48 | Pengukuran tiga algoritma dan kesimpulan | Bandingkan waktu dan ukuran hasil dengan tiga iterasi per operasi. |

**Kontrol pemutar** mengatur penayangan catatan perhitungan. Python menyelesaikan operasi sebelum browser menampilkan hasilnya baris demi baris. Memutar ulang tidak membuat kunci atau tanda tangan baru dan tidak mengubah waktu benchmark.

| Kontrol | Fungsi |
|---|---|
| **Jeda** dan **Putar** | Hentikan sementara atau lanjutkan animasi. Tombol spasi juga bekerja saat area teks mendapat fokus. |
| Panah sebelumnya dan berikutnya | Berpindah satu tahap dan berhenti agar hasil dapat dibaca. |
| Penggeser dan daftar tahap | Langsung menuju tahap yang dipilih. |
| **Putar dari awal** dan **Hasil akhir** | Putar kembali hasil yang sama atau tampilkan semua baris sekaligus. |
| Kecepatan dan layar penuh | Pilih 0,5×, 1×, 1,5×, 2× atau 4×. Gunakan ikon di kanan atas untuk memperbesar layar. |

### 02 Buat kunci

Masukkan nama kunci, pilih **ECDSA-P256-SHA256** atau **Ed25519**, lalu isi kata sandi dua kali. Nama kunci adalah nama berkas lokal, misalnya `alice`. Gunakan 1–48 huruf Latin, angka, garis bawah atau tanda minus. GUI menolak nama yang sudah dipakai.

Setelah memilih **Buat pasangan kunci**, layar menjelaskan pembentukan kunci publik dan fingerprint. Folder lokal berisi `alice.priv.pem` yang terenkripsi serta `alice.pub.pem` yang dapat diunduh. Bagikan hanya berkas publik. Untuk mencoba dua penanda tangan, ulangi dengan nama `carol`.

### 03 Registrasi kunci

Pilih **Kunci lokal** atau **Unggah PEM** untuk membaca kunci publik. Cocokkan fingerprint yang ditampilkan dengan pemilik kunci melalui saluran tepercaya. Isi label, misalnya `Alice (Kaprodi)`, centang konfirmasi, lalu pilih **Percayai kunci**. Ulangi untuk `Carol (Dekan)`.

Aplikasi menyimpan hubungan antara fingerprint, label, algoritma dan kunci publik di `keyring.json`. Satu label hanya boleh merujuk ke satu kunci. Gunakan ejaan label yang sama saat menandatangani dokumen.

### 04 Kunci tepercaya

Menu ini menampilkan jumlah kunci yang dipercaya, label pemilik, algoritma dan fingerprint. Buka entri seseorang untuk memeriksa fingerprint lengkap atau mengunduh PEM publik. Jika daftar kosong, periksa **Folder lokal** atau tambahkan kunci melalui **Registrasi kunci**.

### 05 Tanda tangan

1. Unggah dokumen asli. Untuk tanda tangan pertama, kosongkan kolom tanda tangan sebelumnya.
2. Pilih kunci `alice` dan peran **pembuat**. Periksa label, masukkan kata sandi kunci, lalu pilih **Tanda tangani dokumen**.
3. Untuk menambah persetujuan, pilih **Hasil terakhir**, kunci `carol` dan peran **penyetuju**. Jika melanjutkan dari sesi lain, unggah dokumen asli dan `.sig.json` sebelumnya bersama-sama.
4. Unduh hasil terakhir, misalnya `surat.txt.sig.json`, sebelum menutup sesi. Kirimkan dokumen asli dan berkas tanda tangan tersebut kepada verifikator.

Layar menampilkan hash, metadata, proses tanda tangan dan jumlah entri. Setiap entri ditandatangani secara independen. Aplikasi menolak penambahan tanda tangan bila dokumen berubah atau pasangan kunci dan peran tersebut sudah digunakan.

### 06 Verifikasi

Pilih **Hasil terakhir** setelah menandatangani di sesi yang sama atau unggah dokumen dan `.sig.json`. Buka **Keyring verifikator** jika ingin membaca daftar kepercayaan dari folder lain. Pengaturan itu hanya berlaku untuk verifikasi. Klik **Verifikasi dokumen**.

Di bawah pemutar, **Proses kriptografi** menampilkan satu tab per entri tanda tangan. Tab Alice memperlihatkan hasil pemeriksaan tanda tangan Alice dan tab Carol memperlihatkan hasil Carol. Nama, peran, waktu dan hasil setiap entri dapat diperiksa terpisah. Buka baris untuk melihat data yang dibandingkan.

| Tahap | Pertanyaan yang dijawab | Data yang ditampilkan |
|---|---|---|
| 1. Integritas dokumen | Apakah isi dokumen masih sama? | SHA-256 dan ukuran berkas unggahan dibandingkan dengan catatan di JSON. |
| 2. Kunci publik | Apakah verifikator memercayai kunci ini? | Fingerprint dan label dari keyring. |
| 3. Algoritma | Apakah jenis tanda tangan sesuai dengan kunci? | Algoritma di JSON dan keyring. |
| 4. Format tanda tangan | Apakah parameter dapat dibaca dan memenuhi syarat? | Untuk ECDSA, nilai `r`, `s` dan batas *low-s*. Untuk Ed25519, panjang 64 byte serta komponen `R` dan `S`. |
| 5. Verifikasi ECC | Apakah tanda tangan sah untuk pesan kanonik tersebut? | Pada ECDSA, nilai `z`, `w`, `u₁`, `u₂`, `x(u₁G + u₂Q) mod n` dan `r`. Pada Ed25519, algoritma dan panjang pesan kanonik. |
| 6. Identitas | Apakah nama yang ditandatangani sesuai dengan label tepercaya? | Nama dari JSON dan label kunci publik. |

Pada tahap 5, `z` berasal dari hash **pesan kanonik** yang sudah memuat hash dokumen tahap 1 beserta metadata. Perhitungan ulang ECDSA dengan data publik membantu menjelaskan perbandingan koordinat dengan `r`. Aplikasi menggunakan `cryptography` untuk menentukan keabsahan tanda tangan.

Status **Menunggu** muncul sebelum verifikasi. Tahap yang berhasil mendapat status **Lolos**. Saat satu tahap **Gagal**, tahap berikutnya untuk entri itu menjadi **Dilewati**. Entri lainnya tetap diperiksa.

Untuk menguji integritas, centang **Uji perubahan satu byte pada salinan dokumen** saat memakai **Hasil terakhir** lalu verifikasi kembali. Hilangkan centang untuk memeriksa versi semula. Berkas asli tetap utuh.

> **Baca jumlah tanda tangan bersama statusnya.** `VALID 1/1` berarti satu entri yang tersedia sah. Jika surat membutuhkan Alice dan Carol, periksa keberadaan kedua identitas dan perannya. Aplikasi tidak mewajibkan susunan persetujuan tertentu.

### 07 Matematika ECC

Menu ini memperlihatkan penjumlahan dan penggandaan titik, kelipatan generator, pembentukan kunci publik, penandatanganan, verifikasi dan contoh nonce berulang. Ikuti [kurva latihan modulo 17](#kurva-mainan) untuk melihat bagaimana `7G = (0, 6)` dan mengapa `19G = O`. Huruf `O` menyatakan titik di tak hingga. Angka kecil memudahkan pengecekan dengan tangan. Penandatanganan dokumen memakai P-256 atau Ed25519.

### 08 Simulasi nonce

Menu ini menjelaskan risiko memakai nonce yang sama untuk dua pesan berbeda dengan contoh kurva kecil. Berikutnya, aplikasi menjalankan uji P-256 bawaan dalam proses terpisah di folder sementara. GUI menampilkan ringkasan hasilnya. Simulasi tidak memakai dokumen atau kunci pengguna.

Di akhir, bandingkan nilai `r` dari ECDSA deterministik dan komponen `R` dari Ed25519 untuk dua pesan uji. Perbedaan nilai yang terlihat adalah hasil percobaan pada kedua pesan tersebut.

### 09 Benchmark

Pilih 3, 10, 25, 50 atau 100 iterasi lalu klik **Jalankan benchmark**. Pembuatan kunci RSA memakai paling banyak 10 iterasi. Tabel mencantumkan rata-rata waktu pembuatan kunci, tanda tangan dan verifikasi dalam milidetik, serta ukuran kunci publik DER dan tanda tangan dalam byte. Grafik membandingkan waktu tanda tangan dan verifikasi.

Pilih **Unduh hasil CSV** untuk menyimpan `benchmark.csv`. Pengukuran menggunakan pesan 1 KiB di memori. Waktu unggah dan animasi tidak masuk ke hasil. Untuk laporan, catat jumlah iterasi dan perangkat yang digunakan.

---

## Mulai Cepat

Pada contoh CLI ini, **Alice** (kaprodi) membuat surat, **Carol** (dekan) menyetujui, dan **Bob** (bagian akademik) memverifikasi.

Kunci dan keyring disimpan di folder yang ditunjuk variabel `ECSIGN_HOME`. Setiap orang memakai foldernya sendiri. Gunakan direktori latihan baru karena perintah CLI `keygen` dapat menimpa kunci dengan nama yang sama.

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

Membuat `<nama>.priv.pem` (terenkripsi dengan kata sandi) dan `<nama>.pub.pem` di `$ECSIGN_HOME`, lalu mencetak fingerprint SHA-256 kunci publik. Algoritma bawaan adalah `p256`.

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

Tabel ini membantu membaca hasil INVALID.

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

- `signature`: representasi Base64 dari pasangan ECDSA (r, s) dalam DER atau dari 64 byte tanda tangan Ed25519.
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
python -m pytest -v
```

| ID | Skenario | Hasil yang diharapkan |
|----|----------|-----------------------|
| T1 | Kurva mainan dan ECDSA manual dibandingkan dengan library | Angka sama, tanda tangan terverifikasi |
| T2 | Dokumen asli 1 KiB, 1 MiB, 50 MiB, dan Ed25519 | VALID |
| T3 | 1 byte dokumen diubah | INVALID: hash tidak cocok |
| T4 | `signer`, `signed_at`, atau `role` diubah | INVALID: tanda tangan tidak cocok |
| T5 | `.sig.json` disalin ke dokumen lain | INVALID: hash tidak cocok |
| T6 | Kunci Eve mengaku Alice | INVALID: kunci tidak dikenal |
| T7 | s diganti n − s | INVALID: di luar low-s |
| T8 | Nonce reuse | d pulihan = d asli, dokumen palsu VALID |
| T9 | RFC 6979 dan Ed25519 | r berbeda, serangan gagal |
| T10 | Benchmark | Tabel 3 algoritma |

Selain T1–T10, ada lima tes yang memeriksa rincian proses verifikasi P-256 dan Ed25519, penghentian saat gagal, pemilihan keyring serta hasil tiap penanda tangan. Lima tes lainnya memeriksa alur GUI, isolasi data latihan, tanda tangan ganda, perlindungan berkas dan pembanding nonce. Total **30 tes**.

---

## Benchmark

```bash
ecsign bench
```

Mengukur rata-rata waktu keygen, sign, dan verify (pesan 1 KiB), serta ukuran kunci publik dan tanda tangan untuk ECDSA P-256, Ed25519, dan RSA-3072. Hasilnya disimpan ke `bench/results.csv`. Keygen RSA-3072 hanya diulang 10 kali karena jauh lebih lambat.

---

## Berkas lokal dan Git

| Berkas atau folder | Perlakuan |
|---|---|
| `.ecsign/`, `demo/`, `attack_demo/` | Git mengabaikan folder kerja lokal dan keluaran latihan. |
| `*.priv.pem`, `*.pub.pem`, `keyring.json`, `*.sig.json` | Git mengabaikan berkas keluaran ini juga ketika `ECSIGN_HOME` menunjuk ke folder khusus. Kunci publik dan tanda tangan dapat dibagikan secara terpisah kepada penerima. Simpan kunci privat di perangkat pemilik. |
| `.env`, `.env.*`, `.streamlit/secrets.toml` | Simpan pengaturan rahasia secara lokal. Contoh `.env.example` dapat disertakan jika hanya berisi nilai contoh. |
| `.streamlit/config.toml`, `gui/`, `verifier.css` | Sertakan konfigurasi lokal aplikasi, kode pemutar dan gaya tampilan dalam repo. |
| `benchmark.csv` di akar repo dan `bench/results.csv` | Git mengabaikan unduhan GUI di akar repo. CSV acuan dalam `bench/` tetap dilacak dan diperbarui saat menjalankan `ecsign bench`. |

Simpan dokumen pribadi di luar repo atau dalam folder latihan yang diabaikan. Sebelum membagikan kode, periksa `git status --short`. Aturan `.gitignore` tidak menghapus berkas yang sudah terlacak atau menyaring arsip ZIP yang dibuat secara manual.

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
├── verifier.css              # tampilan panel proses kriptografi
├── .streamlit/config.toml    # tema dan pengaturan lokal
├── gui/                      # pemutar terminal, alur demo dan panel verifikasi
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
├── tests/                    # T1–T10, alur GUI dan rincian verifikasi
├── bench/                    # hasil benchmark (CSV)
└── docs/
    └── PRD.md                # dokumen kebutuhan produk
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
| `Password kunci privat salah` | Periksa kata sandi dan nama kunci yang dipilih. Membuat pasangan baru tidak membuka kunci lama. |
| `Kunci privat 'x' tidak ada` | `ECSIGN_HOME` menunjuk ke folder yang salah |
| `Label ... sudah dipakai kunci lain` | Periksa fingerprint pemilik dan pilih label unik untuk kunci yang berbeda. |
| Warna tidak muncul di Windows | Gunakan Windows Terminal atau PowerShell versi terbaru |
| `ModuleNotFoundError: helpers` saat pytest | Jalankan `python -m pytest` dari direktori utama repo yang berisi `pytest.ini`. |

---

## Anggota Kelompok

| Nama | NRP |
|------|-----|
| M.Ahsani Rakhman | 5027241099 |
| M.Ziddan Habibi | 502724122 |
| M.Faqih Ridho | 502724123 |

Mata kuliah Kriptografi · Final Project topik ECC · Desember 2026
