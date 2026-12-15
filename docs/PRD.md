# PRD SecureECC Document Signer

Dec 15, 2026 @arkav

## Ringkasan

SecureECC Document Signer adalah aplikasi untuk menandatangani dan memverifikasi dokumen digital dengan ECDSA pada kurva P-256. Setiap perubahan satu byte pada dokumen, atau tanda tangan dari kunci yang bukan milik penandatangan, langsung terdeteksi. Proyek ini dilengkapi modul serangan yang membuktikan nonce ECDSA yang dipakai ulang membocorkan kunci privat.

**Latar belakang.** Dokumen digital seperti surat keputusan, ijazah, atau laporan mudah diubah dan dipalsukan. Tanda tangan basah yang dipindai tidak membuktikan isinya utuh. Tanda tangan digital ECC menjamin integritas, autentikasi, dan non-repudiation dengan kunci 256 bit, jauh lebih kecil daripada RSA 3072 bit untuk keamanan setara. ECDSA dipakai di Bitcoin, TLS, dan penandatanganan kode, dan sejarahnya mencatat kegagalan nyata akibat nonce berulang (PS3, 2010).

**Konteks tugas.** Final Project mata kuliah Kriptografi, topik ECC. Deadline Kamis 17 Desember 2026 pukul 10.00 WIB, dikumpulkan ketua kelompok dengan subject KelompokX. Luaran: laporan, source code, dan video demo maksimal 5 menit.

## Tujuan dan ruang lingkup

Proyek berhasil jika dokumen asli selalu lolos verifikasi, dan setiap dokumen yang diubah, tanda tangan palsu, atau kunci salah selalu ditolak dengan alasan yang jelas.

**Tujuan**

1. Menerapkan ECDSA P-256 dengan SHA-256 untuk tanda tangan dokumen.
2. Menjamin integritas, autentikasi penandatangan, dan non-repudiation.
3. Mendukung lebih dari satu penandatangan per dokumen (misalnya pembuat dan penyetuju).
4. Membuktikan serangan nonce reuse yang memulihkan kunci privat, lalu menunjukkan pencegahannya (RFC 6979 dan Ed25519).
5. Menjelaskan matematika ECC lewat implementasi kurva mainan.

**Di luar ruang lingkup**

- Menyisipkan tanda tangan ke dalam file PDF (format PAdES); tanda tangan disimpan sebagai file terpisah (detached).
- PKI, sertifikat X.509, dan otoritas sertifikat; kepercayaan pada kunci publik diatur lewat keyring lokal.
- Timestamp dari pihak ketiga tepercaya (TSA); waktu tanda tangan diambil dari jam lokal.
- Pencabutan (revocation) kunci.
- Perlindungan side-channel, hanya dibahas di laporan.

## Aktor dan skenario

Contoh kasus yang dipakai di laporan dan video: surat keterangan dari kaprodi yang diverifikasi oleh bagian akademik.

| Aktor | Peran | Yang dimiliki |
| --- | --- | --- |
| Alice (kaprodi) | Penandatangan utama | Kunci privat dan publik ECDSA |
| Carol (dekan) | Penandatangan kedua (penyetuju) | Kunci privat dan publik ECDSA |
| Bob (bagian akademik) | Verifikator | Keyring berisi kunci publik Alice dan Carol |
| Eve | Pemalsu | Dokumen dan tanda tangan publik; tidak punya kunci privat siapa pun |

**Skenario utama.** Alice menandatangani `surat_keterangan.pdf`, Carol menambahkan tanda tangan persetujuan. Bob memverifikasi dan program menyatakan dokumen utuh, ditandatangani Alice dan Carol, beserta waktu tanda tangannya.

**Skenario serangan**

1. Eve mengubah nilai atau nama di dokumen: verifikasi gagal karena hash berbeda.
2. Eve menandatangani dokumen palsu dengan kuncinya sendiri tetapi mengaku sebagai Alice: ditolak karena kunci tidak cocok dengan keyring.
3. Eve menyalin tanda tangan Alice ke dokumen lain: ditolak karena tanda tangan terikat pada hash dokumen asli.
4. Eve mengubah metadata (nama penanda tangan, waktu) di file tanda tangan: ditolak karena metadata ikut ditandatangani.
5. Alice memakai implementasi ECDSA cacat (nonce sama): Eve memulihkan kunci privat Alice dan memalsukan tanda tangan yang lolos verifikasi.

## Skema ECC yang digunakan

Sistem memakai ECDSA di kurva NIST P-256 dengan hash SHA-256, nonce deterministik RFC 6979, dan format tanda tangan JSON terpisah. Ed25519 diimplementasikan sebagai pembanding.

**Dasar kurva.** Kurva eliptik di atas bilangan prima p:

```latex
y^2 \equiv x^3 + ax + b \pmod{p}
```

Titik generator G berorde n. Kunci privat adalah bilangan acak d di rentang 1 sampai n − 1, kunci publik Q = d·G. Keamanannya bertumpu pada ECDLP: dari Q dan G, mencari d tidak layak secara komputasi.

**Pembuatan tanda tangan.** Hitung z = SHA-256(pesan) yang dipotong ke panjang n, pilih nonce k, lalu:

```latex
r = (k \cdot G)_x \bmod n, \qquad s = k^{-1}(z + r \cdot d) \bmod n
```

Tanda tangan adalah pasangan (r, s). Jika r atau s bernilai 0, ulangi dengan k lain.

**Verifikasi.** Penerima hanya butuh Q:

```latex
u_1 = z \cdot s^{-1}, \quad u_2 = r \cdot s^{-1}, \quad (x_1, y_1) = u_1 G + u_2 Q, \quad \text{valid jika } x_1 \equiv r \pmod n
```

**Apa yang ditandatangani.** Bukan file mentah, melainkan pesan kanonik berisi hash SHA-256 dokumen, nama file, ukuran, nama penanda tangan, fingerprint kunci, waktu, dan peran (pembuat atau penyetuju). Dengan begitu metadata tidak bisa diubah tanpa merusak tanda tangan.

**Nonce k.** k wajib unik dan rahasia untuk setiap tanda tangan. Library `cryptography` memakai RFC 6979, yang menurunkan k secara deterministik dari d dan z, sehingga tidak bergantung pada generator acak.

**Ed25519 sebagai pembanding.** Ed25519 (EdDSA di Curve25519) menurunkan nonce dari hash kunci dan pesan sejak awal desainnya. Laporan membandingkan ukuran kunci, ukuran tanda tangan, dan kecepatan ECDSA P-256, Ed25519, dan RSA-3072.

**Kurva mainan.** Modul terpisah mengimplementasikan dari nol penjumlahan titik, penggandaan titik, perkalian skalar (double-and-add), serta ECDSA lengkap pada kurva y² = x³ + 2x + 3 mod 97. Semua angka antara dicetak untuk laporan dan video. Modul ini tidak dipakai untuk dokumen sungguhan.

## Alur sistem

Sistem punya dua alur utama, tanda tangan dan verifikasi, serta satu alur serangan yang menunjukkan bagaimana verifikasi bisa ditipu jika nonce bocor.

*Diagram: Dokumen hanya VALID jika hash, kunci, dan tanda tangan lolos (alur tanda tangan, verifikasi, dan serangan · 3 jalur)*

Verifikasi berhenti di pemeriksaan pertama yang gagal dan menyebut alasannya. Jalur serangan tidak memalsukan pemeriksaan apa pun: ia lolos karena memakai kunci privat Alice yang asli, hasil curian dari nonce berulang.

## Fitur dan kebutuhan fungsional

Semua fitur tersedia lewat CLI `ecsign`. F1–F6 wajib selesai; F7–F10 dikerjakan jika waktu cukup.

**Fitur wajib**

| ID | Fitur | Perintah | Kriteria selesai |
| --- | --- | --- | --- |
| F1 | Buat kunci | `ecsign keygen --name alice` | Menyimpan `alice.priv.pem` (terenkripsi password) dan `alice.pub.pem`, mencetak fingerprint SHA-256 kunci publik |
| F2 | Keyring | `ecsign trust alice.pub.pem --as "Alice (Kaprodi)"` | Kunci publik dan fingerprint tersimpan di `keyring.json`; `ecsign trust --list` menampilkan isinya |
| F3 | Tanda tangan dokumen | `ecsign sign surat.pdf --key alice --role pembuat` | Menulis `surat.pdf.sig.json` berisi metadata dan tanda tangan (r, s) dalam base64 |
| F4 | Verifikasi dokumen | `ecsign verify surat.pdf` | Mencetak per penanda tangan: VALID atau INVALID beserta alasan (hash beda, tanda tangan salah, kunci tidak dikenal) |
| F5 | Tanda tangan ganda | `ecsign sign surat.pdf --key carol --role penyetuju` | Tanda tangan kedua ditambahkan ke file `.sig.json` yang sama; verifikasi mengecek semuanya |
| F6 | Serangan nonce reuse | `ecsign attack nonce-reuse` | Dua tanda tangan dengan k sama, d dipulihkan, tanda tangan palsu lolos verifikasi |

**Fitur opsional**

| ID | Fitur | Perintah | Kriteria selesai |
| --- | --- | --- | --- |
| F7 | Antarmuka web | `streamlit run app.py` | Unggah dokumen dan `.sig.json`, tampilkan hasil verifikasi berwarna hijau atau merah |
| F8 | Demo kurva mainan | `ecsign toy` | Mencetak langkah penjumlahan titik dan ECDSA lengkap pada kurva mod 97 |
| F9 | Mode Ed25519 | `ecsign keygen --alg ed25519` | Tanda tangan dan verifikasi berjalan sama dengan algoritma Ed25519 |
| F10 | Benchmark | `ecsign bench` | Tabel waktu keygen, sign, verify dan ukuran kunci serta tanda tangan untuk P-256, Ed25519, RSA-3072 |

**Format file tanda tangan** (`surat.pdf.sig.json`):

```json
{
  "version": 1,
  "document": {"name": "surat.pdf", "size": 48213, "sha256": "9f2c…"},
  "signatures": [
    {
      "signer": "Alice (Kaprodi)",
      "role": "pembuat",
      "alg": "ECDSA-P256-SHA256",
      "key_fingerprint": "SHA256:4b7e…",
      "signed_at": "2026-12-16T09:30:00+07:00",
      "signature": "MEUCIQ…"
    }
  ]
}
```

Pesan yang ditandatangani untuk setiap entri adalah JSON kanonik (kunci diurutkan, tanpa spasi) dari objek `document` digabung dengan semua kolom entri kecuali `signature`.

## Modul serangan nonce reuse

Modul ini membuktikan bahwa dua tanda tangan ECDSA dengan nonce k yang sama cukup untuk mencuri kunci privat, lalu memakai kunci itu untuk memalsukan dokumen yang lolos verifikasi F4.

**Kasus nyata.** Pada 2010, Sony memakai k konstan untuk menandatangani firmware PS3, sehingga kunci privatnya dipulihkan dan perangkat lunak tidak resmi bisa ditandatangani. Pada 2013, bug generator acak di Android menyebabkan dompet Bitcoin memakai ulang k dan dananya dicuri.

**Matematika.** Dokumen z₁ dan z₂ ditandatangani dengan k yang sama, jadi r₁ = r₂ = r:

```latex
s_1 = k^{-1}(z_1 + r d), \quad s_2 = k^{-1}(z_2 + r d) \pmod n
```

Kurangkan, lalu selesaikan:

```latex
k = \frac{z_1 - z_2}{s_1 - s_2} \bmod n, \qquad d = \frac{s_1 k - z_1}{r} \bmod n
```

**Alur demo**

1. Alice menandatangani dua dokumen berbeda (`surat_A.pdf`, `surat_B.pdf`) memakai fungsi ECDSA manual yang sengaja cacat: k tetap.
2. Eve hanya membaca dua file `.sig.json` publik dan menemukan nilai r yang sama.
3. Eve menghitung k lalu d dengan invers modular (`pow(x, -1, n)` di Python).
4. Pembuktian: d × G sama dengan kunci publik Alice di keyring.
5. Eve membuat `surat_palsu.pdf`, menandatanganinya dengan d curian, dan `ecsign verify` menyatakannya VALID atas nama Alice.
6. Pembanding: dua dokumen ditandatangani ulang dengan ECDSA library (RFC 6979) dan Ed25519. Nilai r berbeda, rumus menghasilkan d yang salah, dan serangan gagal.

**Implementasi.** Library `cryptography` tidak mengizinkan memilih k, jadi `attacks/nonce_reuse.py` berisi ECDSA manual di atas P-256 (parameter p, a, b, G, n dari standar) dengan argumen k yang bisa dipaksa. Tanda tangan manual dikodekan ke DER agar bisa diverifikasi library asli. Demo yang sama juga dijalankan di kurva mainan supaya semua angkanya kecil dan bisa dicek dengan tangan di laporan.

**Pengembangan opsional.** Nonce yang berhubungan linear (misalnya k₂ = k₁ + 1) juga membocorkan d dengan cara serupa. Ini bisa ditambahkan sebagai demo kedua untuk menunjukkan bahwa k tidak cukup hanya berbeda, tetapi harus benar-benar acak atau deterministik ala RFC 6979.

## Kebutuhan non-fungsional

| Aspek | Kebutuhan |
| --- | --- |
| Keamanan | Keamanan setara 128 bit (P-256, SHA-256); nonce lewat RFC 6979; kunci privat di disk terenkripsi password |
| Kinerja | Tanda tangan dan verifikasi dokumen 10 MB di bawah 1 detik (waktu didominasi hashing) |
| Portabilitas | Berjalan di Windows, macOS, Linux dengan Python 3.10 ke atas |
| Keterbacaan | ECDSA manual dan kurva mainan diberi komentar yang merujuk rumus di laporan |
| Pesan error | Setiap hasil INVALID menyebut alasan spesifik tanpa membocorkan kunci |
| Reproduksibilitas | `pip install -r requirements.txt` lalu `pytest` lulus tanpa konfigurasi tambahan |

## Analisis keamanan

Pemalsu diasumsikan bisa membaca dan mengubah dokumen serta file tanda tangan, tetapi tidak bisa mengakses kunci privat penanda tangan. Dengan asumsi ini, setiap ancaman di bawah tertangani dan dibuktikan oleh satu kasus uji.

| Ancaman | Mekanisme pertahanan | Dibuktikan di |
| --- | --- | --- |
| Isi dokumen diubah | Hash SHA-256 dokumen bagian dari pesan yang ditandatangani | T3 |
| Metadata diubah (nama, waktu, peran) | Metadata ikut ditandatangani dalam JSON kanonik | T4 |
| Tanda tangan disalin ke dokumen lain | Tanda tangan terikat pada hash dokumen asli | T5 |
| Penanda tangan palsu | Kunci publik dicocokkan dengan fingerprint di keyring | T6 |
| Penanda tangan menyangkal (repudiation) | Hanya pemilik d yang bisa membuat (r, s) valid untuk Q-nya | Argumen di laporan |
| Tanda tangan dimanipulasi (malleability) | Nilai s dinormalkan ke bagian bawah (low-s); tanda tangan dengan s tinggi ditolak | T7 |
| Nonce ECDSA berulang | RFC 6979 dan Ed25519; dampaknya dibuktikan modul serangan | T8, T9 |
| Brute force kunci | ECDLP pada P-256 butuh sekitar 2¹²⁸ operasi (Pollard rho) | Argumen di laporan |
| Tabrakan hash | SHA-256 tahan tabrakan hingga sekitar 2¹²⁸ operasi | Argumen di laporan |

**Batasan yang diakui di laporan**

- Kepercayaan pada kunci publik bergantung pada keyring yang diisi manual; tidak ada PKI atau sertifikat.
- Waktu tanda tangan dari jam lokal bisa dipalsukan oleh penanda tangan sendiri; perlu TSA untuk bukti waktu yang kuat.
- Tidak ada mekanisme pencabutan kunci jika kunci privat bocor.
- Side-channel tidak diuji; diserahkan pada library `cryptography` (OpenSSL).

## Rencana pengujian

Sepuluh kasus uji otomatis ditulis dengan `pytest`; hasilnya dimasukkan ke bab hasil pengujian di laporan.

| ID | Skenario | Langkah | Hasil yang diharapkan |
| --- | --- | --- | --- |
| T1 | Kurva mainan | Bandingkan perkalian skalar dan ECDSA manual dengan hitungan tangan | Angka sama; tanda tangan mainan terverifikasi |
| T2 | Dokumen asli | Tanda tangani dan verifikasi PDF, DOCX, gambar, TXT (1 KB–50 MB) | Semua VALID |
| T3 | Isi diubah | Balik 1 byte dokumen setelah ditandatangani | INVALID: hash dokumen tidak cocok |
| T4 | Metadata diubah | Ganti `signer` atau `signed_at` di `.sig.json` | INVALID: tanda tangan tidak cocok |
| T5 | Tanda tangan disalin | Pakai `.sig.json` dokumen A untuk dokumen B | INVALID: hash dokumen tidak cocok |
| T6 | Kunci tidak dikenal | Eve menandatangani dengan kuncinya sendiri dan menulis nama Alice | INVALID: fingerprint tidak ada di keyring |
| T7 | Malleability | Ganti s dengan n − s | INVALID: s di luar rentang low-s |
| T8 | Nonce reuse | Dua tanda tangan dengan k sama | d pulihan = d asli; dokumen palsu VALID |
| T9 | RFC 6979 dan Ed25519 | Ulangi T8 dengan library | r berbeda; d hasil rumus salah; serangan gagal |
| T10 | Kinerja | Rata-rata 100 kali keygen, sign, verify untuk P-256, Ed25519, RSA-3072 | Tabel waktu serta ukuran kunci dan tanda tangan |

## Teknologi dan struktur repository

Python 3.10+ dengan `cryptography` untuk ECDSA, Ed25519, dan RSA; `pytest` untuk pengujian; `streamlit` hanya jika F7 dikerjakan.

```
ecsign/
├── README.md            # cara instal, cara pakai, contoh perintah
├── requirements.txt     # cryptography, pytest, (streamlit)
├── ecsign/
│   ├── cli.py           # argparse: keygen, trust, sign, verify, attack, toy, bench
│   ├── keys.py          # F1: buat, simpan, muat kunci; fingerprint
│   ├── keyring.py       # F2: keyring.json
│   ├── signer.py        # F3, F5: pesan kanonik + tanda tangan
│   ├── verifier.py      # F4: cek hash, tanda tangan, keyring, low-s
│   ├── toy_curve.py     # F8: kurva mod 97 + ECDSA dari nol
│   └── attacks/
│       ├── ecdsa_manual.py  # ECDSA P-256 dengan k yang bisa dipaksa
│       └── nonce_reuse.py   # F6: pemulihan d + pemalsuan
├── app.py               # F7: antarmuka Streamlit (opsional)
├── samples/             # surat_A.pdf, surat_B.pdf, surat_palsu.pdf
├── tests/               # test_t1_toy.py … test_t10_bench.py
├── bench/               # F10: skrip + hasil CSV
└── docs/
    └── laporan.pdf
```

## Timeline dan pembagian tugas

Proyek ini lebih ringan dari versi transfer file, jadi fitur wajib bisa selesai Selasa malam dan Rabu dipakai untuk fitur opsional, laporan, dan video. Kode beku Rabu pukul 20.00.

**Peran** (asumsi 4 anggota; gabungkan peran jika kelompok lebih kecil)

- **A, inti tanda tangan:** `keys.py`, `keyring.py`, `signer.py`, `verifier.py`, `cli.py`.
- **B, serangan dan matematika:** `ecdsa_manual.py`, `nonce_reuse.py`, `toy_curve.py`.
- **C, pengujian dan fitur opsional:** `tests/`, `bench/`, `app.py`, mode Ed25519.
- **D, laporan dan video:** laporan, diagram, skrip dan rekaman video. Ketua kelompok mengumpulkan.

| Waktu | A | B | C | D |
| --- | --- | --- | --- | --- |
| Selasa 13.00–18.00 | keygen, keyring, sign, verify | ECDSA manual P-256 | Siapkan `samples/`, T1–T3 | Bab latar belakang dan dasar teori |
| Selasa 19.00–23.00 | Tanda tangan ganda, low-s, CLI | Pemulihan d + pemalsuan, kurva mainan | T4–T9 | Bab skema ECC |
| Rabu 08.00–13.00 | Mode Ed25519, perbaiki bug | Demo nonce di kurva mainan untuk laporan | Benchmark T10, Streamlit | Bab desain sistem dan analisis keamanan |
| Rabu 13.00–20.00 | README, kode beku | Review serangan, kode beku | Semua tes lulus, hasil ke laporan | Bab hasil pengujian, skrip video |
| Rabu 20.00–24.00 | Rekam demo tanda tangan | Rekam demo serangan | Rekam benchmark | Edit video |
| Kamis 06.00–09.00 | Cek akhir | Cek akhir | Upload repo / zip | Ekspor PDF dan video, kirim email |

Target kirim **Kamis pukul 09.00**, satu jam sebelum batas.

## Skrip video demo

Video berdurasi 4 menit 45 detik. Bagian serangan diberi porsi terbesar karena menjadi pembeda proyek ini.

| Waktu | Bagian | Yang ditampilkan |
| --- | --- | --- |
| 0:00–0:20 | Pembuka | Nama kelompok, judul, masalah: dokumen digital mudah diubah dan dipalsukan |
| 0:20–1:05 | Cara kerja ECDSA | `ecsign toy`: Q = d·G, pembuatan (r, s), verifikasi di kurva mod 97 |
| 1:05–1:25 | Desain sistem | Diagram alur tanda tangan dan verifikasi, isi file `.sig.json` |
| 1:25–2:05 | Demo normal | keygen, trust, Alice dan Carol menandatangani, Bob memverifikasi: VALID |
| 2:05–2:40 | Demo pemalsuan | Ubah 1 byte (T3), ubah nama penanda tangan (T4), kunci Eve (T6): semua INVALID |
| 2:40–3:50 | Demo nonce reuse | Dua tanda tangan dengan r sama, rumus pemulihan, d cocok, surat palsu VALID atas nama Alice |
| 3:50–4:20 | Pencegahan | Ulangi dengan RFC 6979 dan Ed25519: serangan gagal |
| 4:20–4:45 | Penutup | Hasil 10/10 tes, tabel benchmark singkat, batasan sistem |

## Pemetaan ke komponen penilaian

Setiap komponen penilaian (masing-masing 25%) ditopang oleh bagian proyek yang jelas. Kelemahan alami proyek ini adalah sistemnya sederhana, jadi tanda tangan ganda, keyring, dan pembanding Ed25519 sengaja ditambahkan untuk mengisi komponen desain dan implementasi.

| Komponen | Bobot | Bukti dari proyek |
| --- | --- | --- |
| Ketepatan penerapan ECC | 25% | ECDSA P-256 + SHA-256, RFC 6979, low-s, ECDSA manual dan kurva mainan yang menjelaskan matematika, pembanding Ed25519 |
| Implementasi dan demo | 25% | CLI F1–F6 (wajib) dan F7–F10 (opsional), demo tanda tangan ganda dan pemalsuan di video |
| Analisis keamanan dan pengujian | 25% | Tabel ancaman, serangan nonce reuse sampai pemalsuan nyata, 10 kasus uji `pytest`, benchmark |
| Laporan dan presentasi (video) | 25% | Laporan dengan lima bab wajib dan video 4 menit 45 detik sesuai skrip |

**Struktur laporan:** (1) latar belakang, (2) skema ECC yang digunakan, (3) desain sistem, (4) analisis keamanan termasuk serangan nonce reuse, (5) hasil pengujian, ditambah lampiran link repository.
