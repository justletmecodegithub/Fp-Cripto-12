"""Operasi dan catatan publik untuk layar demonstrasi. Tidak bergantung pada Streamlit."""
import base64
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from ecsign import bench, keyring, keys, toy_curve
from ecsign.canonical import canonical_message
from ecsign.signer import raw_sign, sign_document
from ecsign.verifier import verify_document

STAGE_NAMES = {
    "hash": "Integritas dokumen", "key": "Kunci publik", "algorithm": "Algoritma",
    "format": "Format tanda tangan", "verify": "Verifikasi ECC", "identity": "Identitas",
}


def step(title, *lines):
    """Satu tahap dengan baris biasa, atau pasangan (gaya, teks)."""
    return {"title": title, "lines": [v if isinstance(v, tuple) else ("text", v) for v in lines]}


def key_steps(pub, name, saved=False):
    alg = keys.alg_of(pub)
    if alg == keys.ALG_P256:
        point = pub.public_numbers()
        formula = ["Pilih skalar privat d dalam rentang 1 ≤ d < n. Nilai d dirahasiakan.",
                   ("formula", "Q = d · G   (kurva NIST P-256)"),
                   f"Q.x = {point.x:064x}", f"Q.y = {point.y:064x}"]
    else:
        formula = ["Buat seed privat Ed25519 dan turunkan skalar rahasia a.",
                   ("formula", "A = [a]B   (titik dasar B pada edwards25519)"),
                   f"A = {pub.public_bytes_raw().hex()}"]
    location = (f"Kunci privat terenkripsi → {name}.priv.pem  |  Publik → {name}.pub.pem"
                if saved else "Kunci sementara hanya digunakan dalam demo ini.")
    return [step(f"Pembangkitan kunci · {name}", ("info", alg), *formula,
                 ("ok", location))]


def trust_steps(pub, label):
    return [step(f"Registrasi · {label}", "Baca kunci publik dalam format SubjectPublicKeyInfo.",
                 ("formula", "Fingerprint = SHA-256(DER kunci publik)"),
                 keys.fingerprint(pub), ("ok", f"Terdaftar di keyring → {label}"))]


def key_list_steps(entries):
    rows = [("info", f"{len(entries)} kunci publik tepercaya")]
    for label, alg, fp in keyring.list_entries(entries):
        rows.extend([("formula", f"{label}  ·  {alg}"), fp])
    return [step("Daftar kunci tepercaya", *rows)]


def signing_steps(bundle, entry):
    doc = bundle["document"]
    message = canonical_message(doc, entry)
    sig = base64.b64decode(entry["signature"])
    label = entry["signer"]
    if entry["alg"] == keys.ALG_P256:
        r, s = decode_dss_signature(sig)
        operations = [f"z = SHA-256(JSON kanonik) = {hashlib.sha256(message).hexdigest()}",
                      "Nonce k dihitung secara deterministik (RFC 6979) dan dirahasiakan.",
                      ("formula", "r = x(kG) mod n    |    s = k⁻¹(z + rd) mod n"),
                      ("formula", "low-s = min(s, n − s)"),
                      f"r = {r:064x}", f"s = {s:064x}"]
    else:
        operations = ["Ed25519 menggunakan pesan kanonik secara langsung.",
                      ("formula", "R = [r]B    |    S = (r + H(R ‖ A ‖ M) · a) mod L"),
                      f"R = {sig[:32].hex()}", f"S = {sig[32:].hex()}"]
    return [
        step(f"Hash dokumen · {label}", f'{doc["name"]}  ·  {doc["size"]} byte',
             ("info", f'SHA-256 = {doc["sha256"]}')),
        step("Susun pesan kanonik", f'{label}  ·  {entry["role"]}  ·  {entry["signed_at"]}',
             entry["key_fingerprint"], ("formula", "M = JSON terurut (dokumen + metadata tanpa signature)"),
             f"UTF-8 → {len(message)} byte"),
        step(f'Tanda tangan · {entry["alg"]}', *operations,
             ("info", "Base64 → " + entry["signature"]),
             ("ok", f'{doc["name"]}.sig.json  ·  {len(bundle["signatures"])} tanda tangan')),
    ]


def verification_steps(results):
    stages = []
    for result in results:
        failed = None if result.valid else next(reversed(result.steps))
        for key, values in result.steps.items():
            lines = []
            if key == "verify" and "r (hex)" in result.steps["format"]:
                lines.append(("formula", "X = u₁G + u₂Q    |    u₁ = zw mod n    |    u₂ = rw mod n"))
            lines.extend(f"{k} = {v}" for k, v in values.items())
            if key == failed:
                lines.append(("bad", result.reason))
                skipped = len(STAGE_NAMES) - len(result.steps)
                if skipped:
                    lines.append(("warn", f"{skipped} tahap berikutnya dilewati untuk tanda tangan ini."))
            else:
                lines.append(("ok", "Lolos"))
            stages.append(step(f"{result.signer} · {STAGE_NAMES[key]}", *lines))
    count = sum(r.valid for r in results)
    ok = bool(results) and count == len(results)
    stages.append(step("Hasil verifikasi",
                       ("ok" if ok else "bad", f'{"VALID" if ok else "TIDAK VALID"}  ·  {count}/{len(results)} tanda tangan sah')))
    return stages


def sign_bytes(name, data, previous, priv, label, role):
    """Gunakan format CLI termasuk nama asli tetapi batasi berkas ke direktori sementara."""
    if not name or name in (".", "..") or "/" in name or "\\" in name or ":" in name:
        raise ValueError("Nama dokumen tidak valid.")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / name
        path.write_bytes(data)
        sig = Path(f"{path}.sig.json")
        if previous is not None:
            sig.write_bytes(previous)
        entry = sign_document(path, priv, label, role)
        content = sig.read_bytes()
    return content, signing_steps(json.loads(content), entry)


def verify_bytes(data, signature, entries):
    with tempfile.TemporaryDirectory() as tmp:
        doc, sig = Path(tmp) / "document", Path(tmp) / "signature.json"
        doc.write_bytes(data)
        sig.write_bytes(signature)
        return verify_document(doc, sig, trace=True, entries=entries)


def toy_steps():
    output = []
    toy_curve.demo(out=output.append)
    stages = [step("Kurva latihan", output[0].strip(), "O adalah titik di tak hingga. Angka kecil ini hanya untuk belajar.")]
    for line in output[1:]:
        line = line.strip()
        if re.match(r"^\[\d+\]", line):
            stages.append(step(line.split("] ", 1)[1]))
        else:
            stages[-1]["lines"].append(("ok" if "VALID" in line else "formula", line))
    return stages


def _fixed_lab():
    """Jalankan contoh bawaan CLI terpisah karena run_demo mengganti ECSIGN_HOME.

    Folder selalu baru dan keluaran mentah tidak diteruskan ke browser.
    """
    try:
        with tempfile.TemporaryDirectory() as tmp:
            result = subprocess.run(
                [sys.executable, "-m", "ecsign.cli", "attack", "nonce-reuse", "--workdir", tmp],
                cwd=Path(__file__).resolve().parents[1], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
            )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def nonce_steps():
    # Hanya data tetap dari kurva mini. Tidak menerima kunci atau tanda tangan pengguna.
    toy = toy_steps()
    stages = [step("Skenario latihan · mod 17", "Dua pesan berbeda ditandatangani dengan nonce yang sama.",
                   "Semua nilai rahasia di bagian ini hanya milik contoh kurva kecil."),
              *toy[3:5], toy[-1]]
    if _fixed_lab():
        stages.append(step("Uji terisolasi · P-256", "Dua surat latihan memakai nonce yang sama.",
                           ("warn", "Kunci latihan yang dipulihkan cocok dengan kunci publik Alice."),
                           ("bad", "Surat palsu diterima oleh verifikator dalam simulasi."),
                           ("ok", "Pada uji ulang dengan RFC 6979, pemulihan kunci gagal.")))
    else:
        stages.append(step("Uji terisolasi · P-256", ("warn", "Uji bawaan CLI tidak selesai atau hasilnya di luar dugaan.")))
    for alg in (keys.ALG_P256, keys.ALG_ED25519):
        priv = keys.create_private(alg)
        sigs = [raw_sign(priv, m) for m in (b"Surat A", b"Surat B")]
        if alg == keys.ALG_P256:
            values = [f"{decode_dss_signature(s)[0]:064x}" for s in sigs]
            title, param = "Pencegahan · ECDSA RFC 6979", "r"
        else:
            values = [s[:32].hex() for s in sigs]
            title, param = "Pembanding · Ed25519", "R"
        stages.append(step(title, f"{param}₁ = {values[0]}", f"{param}₂ = {values[1]}",
                           ("ok", "Berbeda untuk kedua pesan uji.") if values[0] != values[1]
                           else ("warn", "Kedua nilai sama.")))
    return stages


def benchmark_steps(iterations):
    rsa_count = min(10, iterations)
    rows = bench.run(iterations, rsa_count)
    stages = [step("Pengukuran lokal", "Pesan uji 1 KiB. Waktu rata-rata per operasi.",
                   f"{iterations} iterasi per operasi, kecuali pembuatan kunci RSA ({rsa_count} iterasi).")]
    for r in rows:
        stages.append(step(r["algoritma"], f'Pembuatan kunci → {r["keygen_ms"]} ms',
                           f'Tanda tangan   → {r["sign_ms"]} ms', f'Verifikasi     → {r["verify_ms"]} ms',
                           ("info", f'Kunci publik DER {r["pubkey_der_byte"]} byte  ·  Tanda tangan {r["signature_byte"]} byte')))
    return stages, rows


def full_demo():
    """Satu alur dari awal dengan keyring sementara, tanpa menyentuh folder pengguna."""
    entries = {}
    people = [("Alice (Kaprodi)", "pembuat"), ("Carol (Dekan)", "penyetuju")]
    document = b"Nilai 80\n"
    stages = [step("Surat akademik", ("info", "surat.txt  →  Nilai 80"),
                   "Alice membuat surat. Carol menyetujui. Bob memeriksa kedua tanda tangan.")]
    pairs = [keys.create_private() for _ in people]
    for (label, _), priv in zip(people, pairs):
        pub = priv.public_key()
        stages.extend(key_steps(pub, label))
        keyring.register(entries, pub, label)
        stages.extend(trust_steps(pub, label))
    stages.extend(key_list_steps(entries))
    signature = None
    for (label, role), priv in zip(people, pairs):
        signature, logs = sign_bytes("surat.txt", document, signature, priv, label, role)
        stages.extend(logs)
    outcomes = []
    for title, data in [("Dokumen asli · Nilai 80", document), ("Ubah satu byte · Nilai 90", b"Nilai 90\n")]:
        stages.append(step(title, "Periksa dokumen dengan dua tanda tangan yang sama."))
        valid, results = verify_bytes(data, signature, entries)
        outcomes.append((valid, results))
        stages.extend(verification_steps(results))
    stages.extend(toy_steps()[:-1])
    stages.extend(nonce_steps())
    logs, _ = benchmark_steps(3)
    stages.extend(logs)
    (original_ok, original), (changed_ok, changed) = outcomes
    if original_ok and len(original) == 2 and not changed_ok and all(list(r.steps) == ["hash"] for r in changed):
        stages.append(step("Kesimpulan", ("ok", "Dua tanda tangan pada surat asli berhasil diverifikasi."),
                           "Perubahan 80 → 90 terdeteksi sebelum pemeriksaan ECC.",
                           "Kepercayaan pada identitas bergantung pada keyring."))
    else:
        stages.append(step("Kesimpulan", ("warn", "Hasil di luar dugaan. Periksa kembali tahap verifikasi.")))
    return stages
