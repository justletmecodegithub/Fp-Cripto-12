"""Panel detail setiap tanda tangan di bawah terminal."""
import re
from html import escape

import streamlit as st

from ecsign.keys import ALG_ED25519

STAGES = [
    ("hash", "Integritas dokumen", "Bandingkan SHA-256 dan ukuran dokumen.",
     "Isi dokumen dibaca per blok. Hash dan ukuran hasil pembacaan harus sama dengan yang tercatat di file tanda tangan."),
    ("key", "Kunci publik", "Cari fingerprint di keyring lokal.",
     "Fingerprint berasal dari SHA-256 kunci publik dalam format DER. Verifikator mengambil kunci dari daftar yang sudah dipercaya."),
    ("algorithm", "Algoritma", "Cocokkan algoritma dengan kunci tepercaya.",
     "Algoritma yang tercantum di file tanda tangan harus sama dengan algoritma yang terdaftar untuk kunci tersebut."),
    ("format", "Format tanda tangan", "Baca Base64 dan periksa parameter tanda tangan.",
     "Untuk ECDSA, buka pasangan (r, s) dari DER dan periksa 1 ≤ r < n serta 1 ≤ s ≤ n/2 (low-s). Untuk Ed25519, periksa panjang 64 byte."),
    ("verify", "Verifikasi ECC", "Uji tanda tangan atas hash dokumen dan metadata.",
     "Pesan berupa JSON kanonik. Untuk ECDSA P-256, hitung X = u₁G + u₂Q dengan titik generator G dan kunci publik Q. Tanda tangan sah jika X bukan titik tak hingga dan x(X) mod n = r. Nilai perhitungan ditampilkan dalam heksadesimal."),
    ("identity", "Identitas", "Cocokkan nama penanda tangan dengan label kunci.",
     "Nama pada metadata yang sudah diverifikasi harus persis sama dengan label kunci publik di keyring."),
]


def safe(value):
    return escape(str(value))


def tab_label(index, result):
    # Streamlit membaca judul tab sebagai Markdown. Nama dari unggahan belum tentu sah.
    name = re.sub(r"[^\w ().'-]", " ", str(result.signer)[:60])
    return f"{index} · {'VALID' if result.valid else 'INVALID'} · {name}"


def render_steps(result=None):
    steps = result.steps if result else {}
    failed = next(reversed(steps), None) if result and not result.valid else None
    ed = steps.get("algorithm", {}).get("Di keyring") == ALG_ED25519
    rows = []
    for i, (key, title, summary, explanation) in enumerate(STAGES, 1):
        if key == "format" and ed:
            explanation = "Setelah Base64 dibuka, tanda tangan harus terdiri dari dua komponen 32 byte, R dan S."
        if key == "verify" and ed:
            title = "Verifikasi Ed25519"
            explanation = "Ed25519 memeriksa tanda tangan R ‖ S atas JSON kanonik menggunakan kunci publik yang terdaftar."
        elif key == "verify" and "algorithm" in steps:
            title = "Verifikasi ECDSA"
        if not result:
            state, status = "idle", "Menunggu"
        elif key == failed:
            state, status = "fail", "Gagal"
        elif key in steps:
            state, status = "pass", "Lolos"
            summary = {
                "hash": "SHA-256 dan ukuran dokumen cocok.",
                "key": "Fingerprint terdaftar di keyring.",
                "algorithm": "Ed25519" if ed else "ECDSA P-256 dengan SHA-256",
                "format": "Panjang R dan S sesuai." if ed else "Nilai r dalam rentang dan s memenuhi low-s.",
                "verify": "Tanda tangan Ed25519 sah." if ed else "Koordinat x modulo n sama dengan r.",
                "identity": "Nama penanda tangan sesuai dengan label kunci.",
            }[key]
        else:
            state, status = "skip", "Dilewati"

        fields = "".join(f"<dt>{safe(k)}</dt><dd>{safe(v)}</dd>" for k, v in steps.get(key, {}).items())
        if state == "fail":
            summary = safe(result.reason)
        elif state == "skip":
            explanation = "Pemeriksaan berhenti pada tahap sebelumnya. " + explanation
        opened = state == "fail" or (state == "pass" and key == "verify" and not failed)
        rows.append(f"""
            <details class="stage {state}" {'open' if opened else ''}>
              <summary><span class="num">{i:02}</span><strong>{title}</strong>
                <span class="desc">{summary}</span><span class="badge">{status}</span>
              </summary>
              <div class="data">{explanation}<dl>{fields}</dl></div>
            </details>""")
    st.html('<div class="pipeline">' + "".join(rows) + '</div>')



def details(ok, results):
    if not results:
        st.error("Dokumen tidak valid. File .sig.json tidak berisi tanda tangan.")
        return
    count = sum(r.valid for r in results)
    status = "VALID" if ok else "TIDAK VALID"
    st.html(f'<div class="verdict {"pass" if ok else "fail"}">Dokumen {status}'
            f'<span>{count}/{len(results)} tanda tangan sah</span></div>')
    st.html('<div class="flow-title"><h2>Proses kriptografi</h2><span>Buka tiap tahap untuk melihat nilai yang diperiksa.</span></div>')
    tabs = st.tabs([tab_label(i, r) for i, r in enumerate(results, 1)])
    for tab, result in zip(tabs, results):
        with tab:
            st.html(f'<div class="meta">{safe(result.signer)} · {safe(result.role)} · {safe(result.signed_at)}</div>')
            render_steps(result)
