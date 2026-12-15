"""Streamlit lokal untuk menjalankan operasi SecureECC beserta demonstrasinya."""
import csv
import io
import re
from html import escape
from pathlib import Path

import streamlit as st
from cryptography.exceptions import UnsupportedAlgorithm

from ecsign import keyring, keys
from ecsign.config import home
from gui import process, verification
from gui.screen import show


def generate():
    st.caption("Kunci privat disimpan terenkripsi di folder lokal. Gunakan kata sandi latihan saat merekam.")
    with st.form("generate", clear_on_submit=True):
        left, right = st.columns(2)
        name = left.text_input("Nama kunci", placeholder="alice", max_chars=48).strip()
        alg = right.selectbox("Algoritma", [keys.ALG_P256, keys.ALG_ED25519])
        left, right = st.columns(2)
        password = left.text_input("Kata sandi", type="password")
        repeat = right.text_input("Ulangi kata sandi", type="password")
        submitted = st.form_submit_button("Buat pasangan kunci", type="primary")
    if submitted:
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", name):
            raise ValueError("Gunakan huruf, angka, tanda minus atau garis bawah pada nama kunci.")
        if not password or password != repeat:
            raise ValueError("Kata sandi kosong atau tidak sama.")
        keys.generate(name, password, alg, exclusive=True)
        pub = keys.load_public(home() / f"{name}.pub.pem")
        steps = process.key_steps(pub, name, saved=True)
        steps.append(process.step("Sidik jari kunci", keys.fingerprint(pub),
                                 ("info", "Buka Registrasi kunci untuk menambahkan kunci publik ke keyring.")))
        show("Kunci baru", "keygen", steps)
        st.download_button("Unduh kunci publik", keys.public_pem(pub), f"{name}.pub.pem", on_click="ignore")


def register():
    paths = sorted(home().glob("*.pub.pem"))
    uploaded = st.radio("Sumber kunci", ["Kunci lokal", "Unggah PEM"], horizontal=True,
                        index=0 if paths else 1) == "Unggah PEM"
    if uploaded:
        file = st.file_uploader("Kunci publik (.pub.pem)", type=["pem"])
        if not file:
            return
        pub = keys.load_public_pem(file.getvalue().decode("ascii"))
    else:
        if not paths:
            st.info("Buat pasangan kunci atau pilih Unggah PEM.")
            return
        pub = keys.load_public(st.selectbox("Kunci publik", paths, format_func=lambda path: path.name))
    st.code(keys.alg_of(pub) + "   " + keys.fingerprint(pub), language=None)
    label = st.text_input("Label penanda tangan", placeholder="Alice (Kaprodi)", max_chars=80).strip()
    checked = st.checkbox("Saya sudah mencocokkan fingerprint dengan pemilik kunci.")
    if st.button("Percayai kunci", type="primary", disabled=not (checked and label)):
        keyring.trust_public(pub, label)
        show("Registrasi kunci", "trust", process.trust_steps(pub, label))
        st.success("Keyring diperbarui. Kunci ini bisa digunakan untuk verifikasi.")


def list_keys():
    entries = keyring.load()
    if not entries:
        st.info("Keyring kosong. Tambahkan kunci melalui menu Registrasi kunci.")
        return
    show("Keyring lokal", "trust --list", process.key_list_steps(entries))
    for label, alg, fp in keyring.list_entries(entries):
        with st.expander(f"{label} · {alg}"):
            st.code(fp, language=None)
            st.download_button("Unduh PEM publik", entries[fp]["pubkey_pem"], "public.pub.pem",
                               key=fp, on_click="ignore")


def choose_document(signing):
    last = st.session_state.get("last_signed")
    if last:
        mode = st.radio("Sumber dokumen", ["Hasil terakhir", "Unggah berkas"], horizontal=True,
                        key="source_sign" if signing else "source_verify")
        if mode == "Hasil terakhir":
            name, data, sig = last
            st.text(f"{name}  ·  {len(data)} byte  ·  {name}.sig.json")
            if not signing and data and st.checkbox("Uji perubahan satu byte pada salinan dokumen"):
                data = bytes([data[0] ^ 1]) + data[1:]
            return name, data, sig
    left, right = st.columns(2)
    doc = left.file_uploader("Dokumen", key=f"doc_{signing}")
    label = "Tanda tangan sebelumnya (.sig.json, opsional)" if signing else "File tanda tangan (.sig.json)"
    sig = right.file_uploader(label, type=["json"], key=f"sig_{signing}")
    return (doc.name if doc else None, doc.getvalue() if doc else None,
            sig.getvalue() if sig else None)


def sign():
    names = sorted(p.name.removesuffix(".priv.pem") for p in home().glob("*.priv.pem"))
    if not names:
        st.info("Buat kunci terlebih dahulu melalui menu Buat kunci.")
        return
    completed = st.session_state.pop("new_signature", None)
    if completed:
        st.session_state.source_sign = "Hasil terakhir"
    filename, data, previous = choose_document(True)
    left, right = st.columns(2)
    name = left.selectbox("Kunci lokal", names)
    path = home() / f"{name}.pub.pem"
    trusted = keyring.lookup(keys.fingerprint(keys.load_public(path))) if path.exists() else None
    role = right.selectbox("Peran", ["pembuat", "penyetuju"], index=int(previous is not None),
                           key="role_next" if previous is not None else "role_first")
    label = st.text_input("Nama penanda tangan", value=trusted[1] if trusted else name,
                          key=f"label_{name}", max_chars=80).strip()
    if not trusted:
        st.caption("Kunci ini belum terdaftar di keyring lokal. Verifikasi memerlukan kunci tepercaya.")
    with st.form("sign", clear_on_submit=True):
        password = st.text_input("Kata sandi kunci", type="password")
        submit = st.form_submit_button("Tanda tangani dokumen", type="primary",
                                       disabled=data is None)
    if submit:
        if not label or not password:
            raise ValueError("Isi nama penanda tangan dan kata sandi.")
        priv = keys.load_private(name, password)
        content, steps = process.sign_bytes(filename, data, previous, priv, label, role)
        st.session_state.last_signed = (filename, data, content)
        st.session_state.new_signature = steps
        st.rerun()
    if completed:
        show("Tanda tangan", "sign", completed)
        st.caption("Gunakan Hasil terakhir untuk menambah penanda tangan atau langsung buka Verifikasi.")
    if "last_signed" in st.session_state:
        name, _, content = st.session_state.last_signed
        st.download_button(f"Unduh hasil terakhir · {name}.sig.json", content, name + ".sig.json",
                           "application/json", on_click="ignore")


def verify():
    with st.expander("Keyring verifikator"):
        folder = st.text_input("Folder keyring (ECSIGN_HOME)", str(home()))
        entries = keyring.load(folder)
        for label, alg, fp in keyring.list_entries(entries):
            st.text(f"{label} · {alg} · {fp[:20]}…")
        if not entries:
            st.caption("Belum ada kunci tepercaya di folder ini.")
    _, data, sig = choose_document(False)
    if st.button("Verifikasi dokumen", type="primary", width="stretch", disabled=data is None or sig is None):
        ok, results = process.verify_bytes(data, sig, entries)
        show("Verifikasi", "verify", process.verification_steps(results))
        verification.details(ok, results)
    else:
        verification.render_steps()


def benchmark():
    count = st.select_slider("Iterasi per operasi", [3, 10, 25, 50, 100], value=10)
    if st.button("Jalankan benchmark", type="primary"):
        with st.spinner("Mengukur tiga algoritma pada pesan 1 KiB…"):
            logs, rows = process.benchmark_steps(count)
        show("Benchmark", "bench", logs)
        st.caption("Waktu rata-rata dalam milidetik. Keygen RSA dibatasi 10 iterasi. Kecepatan putar tidak memengaruhi pengukuran.")
        st.dataframe(rows, hide_index=True, width="stretch")
        chart = [{"Algoritma": r["algoritma"], "Tanda tangan": r["sign_ms"],
                  "Verifikasi": r["verify_ms"]} for r in rows]
        st.bar_chart(chart, x="Algoritma", y=["Tanda tangan", "Verifikasi"],
                     stack=False, y_label="Waktu (ms)")
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
        st.download_button("Unduh hasil CSV", buf.getvalue(), "benchmark.csv", "text/csv", on_click="ignore")


def demo():
    with st.spinner("Menyiapkan surat latihan dan mengukur kinerja lokal…"):
        stages = process.full_demo()
    show("Demo lengkap", "surat.txt   ·   Alice → Carol → Bob", stages)
    st.caption("Demo memakai kunci sementara. Pilih tahap untuk melompat ke rumus atau hasil. Tombol Ulangi memutar kembali perhitungan yang sama.")


def math_demo():
    show("Kurva mini", "toy", process.toy_steps())


def nonce_demo():
    show("Nonce reuse", "simulasi   ·   data latihan", process.nonce_steps())


PAGES = {
    "Demo lengkap": (demo, "Ikuti surat dari pembuatan kunci hingga uji perubahan satu byte, matematika ECC dan benchmark."),
    "Buat kunci": (generate, "Buat pasangan kunci ECDSA P-256 atau Ed25519 di perangkat ini."),
    "Registrasi kunci": (register, "Periksa fingerprint lalu kaitkan kunci publik dengan identitas pemiliknya."),
    "Kunci tepercaya": (list_keys, "Tinjau identitas, algoritma dan fingerprint yang tersimpan di keyring."),
    "Tanda tangan": (sign, "Tandatangani dokumen baru atau tambahkan tanda tangan ke berkas yang sama."),
    "Verifikasi": (verify, "Periksa keutuhan dokumen dan telusuri enam tahap untuk setiap tanda tangan."),
    "Matematika ECC": (math_demo, "Ikuti operasi titik, tanda tangan dan verifikasi pada kurva kecil modulo 17."),
    "Simulasi nonce": (nonce_demo, "Ikuti contoh modulo 17 dan uji P-256 terisolasi, lalu bandingkan RFC 6979 dengan Ed25519."),
    "Benchmark": (benchmark, "Bandingkan ECDSA P-256, Ed25519 dan RSA-3072 pada perangkat ini."),
}


st.set_page_config(page_title="SecureECC · Kriptografi", page_icon="🔏", layout="wide")
css = Path(__file__).with_name("verifier.css").read_text(encoding="utf-8")
st.html(f"<style>{css}</style>")
with st.sidebar:
    st.html('<div class="brand"><span class="shield">✓</span>SecureECC</div>')
    page = st.radio("Ruang kerja", list(PAGES), label_visibility="collapsed")
    st.html(f'<div class="eyebrow">FOLDER LOKAL</div><div class="folder">{escape(str(home()))}</div>')
    st.caption("Gunakan aplikasi ini di komputer lokal. Jangan bagikan kata sandi atau berkas .priv.pem.")
handler, subtitle = PAGES[page]
st.html(f'<div class="hero"><div><h1>{page}</h1><div>{subtitle}</div></div></div>')
try:
    handler()
except (KeyError, TypeError, AttributeError, UnicodeError):
    st.error("Format berkas tidak sesuai. Periksa isi keyring atau file tanda tangan.")
except (ValueError, OSError, UnsupportedAlgorithm) as exc:
    st.error(f"Operasi gagal. {exc}")
