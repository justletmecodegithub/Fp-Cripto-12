"""F7: antarmuka web verifikasi. Jalankan: streamlit run app.py"""
import os
import tempfile
from pathlib import Path

import streamlit as st

from ecsign import keyring
from ecsign.verifier import verify_document

st.set_page_config(page_title="SecureECC Verifier", page_icon="🔏")
st.title("SecureECC Document Verifier")
st.caption("Verifikasi tanda tangan ECDSA P-256 / Ed25519 terhadap keyring lokal")

home = st.sidebar.text_input("Folder keyring (ECSIGN_HOME)", os.environ.get("ECSIGN_HOME", ".ecsign"))
os.environ["ECSIGN_HOME"] = home
st.sidebar.subheader("Kunci tepercaya")
for label, alg, fp in keyring.list_entries():
    st.sidebar.markdown(f"**{label}**  \n`{alg}`  \n`{fp[:24]}…`")

doc_file = st.file_uploader("Dokumen", key="doc")
sig_file = st.file_uploader("File tanda tangan (.sig.json)", type=["json"], key="sig")

if st.button("Verifikasi", type="primary", disabled=not (doc_file and sig_file)):
    with tempfile.TemporaryDirectory() as tmp:
        doc_path = Path(tmp) / doc_file.name
        sig_path = Path(tmp) / "sig.json"
        doc_path.write_bytes(doc_file.getvalue())
        sig_path.write_bytes(sig_file.getvalue())
        try:
            ok, results = verify_document(doc_path, sig_path)
        except Exception as e:                      # JSON rusak, dsb.
            st.error(f"Gagal membaca file tanda tangan: {e}")
            st.stop()

    if ok:
        st.success(f"DOKUMEN VALID: {len(results)}/{len(results)} tanda tangan sah")
    else:
        n_ok = sum(r.valid for r in results)
        st.error(f"DOKUMEN TIDAK VALID: {n_ok}/{len(results)} tanda tangan sah")
    for r in results:
        box = st.success if r.valid else st.error
        box(f"**{r.signer}** · {r.role} · {r.signed_at}" + ("" if r.valid else f"\n\n{r.reason}"))