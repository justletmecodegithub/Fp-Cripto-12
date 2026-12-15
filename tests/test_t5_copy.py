import shutil

from ecsign.verifier import R_HASH, verify_document


def test_salin_tanda_tangan_ke_dokumen_lain(signed):
    doc_b = signed["tmp"] / "surat_lain.pdf"
    doc_b.write_bytes(b"%PDF-1.4 Surat yang berbeda sama sekali")
    shutil.copy(f"{signed['doc']}.sig.json", f"{doc_b}.sig.json")
    ok, results = verify_document(doc_b)
    assert not ok and results[0].reason == R_HASH