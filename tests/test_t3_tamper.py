from ecsign.verifier import R_HASH, verify_document


def test_ubah_satu_byte(signed):
    doc = signed["doc"]
    data = bytearray(doc.read_bytes())
    data[100] ^= 1
    doc.write_bytes(data)
    ok, results = verify_document(doc)
    assert not ok
    assert all(r.reason == R_HASH for r in results)