import pytest

from ecsign.verifier import R_BADSIG, verify_document
from helpers import read_bundle, write_bundle


@pytest.mark.parametrize("field,value", [
    ("signer", "Carol (Dekan)"),
    ("signed_at", "2025-01-01T08:00:00+07:00"),
    ("role", "penyetuju"),
])
def test_ubah_metadata(signed, field, value):
    bundle = read_bundle(signed["doc"])
    bundle["signatures"][0][field] = value
    write_bundle(signed["doc"], bundle)
    ok, results = verify_document(signed["doc"])
    assert not ok
    assert results[0].reason == R_BADSIG
    assert results[1].valid                         # tanda tangan Carol tidak terpengaruh