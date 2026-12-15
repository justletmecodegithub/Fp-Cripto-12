from ecsign import keys
from ecsign.signer import sign_document
from ecsign.verifier import R_BADSIG, R_UNKNOWN, verify_document
from helpers import read_bundle, write_bundle


def test_eve_pakai_kunci_sendiri_mengaku_alice(world):
    sign_document(world["doc"], world["eve"], "Alice (Kaprodi)", "pembuat")
    ok, results = verify_document(world["doc"])
    assert not ok and results[0].reason == R_UNKNOWN


def test_eve_memalsukan_fingerprint_alice(world):
    sign_document(world["doc"], world["eve"], "Alice (Kaprodi)", "pembuat")
    bundle = read_bundle(world["doc"])
    bundle["signatures"][0]["key_fingerprint"] = keys.fingerprint(world["alice"].public_key())
    write_bundle(world["doc"], bundle)
    ok, results = verify_document(world["doc"])
    assert not ok and results[0].reason == R_BADSIG