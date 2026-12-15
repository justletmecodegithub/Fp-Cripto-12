from ecsign import keyring, keys
from ecsign.signer import sign_document
from ecsign.verifier import R_BADSIG, R_HASH, R_UNKNOWN, verify_document
from helpers import read_bundle, write_bundle


def test_trace_p256_matches_signature(signed):
    doc = signed["doc"]
    ok, results = verify_document(doc, trace=True)
    assert ok and len(results) == 2
    for result in results:
        steps = result.steps
        assert list(steps) == ["hash", "key", "algorithm", "format", "verify", "identity"]
        assert steps["verify"]["x(u₁G + u₂Q) mod n"] == steps["format"]["r (hex)"]
    assert results[0].steps["verify"] != results[1].steps["verify"]
    assert all(not r.steps for r in verify_document(doc)[1])


def test_trace_stops_at_hash(signed):
    doc = signed["doc"]
    doc.write_bytes(b"X" + doc.read_bytes()[1:])
    ok, results = verify_document(doc, trace=True)
    assert not ok
    for result in results:
        assert result.reason == R_HASH and list(result.steps) == ["hash"]
        hashes = result.steps["hash"]
        assert hashes["SHA-256 unggahan"] != hashes["SHA-256 di .sig.json"]


def test_trace_uses_selected_keyring(signed):
    ok, results = verify_document(signed["doc"], entries={}, trace=True)
    assert not ok
    assert all(r.reason == R_UNKNOWN and list(r.steps) == ["hash", "key"] for r in results)


def test_trace_metadata_failure_is_independent(signed):
    doc = signed["doc"]
    bundle = read_bundle(doc)
    bundle["signatures"][0]["role"] = "penyetuju"
    write_bundle(doc, bundle)
    ok, (alice, carol) = verify_document(doc, trace=True)
    assert not ok and alice.reason == R_BADSIG
    assert alice.steps["verify"]["x(u₁G + u₂Q) mod n"] != alice.steps["format"]["r (hex)"]
    assert "identity" not in alice.steps
    assert carol.valid and "identity" in carol.steps


def test_trace_ed25519(world):
    keys.generate("dina", "pw", keys.ALG_ED25519)
    keyring.trust(world["home"] / "dina.pub.pem", "Dina")
    sign_document(world["doc"], keys.load_private("dina", "pw"), "Dina", "pembuat")
    ok, (result,) = verify_document(world["doc"], trace=True)
    assert ok and result.steps["verify"]["Algoritma"] == "Ed25519"
    assert len(result.steps["format"]["R (hex)"]) == 64
    assert "r (hex)" not in result.steps["format"]
