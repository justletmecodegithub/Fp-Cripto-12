import json

import pytest

from ecsign import keyring, keys
from gui import process


def test_demo_no_side_effects(world):
    snapshot = {p: p.read_bytes() for p in world["home"].iterdir()}
    stages = process.full_demo()
    assert snapshot == {p: p.read_bytes() for p in world["home"].iterdir()}
    results = [s["lines"][0][1] for s in stages if s["title"] == "Hasil verifikasi"]
    assert results == ["VALID  ·  2/2 tanda tangan sah", "TIDAK VALID  ·  0/2 tanda tangan sah"]
    assert stages[-1]["lines"][0][0] == "ok"
    assert "RSA-3072" in [s["title"] for s in stages]


def test_gui_sign_twice_and_verify(world):
    data = b"Surat latihan"
    doc = "Latihan.pdf"
    first, logs = process.sign_bytes(doc, data, None, world["alice"], "Alice (Kaprodi)", "pembuat")
    assert json.loads(first)["document"]["name"] == doc
    assert "PRIVATE KEY" not in json.dumps(logs)
    priv = keys.create_private(keys.ALG_ED25519)
    keyring.trust_public(priv.public_key(), "Dina")
    second, logs = process.sign_bytes(doc, data, first, priv, "Dina", "penyetuju")
    assert json.loads(second)["signatures"][0] == json.loads(first)["signatures"][0]
    assert "Ed25519" in logs[-1]["title"]
    ok, results = process.verify_bytes(data, second, keyring.load())
    assert ok and [r.signer for r in results] == ["Alice (Kaprodi)", "Dina"]
    ok, results = process.verify_bytes(data + b"?", second, keyring.load())
    assert not ok
    stages = process.verification_steps(results)
    assert len(stages) == 3 and stages[-1]["lines"][0][0] == "bad"


def test_gui_no_overwrite(world):
    with pytest.raises(ValueError, match="sudah digunakan"):
        keys.generate("alice", "demo", exclusive=True)
    assert keys.load_private("alice", "pw").public_key() == world["alice"].public_key()


def test_gui_protect_paths(world):
    with pytest.raises(ValueError, match="Nama dokumen"):
        process.sign_bytes("../surat.txt", b"", None, world["alice"], "Alice", "pembuat")


def test_nonce_demo_has_both_comparisons():
    stages = process.nonce_steps()
    assert "mod 17" in stages[0]["title"]
    assert any(style == "bad" and "Surat palsu" in line for style, line in stages[-3]["lines"])
    assert "RFC 6979" in stages[-2]["title"]
    assert "Ed25519" in stages[-1]["title"]
    assert all(s["lines"][-1][0] == "ok" for s in stages[-2:])
