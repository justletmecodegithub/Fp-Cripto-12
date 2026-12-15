from ecsign.attacks.ecdsa_manual import G, scalar_mult
from ecsign.attacks.nonce_reuse import (alice_faulty_sign, eve_forge, load_rsz,
                                        recover_private_key)
from ecsign.verifier import verify_document


def test_pemulihan_kunci_dan_pemalsuan(world):
    a, b, fake = (world["tmp"] / n for n in ("surat_A.pdf", "surat_B.pdf", "surat_palsu.pdf"))
    a.write_bytes(b"Surat A"); b.write_bytes(b"Surat B"); fake.write_bytes(b"Surat PALSU")

    alice = world["alice"]
    alice_faulty_sign(a, alice, "Alice (Kaprodi)", fixed_k=0xC0FFEE)
    alice_faulty_sign(b, alice, "Alice (Kaprodi)", fixed_k=0xC0FFEE)

    r1, s1, z1, _ = load_rsz(f"{a}.sig.json")
    r2, s2, z2, _ = load_rsz(f"{b}.sig.json")
    assert r1 == r2

    pn = alice.public_key().public_numbers()
    d, k = recover_private_key(r1, s1, z1, s2, z2, (pn.x, pn.y))
    assert d == alice.private_numbers().private_value
    assert scalar_mult(d, G) == (pn.x, pn.y)

    eve_forge(d, fake, "Alice (Kaprodi)")
    ok, results = verify_document(fake)
    assert ok and results[0].signer == "Alice (Kaprodi)"