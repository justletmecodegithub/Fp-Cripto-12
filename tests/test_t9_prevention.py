from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from ecsign.attacks.nonce_reuse import load_rsz, recover_private_key
from ecsign.signer import sign_document


def test_rfc6979_r_berbeda_serangan_gagal(world):
    a, b = world["tmp"] / "A.pdf", world["tmp"] / "B.pdf"
    a.write_bytes(b"Surat A"); b.write_bytes(b"Surat B")
    sign_document(a, world["alice"], "Alice (Kaprodi)", "pembuat")
    sign_document(b, world["alice"], "Alice (Kaprodi)", "pembuat")
    r1, s1, z1, _ = load_rsz(f"{a}.sig.json")
    r2, s2, z2, _ = load_rsz(f"{b}.sig.json")
    assert r1 != r2
    pn = world["alice"].public_key().public_numbers()
    assert recover_private_key(r1, s1, z1, s2, z2, (pn.x, pn.y)) is None


def test_rfc6979_deterministik():
    priv = ec.generate_private_key(ec.SECP256R1())
    algo = ec.ECDSA(hashes.SHA256(), deterministic_signing=True)
    assert priv.sign(b"pesan", algo) == priv.sign(b"pesan", algo)


def test_ed25519_R_berbeda():
    priv = ed25519.Ed25519PrivateKey.generate()
    assert priv.sign(b"Surat A")[:32] != priv.sign(b"Surat B")[:32]