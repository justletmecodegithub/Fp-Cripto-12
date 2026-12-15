from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from ecsign import toy_curve as toy
from ecsign.attacks.ecdsa_manual import G, scalar_mult, sign_with_k


def test_kelipatan_G_sesuai_hitungan_tangan():
    expected = {1: (5, 1), 2: (6, 3), 3: (10, 6), 7: (0, 6), 18: (5, 16)}
    for k, pt in expected.items():
        assert toy.mul(k) == pt
    assert toy.mul(19) is None                      # 19G = O, orde n = 19


def test_ecdsa_mainan():
    r, s = toy.toy_sign(d=7, z=10, k=3)
    assert (r, s) == (10, 14)
    ok, _ = toy.toy_verify(toy.mul(7), 10, r, s)
    assert ok


def test_p256_manual_sama_dengan_library():
    priv = ec.generate_private_key(ec.SECP256R1())
    d = priv.private_numbers().private_value
    pn = priv.public_key().public_numbers()
    assert scalar_mult(d, G) == (pn.x, pn.y)
    r, s = sign_with_k(d, b"tes", 123456789)
    priv.public_key().verify(encode_dss_signature(r, s), b"tes", ec.ECDSA(hashes.SHA256()))