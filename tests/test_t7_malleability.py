import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (decode_dss_signature,
                                                             encode_dss_signature)

from ecsign.canonical import canonical_message
from ecsign.params import P256_N
from ecsign.verifier import R_LOWS, verify_document
from helpers import read_bundle, write_bundle


def test_s_diganti_n_minus_s(signed):
    bundle = read_bundle(signed["doc"])
    e = bundle["signatures"][0]
    r, s = decode_dss_signature(base64.b64decode(e["signature"]))
    assert s <= P256_N // 2                         # signer sudah menormalkan low-s
    forged = encode_dss_signature(r, P256_N - s)

    # Library SENDIRI masih menerima (r, n-s): cek low-s di verifier memang diperlukan
    signed["alice"].public_key().verify(
        forged, canonical_message(bundle["document"], e), ec.ECDSA(hashes.SHA256()))

    e["signature"] = base64.b64encode(forged).decode()
    write_bundle(signed["doc"], bundle)
    ok, results = verify_document(signed["doc"])
    assert not ok and results[0].reason == R_LOWS