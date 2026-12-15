import os

import pytest

from ecsign import keys
from ecsign.signer import sign_document
from ecsign.verifier import verify_document


@pytest.mark.parametrize("size", [1024, 1024 * 1024, 50 * 1024 * 1024],
                         ids=["1KB", "1MB", "50MB"])
def test_dokumen_asli_valid(world, size):
    doc = world["tmp"] / f"file_{size}.bin"
    doc.write_bytes(os.urandom(size))
    sign_document(doc, world["alice"], "Alice (Kaprodi)", "pembuat")
    sign_document(doc, world["carol"], "Carol (Dekan)", "penyetuju")
    ok, results = verify_document(doc)
    assert ok and len(results) == 2 and all(r.valid for r in results)


def test_ed25519_valid(world):
    from ecsign import keyring
    keys.generate("dina", "pw", keys.ALG_ED25519)
    keyring.trust(world["home"] / "dina.pub.pem", "Dina (Sekprodi)")
    sign_document(world["doc"], keys.load_private("dina", "pw"), "Dina (Sekprodi)", "pembuat")
    ok, _ = verify_document(world["doc"])
    assert ok