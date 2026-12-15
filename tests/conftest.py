import pytest

from ecsign import keyring, keys


@pytest.fixture
def world(tmp_path, monkeypatch):
    """Alice, Carol, Eve punya kunci; keyring (milik Bob) hanya berisi Alice & Carol."""
    home = tmp_path / "home"
    monkeypatch.setenv("ECSIGN_HOME", str(home))
    for name in ("alice", "carol", "eve"):
        keys.generate(name, "pw")
    keyring.trust(home / "alice.pub.pem", "Alice (Kaprodi)")
    keyring.trust(home / "carol.pub.pem", "Carol (Dekan)")
    doc = tmp_path / "surat.pdf"
    doc.write_bytes(b"%PDF-1.4 Surat keterangan mahasiswa aktif. " * 200)
    return {
        "tmp": tmp_path, "home": home, "doc": doc,
        "alice": keys.load_private("alice", "pw"),
        "carol": keys.load_private("carol", "pw"),
        "eve": keys.load_private("eve", "pw"),
    }


@pytest.fixture
def signed(world):
    """Dokumen yang sudah ditandatangani Alice (pembuat) dan Carol (penyetuju)."""
    from ecsign.signer import sign_document
    sign_document(world["doc"], world["alice"], "Alice (Kaprodi)", "pembuat")
    sign_document(world["doc"], world["carol"], "Carol (Dekan)", "penyetuju")
    return world