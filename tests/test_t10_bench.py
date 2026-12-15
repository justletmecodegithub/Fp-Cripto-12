from ecsign.bench import run


def test_benchmark_menghasilkan_tabel():
    rows = run(iterations=3, rsa_keygen_iterations=1)
    assert [r["algoritma"] for r in rows] == ["ECDSA P-256", "Ed25519", "RSA-3072"]
    sizes = {r["algoritma"]: r["signature_byte"] for r in rows}
    assert sizes["Ed25519"] == 64 and sizes["RSA-3072"] == 384