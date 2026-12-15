"""F10: benchmark P-256, Ed25519, RSA-3072."""
import csv
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

MSG = b"x" * 1024


def _ms(fn, it):
    t = time.perf_counter()
    for _ in range(it):
        fn()
    return (time.perf_counter() - t) / it * 1000


def _der_len(pub):
    return len(pub.public_bytes(serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo))


def run(iterations=100, rsa_keygen_iterations=10):
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
    algs = {
        "ECDSA P-256": (lambda: ec.generate_private_key(ec.SECP256R1()),
                        lambda k: k.sign(MSG, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)),
                        lambda pub, s: pub.verify(s, MSG, ec.ECDSA(hashes.SHA256())), iterations),
        "Ed25519": (ed25519.Ed25519PrivateKey.generate,
                    lambda k: k.sign(MSG),
                    lambda pub, s: pub.verify(s, MSG), iterations),
        "RSA-3072": (lambda: rsa.generate_private_key(65537, 3072),
                     lambda k: k.sign(MSG, pss, hashes.SHA256()),
                     lambda pub, s: pub.verify(s, MSG, pss, hashes.SHA256()), rsa_keygen_iterations),
    }
    rows = []
    for name, (gen, sign, verify, kg_it) in algs.items():
        key = gen()
        sig = sign(key)
        pub = key.public_key()
        rows.append({
            "algoritma": name,
            "keygen_ms": round(_ms(gen, kg_it), 3),
            "sign_ms": round(_ms(lambda: sign(key), iterations), 3),
            "verify_ms": round(_ms(lambda: verify(pub, sig), iterations), 3),
            "pubkey_der_byte": _der_len(pub),
            "signature_byte": len(sig),
        })
    return rows


def save_csv(rows, path="bench/results.csv"):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)