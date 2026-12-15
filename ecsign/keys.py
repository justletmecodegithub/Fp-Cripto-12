"""F1: membuat, menyimpan, memuat kunci; fingerprint."""
import base64
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .config import home

ALG_P256 = "ECDSA-P256-SHA256"
ALG_ED25519 = "Ed25519"


def generate(name: str, password: str, alg: str = ALG_P256) -> str:
    if alg == ALG_P256:
        priv = ec.generate_private_key(ec.SECP256R1())
    elif alg == ALG_ED25519:
        priv = ed25519.Ed25519PrivateKey.generate()
    else:
        raise ValueError(f"Algoritma tidak dikenal: {alg}")

    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode()),
    )
    pub_pem = public_pem(priv.public_key())
    (home() / f"{name}.priv.pem").write_bytes(priv_pem)
    (home() / f"{name}.pub.pem").write_bytes(pub_pem)
    return fingerprint(priv.public_key())


def public_pem(pub) -> bytes:
    return pub.public_bytes(serialization.Encoding.PEM,
                            serialization.PublicFormat.SubjectPublicKeyInfo)


def fingerprint(pub) -> str:
    """SHA-256 dari DER SubjectPublicKeyInfo (DER tidak terpengaruh newline)."""
    der = pub.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")


def load_private(name: str, password: str):
    path = home() / f"{name}.priv.pem"
    if not path.exists():
        raise FileNotFoundError(f"Kunci privat '{name}' tidak ada di {home()}")
    try:
        return serialization.load_pem_private_key(path.read_bytes(), password=password.encode())
    except ValueError:
        raise ValueError("Password kunci privat salah") from None


def load_public(path):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_public_pem(pem: str):
    return serialization.load_pem_public_key(pem.encode())


def alg_of(key) -> str:
    if isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)):
        return ALG_P256
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return ALG_ED25519
    raise ValueError("Jenis kunci tidak didukung")