"""F1: membuat, menyimpan, memuat kunci; fingerprint."""
import base64
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from .config import home

ALG_P256 = "ECDSA-P256-SHA256"
ALG_ED25519 = "Ed25519"


def create_private(alg: str = ALG_P256):
    if alg == ALG_P256:
        return ec.generate_private_key(ec.SECP256R1())
    if alg == ALG_ED25519:
        return ed25519.Ed25519PrivateKey.generate()
    raise ValueError(f"Algoritma tidak dikenal: {alg}")


def generate(name: str, password: str, alg: str = ALG_P256, *, exclusive=False) -> str:
    priv = create_private(alg)

    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode()),
    )
    pub_pem = public_pem(priv.public_key())
    private_path = home() / f"{name}.priv.pem"
    public_path = home() / f"{name}.pub.pem"
    if exclusive and (public_path.exists() or private_path.exists()):
        raise ValueError("Nama kunci sudah digunakan. Pilih nama lain.")
    mode = "xb" if exclusive else "wb"
    with private_path.open(mode) as f:
        private_path.chmod(0o600)
        f.write(priv_pem)
    with public_path.open(mode) as f:
        f.write(pub_pem)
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
        if not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("Kurva tidak didukung. Gunakan P-256.")
        return ALG_P256
    if isinstance(key, (ed25519.Ed25519PublicKey, ed25519.Ed25519PrivateKey)):
        return ALG_ED25519
    raise ValueError("Jenis kunci tidak didukung")
