"""F3, F5: menandatangani dokumen (bisa lebih dari satu penanda tangan)."""
import base64
import json
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (decode_dss_signature,
                                                             encode_dss_signature)

from . import keys
from .canonical import canonical_message, document_info
from .params import P256_N


def low_s(der: bytes) -> bytes:
    """Normalisasi s ke separuh bawah (s <= n/2) untuk mencegah malleability."""
    r, s = decode_dss_signature(der)
    if s > P256_N // 2:
        s = P256_N - s
    return encode_dss_signature(r, s)


def raw_sign(priv, message: bytes) -> bytes:
    if isinstance(priv, ec.EllipticCurvePrivateKey):
        # deterministic_signing=True -> nonce k dari RFC 6979 (butuh cryptography >= 43)
        der = priv.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        return low_s(der)
    return priv.sign(message)  # Ed25519: nonce deterministik sejak desain


def default_sig_path(doc_path) -> Path:
    return Path(f"{doc_path}.sig.json")


def sign_document(doc_path, priv, signer_label: str, role: str,
                  sig_path=None, raw_signer=None) -> dict:
    """raw_signer(message) -> bytes hanya dipakai modul serangan (ECDSA cacat)."""
    sig_path = Path(sig_path) if sig_path else default_sig_path(doc_path)
    doc = document_info(doc_path)

    if sig_path.exists():
        bundle = json.loads(sig_path.read_text(encoding="utf-8"))
        if bundle["document"] != doc:
            raise ValueError("Dokumen sudah berubah sejak tanda tangan sebelumnya")
    else:
        bundle = {"version": 1, "document": doc, "signatures": []}

    pub = priv.public_key()
    fp = keys.fingerprint(pub)
    for e in bundle["signatures"]:
        if e["key_fingerprint"] == fp and e["role"] == role:
            raise ValueError("Kunci ini sudah menandatangani dokumen dengan peran yang sama")

    entry = {
        "signer": signer_label,
        "role": role,
        "alg": keys.alg_of(pub),
        "key_fingerprint": fp,
        "signed_at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    message = canonical_message(doc, entry)
    sig = raw_signer(message) if raw_signer else raw_sign(priv, message)
    entry["signature"] = base64.b64encode(sig).decode()

    bundle["signatures"].append(entry)
    sig_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
    return entry