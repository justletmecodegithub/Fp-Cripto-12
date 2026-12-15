"""F4: verifikasi semua tanda tangan pada dokumen."""
import base64
import json
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from . import keyring
from .canonical import canonical_message, document_info
from .keys import ALG_P256
from .params import P256_N
from .signer import default_sig_path

R_HASH = "Hash dokumen tidak cocok: dokumen diubah atau bukan dokumen yang ditandatangani"
R_UNKNOWN = "Kunci tidak dikenal: fingerprint tidak ada di keyring"
R_ALG = "Algoritma tidak cocok dengan kunci di keyring"
R_FORMAT = "Format tanda tangan rusak"
R_LOWS = "Nilai s di luar rentang low-s (kemungkinan manipulasi malleability)"
R_BADSIG = "Tanda tangan tidak cocok: metadata diubah atau tanda tangan palsu"
R_NAME = "Nama penanda tangan tidak sesuai keyring"


@dataclass
class Result:
    signer: str
    role: str
    signed_at: str
    valid: bool
    reason: str


def _check(stored_doc: dict, current_doc: dict, e: dict) -> str | None:
    """Kembalikan alasan INVALID pertama, atau None jika valid."""
    # 1. Integritas isi dokumen
    if current_doc["sha256"] != stored_doc["sha256"] or current_doc["size"] != stored_doc["size"]:
        return R_HASH
    # 2. Kunci harus ada di keyring verifikator
    found = keyring.lookup(e["key_fingerprint"])
    if found is None:
        return R_UNKNOWN
    pub, label, alg = found
    # 3. Algoritma konsisten
    if e.get("alg") != alg:
        return R_ALG
    try:
        sig = base64.b64decode(e["signature"], validate=True)
    except (ValueError, KeyError):
        return R_FORMAT
    message = canonical_message(stored_doc, e)
    # 4 + 5. Bentuk dan keabsahan tanda tangan
    try:
        if alg == ALG_P256:
            r, s = decode_dss_signature(sig)
            if not (1 <= r < P256_N):
                return R_FORMAT
            if not (1 <= s <= P256_N // 2):
                return R_LOWS
            pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
        else:
            pub.verify(sig, message)
    except InvalidSignature:
        return R_BADSIG
    except ValueError:
        return R_FORMAT
    # 6. Nama yang diklaim harus sama dengan label tepercaya
    if e.get("signer") != label:
        return R_NAME
    return None


def verify_document(doc_path, sig_path=None) -> tuple[bool, list[Result]]:
    sig_path = Path(sig_path) if sig_path else default_sig_path(doc_path)
    bundle = json.loads(Path(sig_path).read_text(encoding="utf-8"))
    current = document_info(doc_path)
    results = []
    for e in bundle.get("signatures", []):
        reason = _check(bundle["document"], current, e)
        results.append(Result(e.get("signer", "?"), e.get("role", "?"), e.get("signed_at", "?"),
                               reason is None, reason or "OK"))
    all_ok = bool(results) and all(r.valid for r in results)
    return all_ok, results