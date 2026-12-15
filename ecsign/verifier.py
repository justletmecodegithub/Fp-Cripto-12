"""F4: verifikasi semua tanda tangan pada dokumen."""
import base64
import json
from dataclasses import dataclass, field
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
    steps: dict[str, dict[str, str]] = field(default_factory=dict)


def _p256_details(pub, message: bytes, r: int, s: int) -> dict[str, str]:
    """Ilustrasi dengan data publik. Keputusan tetap berasal dari pub.verify."""
    from .attacks.ecdsa_manual import G, hash_to_z, point_add, scalar_mult

    z = hash_to_z(message)
    w = pow(s, -1, P256_N)
    u1, u2 = z * w % P256_N, r * w % P256_N
    q = pub.public_numbers()
    point = point_add(scalar_mult(u1, G), scalar_mult(u2, (q.x, q.y)))
    return {
        "z = SHA-256(JSON kanonik)": f"{z:064x}",
        "w = s⁻¹ mod n": f"{w:064x}",
        "u₁ = z · w mod n": f"{u1:064x}",
        "u₂ = r · w mod n": f"{u2:064x}",
        "x(u₁G + u₂Q) mod n": f"{point[0] % P256_N:064x}" if point else "Titik di tak hingga",
        "r dari tanda tangan": f"{r:064x}",
    }


def _check(stored_doc: dict, current_doc: dict, e: dict, *, steps=None, entries=None) -> str | None:
    """Kembalikan alasan INVALID pertama, atau None jika valid."""
    # 1. Integritas isi dokumen
    if steps is not None:
        steps["hash"] = {
            "SHA-256 unggahan": current_doc["sha256"],
            "SHA-256 di .sig.json": stored_doc["sha256"],
            "Ukuran unggahan / tercatat": f'{current_doc["size"]} / {stored_doc["size"]} byte',
        }
    if current_doc["sha256"] != stored_doc["sha256"] or current_doc["size"] != stored_doc["size"]:
        return R_HASH
    # 2. Kunci harus ada di keyring verifikator
    found = keyring.lookup(e["key_fingerprint"], entries)
    if steps is not None:
        steps["key"] = {"Fingerprint": e["key_fingerprint"],
                        "Label keyring": found[1] if found else "Tidak terdaftar"}
    if found is None:
        return R_UNKNOWN
    pub, label, alg = found
    # 3. Algoritma konsisten
    if steps is not None:
        steps["algorithm"] = {"Di .sig.json": e.get("alg", "Tidak ada"), "Di keyring": alg}
    if e.get("alg") != alg:
        return R_ALG
    # 4. Format dan parameter tanda tangan
    if steps is not None:
        steps["format"] = {"Format": "Base64 → DER (r, s)" if alg == ALG_P256 else "Base64 → R ‖ S"}
    try:
        sig = base64.b64decode(e["signature"], validate=True)
    except (ValueError, TypeError, KeyError):
        return R_FORMAT
    message = canonical_message(stored_doc, e)
    if steps is not None:
        steps["format"]["Panjang"] = f"{len(sig)} byte"
    try:
        if alg == ALG_P256:
            r, s = decode_dss_signature(sig)
            if steps is not None:
                steps["format"].update({"r (hex)": f"{r:064x}", "s (hex)": f"{s:064x}",
                                        "Batas low-s (n // 2)": f"{P256_N // 2:064x}"})
            if not (1 <= r < P256_N):
                return R_FORMAT
            if not (1 <= s <= P256_N // 2):
                return R_LOWS
            if steps is not None:
                steps["verify"] = _p256_details(pub, message, r, s)
            pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
        else:
            if len(sig) != 64:
                return R_FORMAT
            if steps is not None:
                steps["format"].update({"R (hex)": sig[:32].hex(), "S (hex)": sig[32:].hex()})
                steps["verify"] = {"Algoritma": alg, "Pesan kanonik": f"{len(message)} byte"}
            pub.verify(sig, message)
    except InvalidSignature:
        return R_BADSIG
    except ValueError:
        return R_FORMAT
    # 6. Nama yang diklaim harus sama dengan label tepercaya
    if steps is not None:
        steps["identity"] = {"Nama di .sig.json": e.get("signer", "?"), "Label keyring": label}
    if e.get("signer") != label:
        return R_NAME
    return None


def verify_document(doc_path, sig_path=None, *, trace=False, entries=None) -> tuple[bool, list[Result]]:
    sig_path = Path(sig_path) if sig_path else default_sig_path(doc_path)
    bundle = json.loads(Path(sig_path).read_text(encoding="utf-8"))
    current = document_info(doc_path)
    results = []
    for e in bundle.get("signatures", []):
        steps = {}
        reason = _check(bundle["document"], current, e, steps=steps if trace else None,
                        entries=entries)
        results.append(Result(e.get("signer", "?"), e.get("role", "?"), e.get("signed_at", "?"),
                               reason is None, reason or "OK", steps))
    all_ok = bool(results) and all(r.valid for r in results)
    return all_ok, results
