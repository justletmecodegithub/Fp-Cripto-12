"""F6: serangan nonce reuse -> pulihkan kunci privat -> palsukan dokumen."""
import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .. import keyring, keys
from ..canonical import canonical_message
from ..signer import sign_document
from ..verifier import verify_document
from .ecdsa_manual import G, hash_to_z, n, scalar_mult, sign_with_k_der


def short(x: int) -> str:
    h = f"{x:064x}"
    return f"0x{h[:10]}...{h[-6:]}"


# ---------- sisi Alice (implementasi cacat) ----------
def alice_faulty_sign(doc_path, priv, label, fixed_k: int):
    d = priv.private_numbers().private_value
    return sign_document(doc_path, priv, label, "pembuat",
                         raw_signer=lambda msg: sign_with_k_der(d, msg, fixed_k))


# ---------- sisi Eve (hanya membaca file publik) ----------
def load_rsz(sig_path):
    bundle = json.loads(Path(sig_path).read_text(encoding="utf-8"))
    e = bundle["signatures"][0]
    r, s = decode_dss_signature(base64.b64decode(e["signature"]))
    z = hash_to_z(canonical_message(bundle["document"], e))   # pesan kanonik itu publik
    return r, s, z, e["key_fingerprint"]


def recover_private_key(r, s1, z1, s2, z2, Q):
    """k = (z1 - z2)/(s1 - s2),  d = (s1 k - z1)/r  (mod n).
    Karena low-s, s bisa sudah dinegasikan (setara nonce -k): coba 4 kombinasi tanda."""
    for sa in (s1, n - s1):
        for sb in (s2, n - s2):
            if sa == sb:
                continue
            k = (z1 - z2) * pow(sa - sb, -1, n) % n
            d = (sa * k - z1) * pow(r, -1, n) % n
            if scalar_mult(d, G) == Q:
                return d, k
    return None


def eve_forge(d: int, fake_doc, label: str):
    stolen = ec.derive_private_key(d, ec.SECP256R1())
    return sign_document(fake_doc, stolen, label, "pembuat")   # signer NORMAL


# ---------- orkestrasi demo ----------
def _write_sample(path: Path, text: str):
    if not path.exists():
        path.write_text(text, encoding="utf-8")


def run_demo(workdir="attack_demo", pause=False, out=print):
    wait = (lambda: input("   [Enter] ")) if pause else (lambda: None)
    work = Path(workdir)
    work.mkdir(exist_ok=True)
    os.environ["ECSIGN_HOME"] = str(work / "home")
    (work / "home" / "keyring.json").unlink(missing_ok=True)   # demo selalu mulai bersih
    label = "Alice (Kaprodi)"

    # Persiapan: kunci Alice, Bob mempercayai kunci publiknya
    keys.generate("alice", "pw")
    alice = keys.load_private("alice", "pw")
    keyring.trust(work / "home" / "alice.pub.pem", label)
    pn = alice.public_key().public_numbers()
    Q = (pn.x, pn.y)

    docs = {}
    for name, text in [("surat_A.txt", "Surat A: Budi mahasiswa aktif semester 7."),
                       ("surat_B.txt", "Surat B: Citra lulus mata kuliah Kriptografi."),
                       ("surat_palsu.txt", "Surat: Eve dinyatakan LULUS cum laude.")]:
        docs[name] = work / name
        for f in (docs[name], Path(f"{docs[name]}.sig.json")):
            if f.exists():
                f.unlink()
        _write_sample(docs[name], text)

    out("[1] Alice memakai ECDSA CACAT (k tetap) untuk dua dokumen")
    fixed_k = int.from_bytes(os.urandom(32), "big") % n
    alice_faulty_sign(docs["surat_A.txt"], alice, label, fixed_k)
    alice_faulty_sign(docs["surat_B.txt"], alice, label, fixed_k)
    wait()

    out("[2] Eve hanya membaca dua file .sig.json publik")
    r1, s1, z1, fp = load_rsz(f"{docs['surat_A.txt']}.sig.json")
    r2, s2, z2, _ = load_rsz(f"{docs['surat_B.txt']}.sig.json")
    out(f"    r1 = {short(r1)}   s1 = {short(s1)}")
    out(f"    r2 = {short(r2)}   s2 = {short(s2)}")
    out("    -> r SAMA: nonce dipakai ulang!" if r1 == r2 else "    -> r berbeda")
    wait()

    out("[3] Eve menghitung k dan d")
    pub, _, _ = keyring.lookup(fp)
    qn = pub.public_numbers()
    found = recover_private_key(r1, s1, z1, s2, z2, (qn.x, qn.y))
    if not found:
        out("    Gagal memulihkan d")
        return False
    d, k = found
    out(f"    k = (z1 - z2)/(s1 - s2) mod n = {short(k)}")
    out(f"    d = (s1*k - z1)/r mod n      = {short(d)}")
    wait()

    out("[4] Pembuktian: d*G dibandingkan kunci publik Alice di keyring")
    dG = scalar_mult(d, G)
    out(f"    d*G     = ({short(dG[0])}, {short(dG[1])})")
    out(f"    Q_Alice = ({short(Q[0])}, {short(Q[1])})")
    out("    -> COCOK: kunci privat Alice berhasil dicuri" if dG == Q else "    -> tidak cocok")
    wait()

    out("[5] Eve menandatangani surat_palsu.txt atas nama Alice")
    eve_forge(d, docs["surat_palsu.txt"], label)
    ok, results = verify_document(docs["surat_palsu.txt"])
    for res in results:
        out(f"    verify -> [{'VALID' if res.valid else 'INVALID'}] {res.signer} ({res.reason})")
    wait()

    out("[6] Pencegahan: ulangi dengan ECDSA RFC 6979 dan Ed25519")
    for f in ("surat_A.txt", "surat_B.txt"):
        Path(f"{docs[f]}.sig.json").unlink()
    sign_document(docs["surat_A.txt"], alice, label, "pembuat")
    sign_document(docs["surat_B.txt"], alice, label, "pembuat")
    r1, s1, z1, _ = load_rsz(f"{docs['surat_A.txt']}.sig.json")
    r2, s2, z2, _ = load_rsz(f"{docs['surat_B.txt']}.sig.json")
    out(f"    RFC 6979: r1 = {short(r1)}, r2 = {short(r2)} -> {'SAMA' if r1 == r2 else 'BERBEDA'}")
    bad = recover_private_key(r1, s1, z1, s2, z2, Q)
    out(f"    Rumus pemulihan: {'BERHASIL (!)' if bad else 'gagal, d tidak bisa dipulihkan'}")
    ed = ed25519.Ed25519PrivateKey.generate()
    R1 = ed.sign(Path(docs["surat_A.txt"]).read_bytes())[:32]
    R2 = ed.sign(Path(docs["surat_B.txt"]).read_bytes())[:32]
    out(f"    Ed25519: R1 = {R1.hex()[:16]}..., R2 = {R2.hex()[:16]}... -> "
        f"{'SAMA' if R1 == R2 else 'BERBEDA'}")
    return dG == Q and ok and bad is None