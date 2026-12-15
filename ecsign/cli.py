"""CLI ecsign: keygen, trust, sign, verify, attack, toy, bench."""
import argparse
import getpass
import os
import sys

from . import keyring, keys
from .signer import sign_document
from .verifier import R_HASH, verify_document

GREEN, RED, BOLD, RESET = "\033[32m", "\033[31m", "\033[1m", "\033[0m"


def ask_password(prompt="Password: ", confirm=False) -> str:
    env = os.environ.get("ECSIGN_PASSWORD")      # untuk skrip demo
    if env:
        return env
    pw = getpass.getpass(prompt)
    if confirm and pw != getpass.getpass("Ulangi password: "):
        raise ValueError("Password tidak sama")
    return pw


def cmd_keygen(args):
    alg = keys.ALG_ED25519 if args.alg == "ed25519" else keys.ALG_P256
    fp = keys.generate(args.name, ask_password(f"Password untuk kunci {args.name}: ", True), alg)
    print(f"Kunci dibuat: {args.name}.priv.pem (terenkripsi), {args.name}.pub.pem")
    print(f"Algoritma   : {alg}")
    print(f"Fingerprint : {fp}")
    return 0


def cmd_trust(args):
    if args.list:
        entries = keyring.list_entries()
        if not entries:
            print("Keyring kosong")
        for label, alg, fp in entries:
            print(f"{label:<25} {alg:<20} {fp}")
        return 0
    if not args.pubkey or not args.label:
        raise ValueError("Pakai: ecsign trust <file.pub.pem> --as \"Nama\"")
    fp = keyring.trust(args.pubkey, args.label)
    print(f"Dipercaya: {args.label}  ({fp})")
    return 0


def cmd_sign(args):
    priv = keys.load_private(args.key, ask_password(f"Password kunci {args.key}: "))
    entry = sign_document(args.document, priv, args.label or args.key, args.role, args.sig)
    print(f"{GREEN}Tanda tangan ditambahkan{RESET} ke {args.sig or args.document + '.sig.json'}")
    print(f"  {entry['signer']} | {entry['role']} | {entry['signed_at']} | {entry['alg']}")
    return 0


def cmd_verify(args):
    from .canonical import document_info
    info = document_info(args.document)
    ok, results = verify_document(args.document, args.sig)
    print(f"Dokumen : {info['name']} ({info['size']:,} byte)".replace(",", "."))
    print(f"SHA-256 : {info['sha256'][:16]}...{info['sha256'][-8:]}")
    print("-" * 70)
    if results and all(r.reason == R_HASH for r in results):
        print(f"{RED}{R_HASH}{RESET}")
    for r in results:
        tag = f"{GREEN}[VALID]  {RESET}" if r.valid else f"{RED}[INVALID]{RESET}"
        print(f"{tag} {r.signer:<20} | {r.role:<9} | {r.signed_at}")
        if not r.valid and r.reason != R_HASH:
            print(f"          alasan: {r.reason}")
    print("-" * 70)
    n_ok = sum(r.valid for r in results)
    if ok:
        print(f"{BOLD}{GREEN}HASIL: DOKUMEN VALID ({n_ok}/{len(results)} tanda tangan sah){RESET}")
    else:
        print(f"{BOLD}{RED}HASIL: DOKUMEN TIDAK VALID ({n_ok}/{len(results)} tanda tangan sah){RESET}")
    return 0 if ok else 1


def cmd_attack(args):
    from .attacks.nonce_reuse import run_demo
    return 0 if run_demo(args.workdir, pause=args.pause) else 1


def cmd_toy(args):
    from .toy_curve import demo
    demo()
    return 0


def cmd_bench(args):
    from .bench import run, save_csv
    rows = run(args.iterations)
    save_csv(rows)
    head = f"{'Algoritma':<12} {'keygen ms':>10} {'sign ms':>9} {'verify ms':>10} {'pubkey B':>9} {'sig B':>6}"
    print(head)
    print("-" * len(head))
    for r in rows:
        print(f"{r['algoritma']:<12} {r['keygen_ms']:>10} {r['sign_ms']:>9} {r['verify_ms']:>10} "
              f"{r['pubkey_der_byte']:>9} {r['signature_byte']:>6}")
    print("\nDisimpan ke bench/results.csv")
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="ecsign", description="SecureECC Document Signer")
    sub = p.add_subparsers(dest="cmd", required=True)

    k = sub.add_parser("keygen", help="buat pasangan kunci")
    k.add_argument("--name", required=True)
    k.add_argument("--alg", choices=["p256", "ed25519"], default="p256")
    k.set_defaults(func=cmd_keygen)

    t = sub.add_parser("trust", help="tambahkan kunci publik ke keyring")
    t.add_argument("pubkey", nargs="?")
    t.add_argument("--as", dest="label")
    t.add_argument("--list", action="store_true")
    t.set_defaults(func=cmd_trust)

    s = sub.add_parser("sign", help="tanda tangani dokumen")
    s.add_argument("document")
    s.add_argument("--key", required=True)
    s.add_argument("--role", required=True, choices=["pembuat", "penyetuju"])
    s.add_argument("--as", dest="label", help="nama penanda tangan (default: nama kunci)")
    s.add_argument("--sig", help="path file .sig.json (default: <dokumen>.sig.json)")
    s.set_defaults(func=cmd_sign)

    v = sub.add_parser("verify", help="verifikasi dokumen")
    v.add_argument("document")
    v.add_argument("--sig")
    v.set_defaults(func=cmd_verify)

    a = sub.add_parser("attack", help="demo serangan")
    a.add_argument("kind", choices=["nonce-reuse"])
    a.add_argument("--workdir", default="attack_demo")
    a.add_argument("--pause", action="store_true", help="jeda tiap langkah (untuk rekaman)")
    a.set_defaults(func=cmd_attack)

    sub.add_parser("toy", help="demo kurva mainan mod 17").set_defaults(func=cmd_toy)

    b = sub.add_parser("bench", help="benchmark P-256 / Ed25519 / RSA-3072")
    b.add_argument("--iterations", type=int, default=100)
    b.set_defaults(func=cmd_bench)
    return p


def main(argv=None):
    if os.name == "nt":
        os.system("")              # aktifkan warna ANSI di terminal Windows lama
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, FileNotFoundError) as e:
        print(f"{RED}Error:{RESET} {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())