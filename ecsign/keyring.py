"""F2: keyring.json berisi kunci publik tepercaya, dikunci dengan fingerprint."""
import json
from pathlib import Path

from . import keys
from .config import home


def _path():
    return home() / "keyring.json"


def load(folder=None) -> dict:
    p = _path() if folder is None else Path(folder) / "keyring.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def save(data: dict) -> None:
    _path().write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def trust(pub_path, label: str) -> str:
    return trust_public(keys.load_public(pub_path), label)


def trust_public(pub, label: str) -> str:
    data = load()
    fp = register(data, pub, label)
    save(data)
    return fp


def register(data: dict, pub, label: str) -> str:
    """Tambahkan kunci ke keyring yang diberikan, termasuk keyring demo di memori."""
    fp = keys.fingerprint(pub)
    if fp in data and data[fp]["label"] != label:
        raise ValueError(f"Kunci ini sudah dipercaya sebagai '{data[fp]['label']}'")
    for other_fp, entry in data.items():
        if entry["label"] == label and other_fp != fp:
            raise ValueError(f"Label '{label}' sudah dipakai kunci lain")
    data[fp] = {"label": label, "alg": keys.alg_of(pub),
                "pubkey_pem": keys.public_pem(pub).decode()}
    return fp


def lookup(fp: str, entries=None):
    """Kembalikan (kunci_publik, label, alg) atau None."""
    entry = (load() if entries is None else entries).get(fp)
    if entry is None:
        return None
    return keys.load_public_pem(entry["pubkey_pem"]), entry["label"], entry["alg"]


def list_entries(entries=None) -> list[tuple[str, str, str]]:
    data = load() if entries is None else entries
    return [(e["label"], e["alg"], fp) for fp, e in data.items()]
