"""F2: keyring.json berisi kunci publik tepercaya, dikunci dengan fingerprint."""
import json

from . import keys
from .config import home


def _path():
    return home() / "keyring.json"


def load() -> dict:
    p = _path()
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def save(data: dict) -> None:
    _path().write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def trust(pub_path, label: str) -> str:
    pub = keys.load_public(pub_path)
    fp = keys.fingerprint(pub)
    data = load()
    if fp in data and data[fp]["label"] != label:
        raise ValueError(f"Kunci ini sudah dipercaya sebagai '{data[fp]['label']}'")
    for other_fp, entry in data.items():
        if entry["label"] == label and other_fp != fp:
            raise ValueError(f"Label '{label}' sudah dipakai kunci lain")
    data[fp] = {"label": label, "alg": keys.alg_of(pub),
                "pubkey_pem": keys.public_pem(pub).decode()}
    save(data)
    return fp


def lookup(fp: str):
    """Kembalikan (kunci_publik, label, alg) atau None."""
    entry = load().get(fp)
    if entry is None:
        return None
    return keys.load_public_pem(entry["pubkey_pem"]), entry["label"], entry["alg"]


def list_entries() -> list[tuple[str, str, str]]:
    return [(e["label"], e["alg"], fp) for fp, e in load().items()]