"""Hash dokumen dan pesan kanonik yang ditandatangani."""
import hashlib
import json
from pathlib import Path


def hash_file(path, chunk: int = 1 << 20) -> tuple[str, int]:
    """SHA-256 file dibaca per 1 MB supaya file besar tidak dimuat sekaligus."""
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        while block := f.read(chunk):
            h.update(block)
            size += len(block)
    return h.hexdigest(), size


def document_info(path) -> dict:
    digest, size = hash_file(path)
    return {"name": Path(path).name, "size": size, "sha256": digest}


def canonical_message(document: dict, entry: dict) -> bytes:
    """JSON kanonik: objek document + semua kolom entri kecuali 'signature'.
    sort_keys + tanpa spasi -> byte yang sama di mana pun file dibuka."""
    body = {k: v for k, v in entry.items() if k != "signature"}
    body["document"] = document
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")