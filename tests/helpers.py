import json
from pathlib import Path


def sig_path(doc):
    return Path(f"{doc}.sig.json")


def read_bundle(doc):
    return json.loads(sig_path(doc).read_text(encoding="utf-8"))


def write_bundle(doc, bundle):
    sig_path(doc).write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")