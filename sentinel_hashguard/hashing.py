from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Callable

from .utils import CHUNK_SIZE


ALGORITHMS = {
    "MD5": "md5",
    "SHA-1": "sha1",
    "SHA-256": "sha256",
    "SHA-512": "sha512",
}


def normalize_hash(value: str) -> str:
    return "".join(value.strip().lower().split())


def hash_file(
    path: Path,
    algorithms: list[str],
    progress_callback: Callable[[int], None] | None = None,
) -> dict[str, str]:
    hashers = {name: hashlib.new(ALGORITHMS[name]) for name in algorithms}
    total_size = path.stat().st_size
    processed = 0

    with path.open("rb") as source:
        while True:
            chunk = source.read(CHUNK_SIZE)
            if not chunk:
                break
            processed += len(chunk)
            for hasher in hashers.values():
                hasher.update(chunk)
            if progress_callback and total_size:
                progress_callback(int(processed * 100 / total_size))

    if progress_callback:
        progress_callback(100)
    return {name: hasher.hexdigest() for name, hasher in hashers.items()}


def hash_text(text: str, algorithms: list[str]) -> dict[str, str]:
    data = text.encode("utf-8")
    return {
        name: hashlib.new(ALGORITHMS[name], data).hexdigest()
        for name in algorithms
    }
