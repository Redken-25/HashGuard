from __future__ import annotations

import logging
import mimetypes
import math
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


CHUNK_SIZE = 1024 * 1024
LOG_DIR = Path("logs")
LOG_FILE = LOG_DIR / "errors.log"


def setup_logging() -> None:
    LOG_DIR.mkdir(exist_ok=True)
    logging.basicConfig(
        filename=LOG_FILE,
        level=logging.ERROR,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )


def log_error(message: str, exc: Exception | None = None) -> None:
    if exc is None:
        logging.error(message)
    else:
        logging.error("%s: %s", message, exc, exc_info=True)


def format_size(size: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(size)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.2f} {unit}"
        value /= 1024
    return f"{size} B"


@dataclass(frozen=True)
class FileDetails:
    path: Path
    name: str
    size: int
    readable_size: str
    file_type: str
    extension: str
    modified_at: datetime
    readable_modified_at: str


def get_file_details(path_text: str) -> FileDetails:
    path = Path(path_text).expanduser().resolve()
    if not path.exists():
        raise FileNotFoundError("err_file_missing")
    if not path.is_file():
        raise ValueError("err_not_file")

    file_type = mimetypes.guess_type(path.name)[0] or "unknown_file_type"
    stat = path.stat()
    size = stat.st_size
    modified_at = datetime.fromtimestamp(stat.st_mtime)
    return FileDetails(
        path=path,
        name=path.name,
        size=size,
        readable_size=format_size(size),
        file_type=file_type,
        extension=path.suffix.lower() or "no_extension",
        modified_at=modified_at,
        readable_modified_at=modified_at.strftime("%Y-%m-%d %H:%M:%S"),
    )


def default_encrypted_path(path: Path) -> Path:
    return path.with_name(f"{path.name}.enc")


def default_decrypted_path(path: Path) -> Path:
    if path.suffix in {".enc", ".shg"}:
        return path.with_name(path.stem)
    return path.with_name(f"{path.name}.decrypted")


def calculate_entropy(path: Path, progress_callback=None) -> float:
    counts = [0] * 256
    total = path.stat().st_size
    processed = 0
    if total == 0:
        return 0.0

    with path.open("rb") as source:
        while True:
            chunk = source.read(CHUNK_SIZE)
            if not chunk:
                break
            processed += len(chunk)
            for byte in chunk:
                counts[byte] += 1
            if progress_callback:
                progress_callback(int(processed * 100 / total))

    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    if progress_callback:
        progress_callback(100)
    return entropy
