from __future__ import annotations

from pathlib import Path
from typing import Callable

from PyQt6.QtCore import QThread, pyqtSignal

from .crypto import decrypt_file, encrypt_file
from .hashing import hash_file
from .passwords import hash_password, verify_password
from .exporter import export_pdf, export_txt
from .utils import calculate_entropy, get_file_details, log_error
from .virustotal import VirusTotalClient, summarize_vt_response


class HashWorker(QThread):
    progress = pyqtSignal(int)
    finished = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, path: Path, algorithms: list[str]) -> None:
        super().__init__()
        self.path = path
        self.algorithms = algorithms

    def run(self) -> None:
        try:
            results = hash_file(self.path, self.algorithms, self.progress.emit)
            self.finished.emit(results)
        except Exception as exc:
            log_error("Hashing failed", exc)
            self.failed.emit(str(exc))


class CryptoWorker(QThread):
    progress = pyqtSignal(int)
    finished = pyqtSignal(str)
    failed = pyqtSignal(str)

    def __init__(
        self,
        operation: str,
        source_path: Path,
        output_path: Path,
        password: str,
    ) -> None:
        super().__init__()
        self.operation = operation
        self.source_path = source_path
        self.output_path = output_path
        self.password = password

    def run(self) -> None:
        try:
            action: Callable[..., Path]
            action = encrypt_file if self.operation == "encrypt" else decrypt_file
            result = action(
                self.source_path,
                self.output_path,
                self.password,
                self.progress.emit,
            )
            self.finished.emit(str(result))
        except Exception as exc:
            log_error(f"{self.operation.title()} failed", exc)
            self.failed.emit(str(exc))


class PasswordWorker(QThread):
    finished = pyqtSignal(object)
    failed = pyqtSignal(str)

    def __init__(self, operation: str, password: str, password_hash: str = "") -> None:
        super().__init__()
        self.operation = operation
        self.password = password
        self.password_hash = password_hash

    def run(self) -> None:
        try:
            if self.operation == "hash":
                self.finished.emit(hash_password(self.password))
            else:
                self.finished.emit(verify_password(self.password, self.password_hash))
        except Exception as exc:
            log_error(f"Password {self.operation} failed", exc)
            self.failed.emit(str(exc))


class FileInfoWorker(QThread):
    progress = pyqtSignal(int)
    finished = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path

    def run(self) -> None:
        try:
            details = get_file_details(str(self.path))
            hashes = hash_file(self.path, ["SHA-256"], lambda value: self.progress.emit(value // 2))
            entropy = calculate_entropy(
                self.path,
                lambda value: self.progress.emit(50 + value // 2),
            )
            self.finished.emit(
                {
                    "file_name": details.name,
                    "file_size": details.readable_size,
                    "file_extension": details.extension,
                    "mime_type": details.file_type,
                    "last_modified": details.readable_modified_at,
                    "sha256": hashes["SHA-256"],
                    "entropy": f"{entropy:.4f} bits/byte",
                    "path": str(details.path),
                }
            )
        except Exception as exc:
            log_error("File info failed", exc)
            self.failed.emit(str(exc))


class VirusTotalWorker(QThread):
    progress = pyqtSignal(int)
    finished = pyqtSignal(dict)
    failed = pyqtSignal(str)

    def __init__(self, api_key: str, mode: str, value: str) -> None:
        super().__init__()
        self.api_key = api_key
        self.mode = mode
        self.value = value

    def run(self) -> None:
        try:
            client = VirusTotalClient(self.api_key)
            if self.mode == "file":
                data = client.upload_file(Path(self.value), self.progress.emit)
            else:
                self.progress.emit(25)
                data = client.file_report(self.value)
                self.progress.emit(100)
            self.finished.emit(summarize_vt_response(data))
        except Exception as exc:
            log_error("VirusTotal scan failed", exc)
            self.failed.emit(str(exc))


class ExportWorker(QThread):
    finished = pyqtSignal(str)
    failed = pyqtSignal(str)

    def __init__(self, path: Path, state: dict, format_name: str) -> None:
        super().__init__()
        self.path = path
        self.state = state
        self.format_name = format_name

    def run(self) -> None:
        try:
            result = export_pdf(self.path, self.state) if self.format_name == "pdf" else export_txt(self.path, self.state)
            self.finished.emit(str(result))
        except Exception as exc:
            log_error("Export failed", exc)
            self.failed.emit(str(exc))
