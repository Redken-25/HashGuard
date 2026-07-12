from __future__ import annotations

from pathlib import Path

from .exporter import export_pdf, export_txt
from .hashing import hash_file, hash_text, normalize_hash
from .settings import load_virustotal_api_key
from .virustotal import VirusTotalClient, summarize_vt_response


class HashGuardService:
    """Callable service layer for UI, developer mode, and automation scripts."""

    def hash_file(self, path: str, algorithms: list[str] | None = None) -> dict[str, str]:
        return hash_file(Path(path), algorithms or ["SHA-256"])

    def hash_text(self, text: str, algorithms: list[str] | None = None) -> dict[str, str]:
        return hash_text(text, algorithms or ["SHA-256"])

    def verify_integrity(self, path: str, expected_hash: str, algorithm: str = "SHA-256") -> dict:
        generated = self.hash_file(path, [algorithm])[algorithm]
        return {
            "algorithm": algorithm,
            "generated": generated,
            "expected": expected_hash,
            "match": normalize_hash(generated) == normalize_hash(expected_hash),
        }

    def scan_with_virustotal(self, file_hash: str) -> dict:
        client = VirusTotalClient(load_virustotal_api_key())
        return summarize_vt_response(client.file_report(file_hash))

    def export_results(self, path: str, state: dict, format_name: str = "txt") -> str:
        target = Path(path)
        if format_name.lower() == "pdf":
            return str(export_pdf(target, state))
        return str(export_txt(target, state))
