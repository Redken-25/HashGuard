from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import requests


BASE_URL = "https://www.virustotal.com/api/v3"
LARGE_FILE_THRESHOLD = 32 * 1024 * 1024


class VirusTotalError(Exception):
    """Raised for safe user-facing VirusTotal failures."""


class VirusTotalClient:
    def __init__(self, api_key: str) -> None:
        if not api_key:
            raise VirusTotalError("err_vt_key_required")
        self.api_key = api_key

    @property
    def headers(self) -> dict[str, str]:
        return {"x-apikey": self.api_key}

    def file_report(self, file_hash: str) -> dict[str, Any]:
        response = requests.get(
            f"{BASE_URL}/files/{file_hash.strip()}",
            headers=self.headers,
            timeout=30,
        )
        return self._handle_response(response)

    def upload_file(self, path: Path, progress_callback=None) -> dict[str, Any]:
        upload_url = f"{BASE_URL}/files"
        if path.stat().st_size > LARGE_FILE_THRESHOLD:
            upload_url_response = requests.get(
                f"{BASE_URL}/files/upload_url",
                headers=self.headers,
                timeout=30,
            )
            upload_url = self._handle_response(upload_url_response)["data"]

        with path.open("rb") as handle:
            files = {"file": (path.name, handle)}
            response = requests.post(
                upload_url,
                headers=self.headers,
                files=files,
                timeout=120,
            )
        if progress_callback:
            progress_callback(60)
        analysis = self._handle_response(response)
        analysis_id = analysis.get("data", {}).get("id")
        if not analysis_id:
            return analysis
        return self.wait_for_analysis(analysis_id, progress_callback)

    def wait_for_analysis(self, analysis_id: str, progress_callback=None) -> dict[str, Any]:
        for attempt in range(12):
            response = requests.get(
                f"{BASE_URL}/analyses/{analysis_id}",
                headers=self.headers,
                timeout=30,
            )
            data = self._handle_response(response)
            status = data.get("data", {}).get("attributes", {}).get("status")
            if progress_callback:
                progress_callback(min(95, 60 + (attempt + 1) * 3))
            if status == "completed":
                if progress_callback:
                    progress_callback(100)
                return data
            time.sleep(5)
        return data

    def _handle_response(self, response: requests.Response) -> dict[str, Any]:
        if response.status_code in {401, 403}:
            raise VirusTotalError("err_vt_invalid_key")
        if response.status_code == 429:
            raise VirusTotalError("err_vt_rate_limit")
        if response.status_code == 404:
            raise VirusTotalError("err_vt_not_found")
        if response.status_code >= 400:
            try:
                error = response.json().get("error", {})
                message = error.get("message") or error.get("code")
            except Exception:
                message = response.text
            raise VirusTotalError(message or f"err_vt_request_failed:{response.status_code}")
        return response.json()


def summarize_vt_response(data: dict[str, Any]) -> dict[str, Any]:
    attributes = data.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats") or attributes.get("stats") or {}
    results = attributes.get("last_analysis_results") or attributes.get("results") or {}
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    undetected = int(stats.get("undetected", 0) or 0)
    total = sum(int(value or 0) for value in stats.values()) or len(results)
    vendors = [
        f"{vendor}: {result.get('result') or result.get('category')}"
        for vendor, result in results.items()
        if result.get("category") in {"malicious", "suspicious"}
    ][:20]
    verdict = "Malicious" if malicious else "Suspicious" if suspicious else "No threats detected"
    scan_date = attributes.get("last_analysis_date") or attributes.get("date")
    if scan_date:
        scan_date = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(scan_date)))
    else:
        scan_date = "Pending or unavailable"
    return {
        "verdict": verdict,
        "detection_ratio": f"{malicious + suspicious}/{total}",
        "threats_detected": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected,
        "scan_date": scan_date,
        "vendor_detections": vendors,
    }
