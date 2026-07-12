from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from .manager.lang_manager import LangManager


def build_report_lines(state: dict[str, Any]) -> list[str]:
    lang = LangManager(state.get("_language", "en"))
    lines = [
        lang.tr("report_title"),
        f"{lang.tr('generated')}: {time.strftime('%Y-%m-%d %H:%M:%S')}",
        "",
    ]
    file_info = state.get("file_info") or {}
    if file_info:
        lines.append(lang.tr("file"))
        for key, value in file_info.items():
            lines.append(f"{lang.tr(key) if key in {'name', 'size', 'type', 'extension', 'path', 'last_modified', 'file_name', 'file_size', 'file_extension', 'mime_type', 'entropy'} else key}: {value}")
        lines.append("")

    hashes = state.get("hashes") or {}
    if hashes:
        lines.append(lang.tr("hashes"))
        for key, value in hashes.items():
            lines.append(f"{key}: {value}")
        lines.append("")

    for title, key in [
        (lang.tr("integrity"), "integrity"),
        (lang.tr("virustotal"), "virustotal"),
        (lang.tr("encryption"), "encryption"),
    ]:
        value = state.get(key)
        if value:
            lines.append(title)
            if isinstance(value, dict):
                for item_key, item_value in value.items():
                    lines.append(f"{item_key}: {item_value}")
            else:
                lines.append(str(value))
            lines.append("")
    return lines


def export_txt(path: Path, state: dict[str, Any]) -> Path:
    path.write_text("\n".join(build_report_lines(state)), encoding="utf-8")
    return path


def export_pdf(path: Path, state: dict[str, Any]) -> Path:
    lang = LangManager(state.get("_language", "en"))
    headings = {
        lang.tr("report_title"),
        lang.tr("file"),
        lang.tr("hashes"),
        lang.tr("integrity"),
        lang.tr("virustotal"),
        lang.tr("encryption"),
    }
    doc = SimpleDocTemplate(str(path), pagesize=letter)
    styles = getSampleStyleSheet()
    story = []
    for line in build_report_lines(state):
        if not line:
            story.append(Spacer(1, 10))
        elif line in headings:
            story.append(Paragraph(f"<b>{line}</b>", styles["Heading2"]))
        else:
            story.append(Paragraph(line.replace("&", "&amp;"), styles["BodyText"]))
    doc.build(story)
    return path
