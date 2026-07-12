from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any

from .settings import app_dir


def session_file() -> Path:
    return app_dir() / "sessions.json"


class SessionStore:
    def __init__(self) -> None:
        path = session_file()
        if not path.exists():
            path.write_text("[]", encoding="utf-8")

    def list_sessions(self) -> list[dict[str, Any]]:
        try:
            return json.loads(session_file().read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return []

    def save_session(self, state: dict[str, Any], title: str = "") -> dict[str, Any]:
        sessions = self.list_sessions()
        record = {
            "id": state.get("id") or str(uuid.uuid4()),
            "title": title or state.get("file_name") or "HashGuard session",
            "created_at": state.get("created_at") or time.time(),
            "updated_at": time.time(),
            "state": state,
        }
        sessions = [item for item in sessions if item.get("id") != record["id"]]
        sessions.insert(0, record)
        session_file().write_text(json.dumps(sessions[:100], indent=2), encoding="utf-8")
        return record

    def delete_session(self, session_id: str) -> None:
        sessions = [item for item in self.list_sessions() if item.get("id") != session_id]
        session_file().write_text(json.dumps(sessions, indent=2), encoding="utf-8")

    def search(self, query: str) -> list[dict[str, Any]]:
        needle = query.lower().strip()
        if not needle:
            return self.list_sessions()
        return [
            item
            for item in self.list_sessions()
            if needle in json.dumps(item, ensure_ascii=False).lower()
        ]

    def last_session(self) -> dict[str, Any] | None:
        sessions = self.list_sessions()
        return sessions[0] if sessions else None
