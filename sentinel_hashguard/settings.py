from __future__ import annotations

import base64
import json
import os
import secrets
from pathlib import Path

try:
    import keyring
except Exception:  # pragma: no cover - optional OS integration
    keyring = None


SERVICE_NAME = "HashGuard"
VT_KEY_NAME = "virustotal_api_key"
_APP_DIR: Path | None = None


def app_dir() -> Path:
    global _APP_DIR
    if _APP_DIR is not None:
        return _APP_DIR

    candidates: list[Path] = []
    if os.environ.get("HASHGUARD_HOME"):
        candidates.append(Path(os.environ["HASHGUARD_HOME"]))
    if os.environ.get("LOCALAPPDATA"):
        candidates.append(Path(os.environ["LOCALAPPDATA"]) / "HashGuard")
    candidates.append(Path.home() / ".hashguard")
    candidates.append(Path.cwd() / ".hashguard")

    for candidate in candidates:
        try:
            candidate.mkdir(parents=True, exist_ok=True)
            _APP_DIR = candidate
            return candidate
        except OSError:
            continue
    raise PermissionError("err_settings_dir")


def settings_file() -> Path:
    return app_dir() / "settings.json"


def load_settings() -> dict:
    path = settings_file()
    if not path.exists():
        return {"language": "en", "developer_tokens": []}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {"language": "en", "developer_tokens": []}


def save_settings(settings: dict) -> None:
    settings_file().write_text(json.dumps(settings, indent=2), encoding="utf-8")


def save_virustotal_api_key(api_key: str) -> None:
    app_dir()
    if keyring is not None:
        try:
            keyring.set_password(SERVICE_NAME, VT_KEY_NAME, api_key)
            settings = load_settings()
            settings.pop("vt_api_key_fallback", None)
            save_settings(settings)
            return
        except Exception:
            pass

    settings = load_settings()
    settings["vt_api_key_fallback"] = base64.b64encode(api_key.encode("utf-8")).decode("ascii")
    save_settings(settings)


def load_virustotal_api_key() -> str:
    if keyring is not None:
        try:
            value = keyring.get_password(SERVICE_NAME, VT_KEY_NAME)
            if value:
                return value
        except Exception:
            pass

    encoded = load_settings().get("vt_api_key_fallback", "")
    if not encoded:
        return ""
    try:
        return base64.b64decode(encoded.encode("ascii")).decode("utf-8")
    except Exception:
        return ""


def generate_developer_token(name: str = "local") -> dict:
    token = f"hg_{secrets.token_urlsafe(32)}"
    settings = load_settings()
    tokens = settings.setdefault("developer_tokens", [])
    record = {"name": name or "local", "token": token}
    tokens.append(record)
    save_settings(settings)
    return record


def delete_developer_token(token: str) -> None:
    settings = load_settings()
    settings["developer_tokens"] = [
        item for item in settings.get("developer_tokens", []) if item.get("token") != token
    ]
    save_settings(settings)
