# HashGuard

HashGuard is a polished PyQt6 desktop security tool for file hashing, integrity checks, AES encryption, bcrypt password hashing, VirusTotal lookups, report exports, developer automation, and local session history.

## Major Features

- Modern dark SaaS-style interface with a top bar, sidebar navigation, glass-like cards, responsive scroll areas, progress bars, and toast notifications
- File Hash page with drag-and-drop, file preview, MD5, SHA-1, SHA-256, SHA-512, multi-selection, and copyable result cards
- Integrity Check page with generated-vs-expected hash comparison and color-coded Match / Not match status
- Encrypt / Decrypt page using AES-256-GCM with password-derived keys and safe temporary-file decrypt handling
- Password Hash page using bcrypt for password hashing and verification
- File Info page with name, size, extension, MIME/type, last modified time, SHA-256 fingerprint, and entropy
- VirusTotal page with hash lookup, file upload scanning, results summary, vendor detections, and API-key settings
- Export page for TXT and PDF reports
- Developer API page with local token generation and callable service examples
- Sessions page with autosave, manual save, search, load, and delete
- Complete UI localization for English, French, and Arabic with live switching and RTL layout for Arabic
- SHA-256 branded application icon for the window, taskbar, and PyInstaller build

## Privacy And Security

- Core hashing, encryption, password hashing, file info, exports, and sessions run locally.
- VirusTotal hash lookup sends the pasted hash. VirusTotal file scanning uploads the selected file to VirusTotal.
- The VirusTotal API key is stored in the OS keyring when available, with a local fallback if keyring storage is unavailable.
- MD5 and SHA-1 are marked as weak/insecure and should only be used for compatibility.

## Install

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

```powershell
python -m sentinel_hashguard
```

Or:

```powershell
python run.py
```

## Optional EXE Build

```powershell
pip install pyinstaller
pyinstaller HashGuard.spec
```

The executable will be created in `dist`.

## Developer Service Layer

The app exposes reusable methods in `sentinel_hashguard.services.HashGuardService` for automation:

- `hash_file(path, algorithms)`
- `hash_text(text, algorithms)`
- `verify_integrity(path, expected_hash, algorithm)`
- `scan_with_virustotal(file_hash)`
- `export_results(path, state, format_name)`
