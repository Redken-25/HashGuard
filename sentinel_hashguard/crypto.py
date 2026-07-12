from __future__ import annotations

import os
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .utils import CHUNK_SIZE


MAGIC = b"SHG-AES1"
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32
PBKDF2_ITERATIONS = 600_000
HEADER_SIZE = len(MAGIC) + SALT_SIZE + NONCE_SIZE


class CryptoError(Exception):
    """Raised for safe user-facing encryption and decryption failures."""


def derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise CryptoError("err_password_required")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(
    source_path: Path,
    output_path: Path,
    password: str,
    progress_callback: Callable[[int], None] | None = None,
) -> Path:
    if source_path.resolve() == output_path.resolve():
        raise CryptoError("err_output_source_same")

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce)).encryptor()
    encryptor.authenticate_additional_data(MAGIC)

    total_size = source_path.stat().st_size
    processed = 0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with source_path.open("rb") as source, output_path.open("wb") as target:
        target.write(MAGIC + salt + nonce)
        while True:
            chunk = source.read(CHUNK_SIZE)
            if not chunk:
                break
            processed += len(chunk)
            target.write(encryptor.update(chunk))
            if progress_callback and total_size:
                progress_callback(int(processed * 100 / total_size))
        target.write(encryptor.finalize())
        target.write(encryptor.tag)

    if progress_callback:
        progress_callback(100)
    return output_path


def decrypt_file(
    source_path: Path,
    output_path: Path,
    password: str,
    progress_callback: Callable[[int], None] | None = None,
) -> Path:
    if source_path.resolve() == output_path.resolve():
        raise CryptoError("err_output_encrypted_same")

    file_size = source_path.stat().st_size
    if file_size < HEADER_SIZE + TAG_SIZE:
        raise CryptoError("err_encrypted_invalid")

    temp_path = output_path.with_name(f"{output_path.name}.tmp")
    output_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        with source_path.open("rb") as source:
            magic = source.read(len(MAGIC))
            if magic != MAGIC:
                raise CryptoError("err_not_hashguard_file")

            salt = source.read(SALT_SIZE)
            nonce = source.read(NONCE_SIZE)
            source.seek(file_size - TAG_SIZE)
            tag = source.read(TAG_SIZE)
            source.seek(HEADER_SIZE)

            key = derive_key(password, salt)
            decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag)).decryptor()
            decryptor.authenticate_additional_data(MAGIC)

            ciphertext_size = file_size - HEADER_SIZE - TAG_SIZE
            processed = 0
            remaining = ciphertext_size

            with temp_path.open("wb") as target:
                while remaining > 0:
                    chunk = source.read(min(CHUNK_SIZE, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    processed += len(chunk)
                    target.write(decryptor.update(chunk))
                    if progress_callback and ciphertext_size:
                        progress_callback(int(processed * 100 / ciphertext_size))
                target.write(decryptor.finalize())

        temp_path.replace(output_path)
        if progress_callback:
            progress_callback(100)
        return output_path
    except InvalidTag as exc:
        if temp_path.exists():
            temp_path.unlink()
        raise CryptoError("err_bad_password_or_file") from exc
    except Exception:
        if temp_path.exists():
            temp_path.unlink()
        raise
