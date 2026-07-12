from __future__ import annotations

import bcrypt


DEFAULT_BCRYPT_ROUNDS = 12


class PasswordHashError(Exception):
    """Raised when password hashing input is invalid."""


def hash_password(password: str, rounds: int = DEFAULT_BCRYPT_ROUNDS) -> str:
    if not password:
        raise PasswordHashError("err_enter_password_hash")
    salt = bcrypt.gensalt(rounds=rounds)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    if not password:
        raise PasswordHashError("err_enter_password_verify")
    if not password_hash:
        raise PasswordHashError("err_paste_bcrypt")
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError as exc:
        raise PasswordHashError("err_invalid_bcrypt") from exc
