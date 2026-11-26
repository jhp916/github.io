"""비밀번호/장비 키 해시와 세션 토큰."""
import hashlib
import hmac
import secrets
import time

ITERATIONS = 200_000
SESSION_TTL = 12 * 3600


def hash_secret(secret: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode(), bytes.fromhex(salt), ITERATIONS)
    return f"{salt}${dk.hex()}"


def verify_secret(secret: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode(), bytes.fromhex(salt), ITERATIONS)
    return hmac.compare_digest(dk.hex(), digest)


def new_token() -> str:
    return secrets.token_urlsafe(32)


def session_expiry() -> float:
    return time.time() + SESSION_TTL
