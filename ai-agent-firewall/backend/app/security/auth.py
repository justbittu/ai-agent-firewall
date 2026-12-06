"""Demo authentication helpers (stdlib only).

!! DEMO-GRADE ONLY !!  No rate limiting, no MFA, no refresh/revocation, tokens live in
browser sessionStorage, and traffic is plain HTTP on localhost. Do not reuse as production auth.
"""
import base64
import hashlib
import hmac
import json
import secrets

from app.config import get_settings
from app.core import clock

_ITER = 200_000


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), _ITER)
    return f"pbkdf2_sha256${_ITER}${salt}${dk.hex()}"


def verify_password(password: str, stored: str | None) -> bool:
    if not stored:
        return False
    try:
        _, iters, salt, digest = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), digest)
    except (ValueError, TypeError):
        return False


def hash_api_key(key: str) -> str:
    return hmac.new(("apikey:" + get_settings().secret_key).encode(), key.encode(), hashlib.sha256).hexdigest()


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _sig(payload: str) -> str:
    return _b64(hmac.new(("token:" + get_settings().secret_key).encode(), payload.encode(), hashlib.sha256).digest())


def create_access_token(identity_id: str) -> tuple[str, int]:
    ttl = get_settings().access_token_ttl_minutes * 60
    payload = _b64(json.dumps({"sub": identity_id, "exp": int(clock.utcnow().timestamp()) + ttl}).encode())
    return f"{payload}.{_sig(payload)}", ttl


def decode_access_token(token: str) -> str | None:
    """Returns the identity id if the token is authentic and unexpired, else None."""
    try:
        payload, sig = token.split(".", 1)
        if not hmac.compare_digest(sig, _sig(payload)):
            return None
        data = json.loads(_unb64(payload))
        if data["exp"] < int(clock.utcnow().timestamp()):
            return None
        return str(data["sub"])
    except (ValueError, KeyError, TypeError):
        return None
