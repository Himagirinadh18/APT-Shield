import os, hmac, hashlib, time, secrets
from pathlib import Path
from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session
from app.database.db import get_db
from app.models.models import User

_secret_file = Path(__file__).resolve().parents[2] / ".secret_key"
if os.environ.get("APT_SECRET"):
    SECRET = os.environ["APT_SECRET"].encode()
else:  # generated once and persisted locally
    if not _secret_file.exists():
        _secret_file.write_text(secrets.token_hex(32))
    SECRET = _secret_file.read_text().encode()

TOKEN_TTL = 8 * 3600
REVOKED: set = set()  # in-memory logout list (use Redis/DB in production)


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    d = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 240_000)
    return f"{salt.hex()}${d.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        salt, d = stored.split("$")
        c = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), 240_000)
        return hmac.compare_digest(c.hex(), d)
    except Exception:
        return False


def make_token(uid: int) -> str:
    payload = f"{uid}.{int(time.time()) + TOKEN_TTL}.{secrets.token_hex(8)}"
    return payload + "." + hmac.new(SECRET, payload.encode(), "sha256").hexdigest()


def read_token(tok: str):
    try:
        uid, exp, nonce, sig = tok.split(".")
        good = hmac.new(SECRET, f"{uid}.{exp}.{nonce}".encode(), "sha256").hexdigest()
        if not hmac.compare_digest(sig, good) or int(exp) < time.time() or tok in REVOKED:
            return None
        return int(uid)
    except Exception:
        return None


def bearer(authorization: str = Header(default="")) -> str:
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not authenticated")
    return authorization[7:]


def current_user(tok: str = Depends(bearer), db: Session = Depends(get_db)) -> User:
    uid = read_token(tok)
    user = db.get(User, uid) if uid else None
    if not user:
        raise HTTPException(401, "Invalid or expired session")
    return user
