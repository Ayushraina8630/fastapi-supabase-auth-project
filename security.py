import os
from datetime import datetime, timedelta, timezone
from uuid import UUID

import jwt
from dotenv import load_dotenv
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

load_dotenv()


password_hash = PasswordHash([Argon2Hasher()])


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against the stored argon2 hash."""
    return password_hash.verify(plain_password, hashed_password)



JWT_SECRET_KEY: str | None = os.getenv("JWT_SECRET_KEY")
JWT_ALGORITHM: str | None = os.getenv("JWT_ALGORITHM")
ACCESS_TOKEN_EXPIRE_MINUTES: str | None = os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES")

if not JWT_SECRET_KEY:
    raise ValueError("JWT_SECRET_KEY is not set in .env")

if not JWT_ALGORITHM:
    JWT_ALGORITHM = "HS256"

if ACCESS_TOKEN_EXPIRE_MINUTES is not None:
    ACCESS_TOKEN_EXPIRE_MINUTES = int(ACCESS_TOKEN_EXPIRE_MINUTES)
else:
    ACCESS_TOKEN_EXPIRE_MINUTES = 30




def create_access_token(user_id: UUID) -> str:
    """Generate a signed JWT access token for the given user UUID."""
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": str(user_id),
        "exp": expire,
    }
    token = jwt.encode(payload, JWT_SECRET_KEY, algorithm=JWT_ALGORITHM)
    return token

