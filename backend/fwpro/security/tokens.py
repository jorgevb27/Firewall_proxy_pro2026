from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt

ALGORITHM = "HS256"

# Token types: a full session, the second step of an MFA login, and a session limited to
# enrolling MFA (when the security policy requires it and the user has none yet).
ACCESS, MFA, ENROLL = "access", "mfa", "enroll"


def create_token(secret: str, *, user_id: int, role: str, token_version: int, ttl_minutes: int, typ: str = ACCESS) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user_id),
        "role": role,
        "tv": token_version,
        "typ": typ,
        "iat": now,
        "exp": now + timedelta(minutes=ttl_minutes),
        "iss": "fwpro",
    }
    return jwt.encode(payload, secret, algorithm=ALGORITHM)


def decode_token(secret: str, token: str, previous: str = "") -> dict:
    """Raises jwt.PyJWTError on any problem (expired, bad signature, wrong issuer). `previous` is the
    old secret during a rotation (FWPRO_JWT_SECRET_PREVIOUS): sessions survive until they expire."""
    opts = {"require": ["exp", "sub", "iat", "typ"]}
    try:
        return jwt.decode(token, secret, algorithms=[ALGORITHM], issuer="fwpro", options=opts)
    except jwt.InvalidSignatureError:
        if not previous:
            raise
        return jwt.decode(token, previous, algorithms=[ALGORITHM], issuer="fwpro", options=opts)
