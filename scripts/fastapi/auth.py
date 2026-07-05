from datetime import UTC, datetime, timedelta  # noqa: F401

import jwt
from fastapi.security import OAuth2PasswordBearer
from pwdlib import PasswordHash

from config import settings

password_hash = (
    PasswordHash.recommended()
)  # creates a password hasher with Argon2 and settings

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="api/users/token"
)  # has to match login endpoint path, extracts token from auth header


def hash_password(password: str) -> str:
    """Returns hashed password

    Args:
        password (str): password

    Returns:
          password (str): hashed password
    """
    return password_hash.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Returns true if password matches hashed password

    Args:
        plain_password (str): password
        hashed_password (str): hashed password

    Returns:
        True or False
    """
    return password_hash.verify(plain_password, hashed_password)


def create_access_token(data: dict, expires_delta: timedelta | None = None) -> str:
    """Creates a JWT access token

    Args:
        data (dict): A dictionary of data
        expires_delta (timedelta | None): An optional expiration timedelta

    Returns:
        access_token (str): A JWT access token
    """
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(
            minutes=settings.access_token_expire_minutes
        )

    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(
        payload=to_encode,
        key=settings.secret_key.get_secret_value(),
        algorithm=settings.algorithm,
    )

    return encoded_jwt


def verify_access_token(token: str) -> str | None:
    """Verify JWT access token and return subject if valid

    Args:
        token (str): A JWT access token

    Returns:
        subject (str): Subject of the access token

    Raises:
        jwt.InvalidTokenError: Invalid token
    """
    try:
        payload = jwt.decode(
            jwt=token,
            key=settings.secret_key.get_secret_value(),
            algorithms=[settings.algorithm],
            options={"require": ["exp", "sub"]},
        )
    except jwt.InvalidTokenError:
        return None
    else:
        return payload.get("sub")
