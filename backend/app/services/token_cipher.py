"""Application-level authenticated encryption for GitHub bearer tokens."""
from cryptography.fernet import Fernet, InvalidToken
from ..config import settings


def cipher():
    key = settings.github_token_encryption_key
    if not key:
        raise RuntimeError('Set GITHUB_TOKEN_ENCRYPTION_KEY in the project .env before starting DepGuard.')
    try:
        return Fernet(key.encode('ascii'))
    except (ValueError, UnicodeError, TypeError):
        raise RuntimeError('GITHUB_TOKEN_ENCRYPTION_KEY must be a valid Fernet key.') from None


def encrypt_token(token: str) -> str:
    if not isinstance(token, str) or not token:
        raise ValueError('A nonempty GitHub token is required.')
    return cipher().encrypt(token.encode('utf-8')).decode('ascii')


def decrypt_token(encrypted: str) -> str:
    try:
        return cipher().decrypt(encrypted.encode('ascii')).decode('utf-8')
    except (InvalidToken, UnicodeError, AttributeError, TypeError):
        raise RuntimeError('Cannot decrypt GitHub credentials. Restore the original encryption key.') from None
