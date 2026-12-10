import smtplib
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from app.config import settings
from app.spa import SPAStaticFiles
from app.services import mail_service, token_cipher


def test_tokens_are_encrypted_and_wrong_key_fails(monkeypatch):
    monkeypatch.setattr(settings, 'github_token_encryption_key', Fernet.generate_key().decode())
    raw = 'test-github-token'
    encrypted = token_cipher.encrypt_token(raw)
    assert raw not in encrypted
    assert token_cipher.decrypt_token(encrypted) == raw
    assert token_cipher.encrypt_token(raw) != encrypted
    monkeypatch.setattr(settings, 'github_token_encryption_key', Fernet.generate_key().decode())
    with pytest.raises(RuntimeError, match='Cannot decrypt'):
        token_cipher.decrypt_token(encrypted)
    monkeypatch.setattr(settings, 'github_token_encryption_key', None)
    with pytest.raises(RuntimeError, match='GITHUB_TOKEN_ENCRYPTION_KEY'):
        token_cipher.encrypt_token(raw)


def test_smtp_diagnostics_do_not_echo_provider_reply():
    reason = mail_service.failure_reason(smtplib.SMTPAuthenticationError(535, b'private credential details'))
    assert '535' in reason
    assert 'private credential details' not in reason


def test_spa_routes_keep_missing_assets_and_apis_as_404(tmp_path):
    (tmp_path / 'index.html').write_text('<html>DepGuard</html>')
    app = FastAPI()
    app.mount('/', SPAStaticFiles(directory=tmp_path, html=True))
    c = TestClient(app)
    for route in ('/dashboard', '/github?connected=1', '/research', '/history'):
        r = c.get(route)
        assert r.status_code == 200
        assert 'DepGuard' in r.text
    assert c.get('/assets/missing.js').status_code == 404
    assert c.get('/api/missing').status_code == 404
    assert c.post('/github').status_code == 405
