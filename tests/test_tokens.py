"""Tests for the GitHub App token provider."""

from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from github_app import tokens


def _pem(key: Any) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


@pytest.fixture(scope="module")
def rsa_pem() -> bytes:
    return _pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[urllib.request.Request]:
    seen: list[urllib.request.Request] = []

    def fake_urlopen(req: urllib.request.Request, timeout: int = 30) -> io.BytesIO:
        seen.append(req)
        body = {"token": "ghs_test", "expires_at": "2099-01-01T00:00:00Z"}
        return io.BytesIO(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return seen


def test_jwt_and_key_validation(rsa_pem: bytes) -> None:
    assert len(tokens.generate_app_jwt("336189891", rsa_pem, now=1700000000).split(".")) == 3

    with pytest.raises(tokens.TokenError, match="invalid PEM private key"):
        tokens.generate_app_jwt("123", b"not-a-pem")

    with pytest.raises(tokens.TokenError, match="must be an RSA private key"):
        tokens.generate_app_jwt("123", _pem(ec.generate_private_key(ec.SECP256R1())))


def test_unlimited_token_request(rsa_pem: bytes, requests: list[urllib.request.Request]) -> None:
    data = tokens.mint_installation_token("1", "99", rsa_pem)

    assert data == {
        "token": "ghs_test",
        "expires_at": "2099-01-01T00:00:00Z",
        "expires_at_epoch": 4070908800,
        "permissions": {},
    }
    (req,) = requests
    assert req.full_url == "https://api.github.com/app/installations/99/access_tokens"
    assert req.data == b""
    assert req.get_header("Content-type") is None
    assert req.get_header("X-github-api-version") == "2026-03-10"


def test_limited_token_request(rsa_pem: bytes, requests: list[urllib.request.Request]) -> None:
    tokens.mint_installation_token(
        "1", "99", rsa_pem, repositories=("repo",), permissions={"contents": "read"}
    )

    (req,) = requests
    assert json.loads(req.data) == {"repositories": ["repo"], "permissions": {"contents": "read"}}
    assert req.get_header("Content-type") == "application/json"


@pytest.mark.parametrize("limit", [{"repositories": []}, {"permissions": {}}])
def test_empty_limit_is_refused(
    limit: dict[str, Any], requests: list[urllib.request.Request]
) -> None:
    with pytest.raises(tokens.TokenError, match="must not be empty"):
        tokens.request_installation_token("99", "jwt", **limit)
    assert requests == []


def test_request_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def raise_http_500(req: Any, timeout: int = 30) -> Any:
        raise urllib.error.HTTPError(
            req.full_url, 500, "Server Error", hdrs=None, fp=io.BytesIO(b"boom")
        )

    monkeypatch.setattr(urllib.request, "urlopen", raise_http_500)
    with pytest.raises(tokens.TokenError, match="GitHub API error"):
        tokens.request_installation_token("99", "jwt")

    def raise_generic(req: Any, timeout: int = 30) -> Any:
        raise RuntimeError("network down")

    monkeypatch.setattr(urllib.request, "urlopen", raise_generic)
    with pytest.raises(tokens.TokenError, match="failed to request installation token"):
        tokens.request_installation_token("99", "jwt")
