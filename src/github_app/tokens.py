"""GitHub App token provider.

Takes credentials as arguments and stores nothing, so callers choose where keys
and tokens live.
"""

from __future__ import annotations

import base64
import datetime
import json
import time
import urllib.error
import urllib.request
from collections.abc import Mapping, Sequence
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key

GITHUB_API_VERSION = "2026-03-10"


class TokenError(Exception):
    """A token could not be signed or issued."""


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def generate_app_jwt(app_id: str, pk_bytes: bytes, now: int | None = None) -> str:
    current_time = int(time.time()) if now is None else now
    try:
        private_key = load_pem_private_key(pk_bytes, password=None)
    except Exception as exc:
        raise TokenError(f"github-app: invalid PEM private key ({exc})") from exc

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise TokenError("github-app: private key must be an RSA private key")

    header = {"alg": "RS256", "typ": "JWT"}
    payload = {"iat": current_time - 60, "exp": current_time + 540, "iss": str(app_id)}
    segments = [
        _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8")),
        _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8")),
    ]
    signing_input = ".".join(segments).encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{segments[0]}.{segments[1]}.{_b64url(signature)}"


def request_installation_token(
    installation_id: str,
    jwt_token: str,
    *,
    repositories: Sequence[str] | None = None,
    permissions: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Request an installation token, optionally limited.

    `repositories` holds repository names without the owner. `None` means no limit.
    """
    limits: dict[str, Any] = {}
    # GitHub reads an omitted limit as "everything", so an empty one must not be dropped.
    if repositories is not None:
        if not repositories:
            raise TokenError("github-app: repository limit must not be empty")
        limits["repositories"] = list(repositories)
    if permissions is not None:
        if not permissions:
            raise TokenError("github-app: permission limit must not be empty")
        limits["permissions"] = dict(permissions)

    headers = {
        "Authorization": f"Bearer {jwt_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
        "User-Agent": "github-app-cli",
    }
    if limits:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(
        f"https://api.github.com/app/installations/{installation_id}/access_tokens",
        data=json.dumps(limits).encode("utf-8") if limits else b"",
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace").strip()
        raise TokenError(f"github-app: GitHub API error ({exc.code}): {detail}") from exc
    except Exception as exc:
        raise TokenError(f"github-app: failed to request installation token ({exc})") from exc


def mint_installation_token(
    app_id: str,
    installation_id: str,
    pk_bytes: bytes,
    *,
    repositories: Sequence[str] | None = None,
    permissions: Mapping[str, str] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Return a new token with its expiry and granted permissions."""
    current_time = int(time.time()) if now is None else now
    resp_data = request_installation_token(
        installation_id,
        generate_app_jwt(app_id, pk_bytes, now=current_time),
        repositories=repositories,
        permissions=permissions,
    )

    expires_at = resp_data.get("expires_at", "")
    exp_epoch = current_time + 3500
    if expires_at:
        try:
            exp_epoch = int(datetime.datetime.fromisoformat(expires_at).timestamp())
        except ValueError:
            pass

    return {
        "token": resp_data["token"],
        "expires_at": expires_at,
        "expires_at_epoch": exp_epoch,
        "permissions": resp_data.get("permissions", {}),
    }
