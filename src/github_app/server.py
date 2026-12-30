"""The `github-app serve` web service: GitHub sign-in, invitations, and users."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass, field
from http.cookies import CookieError, SimpleCookie
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from github_app import pages
from github_app.store import SESSION_SECONDS, Store, load_master_key
from github_app.tokens import GITHUB_API_VERSION

_SESSION_COOKIE = "__Host-session"
_LOGIN_COOKIE = "__Host-login"
_LOGIN_SECONDS = 600
_MAX_BODY = 16 * 1024
_RATE_LIMIT = 30
_RATE_SECONDS = 300
_LOGIN_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
_CODE_RE = re.compile(r"[A-Za-z0-9_-]{1,100}")

_SECURITY_HEADERS = (
    (
        "Content-Security-Policy",
        (
            "default-src 'none'; style-src 'self'; img-src 'self'; "
            "form-action 'self' https://github.com; frame-ancestors 'none'; base-uri 'none'"
        ),
    ),
    ("Strict-Transport-Security", "max-age=31536000"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    # Not "no-referrer": that would also blank the Origin header on our own forms.
    ("Referrer-Policy", "same-origin"),
)

_log = logging.getLogger(__name__)


class ServerError(Exception):
    """The server is misconfigured, or GitHub did not answer as expected."""


@dataclass(frozen=True)
class Config:
    url: str
    admin: str
    operator: str
    client_id: str
    client_secret: str = field(repr=False)
    master_key_file: Path
    database: Path

    @property
    def host(self) -> str:
        return urlsplit(self.url).netloc


def load_config(env: Mapping[str, str] | None = None) -> Config:
    """Read the server configuration from `GITHUB_APP_SERVER_*` variables."""
    env = os.environ if env is None else env

    def required(name: str) -> str:
        value = env.get(f"GITHUB_APP_SERVER_{name}", "").strip()
        if not value:
            raise ServerError(f"github-app: GITHUB_APP_SERVER_{name} is not set")
        return value

    url = required("URL").rstrip("/")
    parts = urlsplit(url)
    local = parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1")
    if not (parts.scheme == "https" or local) or not parts.netloc or parts.path:
        raise ServerError("github-app: GITHUB_APP_SERVER_URL must be an https:// origin")
    admin = required("ADMIN")
    operator = env.get("GITHUB_APP_SERVER_OPERATOR", "").strip() or admin
    for login in (admin, operator):
        if not _LOGIN_RE.fullmatch(login):
            raise ServerError(f"github-app: '{login}' is not a GitHub username")
    secret_file = required("CLIENT_SECRET_FILE")
    try:
        client_secret = Path(secret_file).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ServerError(f"github-app: cannot read client secret file ({exc.strerror})") from exc
    return Config(
        url=url,
        admin=admin,
        operator=operator,
        client_id=required("CLIENT_ID"),
        client_secret=client_secret,
        master_key_file=Path(required("MASTER_KEY_FILE")),
        database=Path(required("DATABASE")),
    )


def _github_json(request: urllib.request.Request) -> dict[str, Any]:
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise ServerError(f"github-app: GitHub answered {exc.code}") from exc
    except (OSError, ValueError) as exc:
        raise ServerError("github-app: could not reach GitHub") from exc


def _api_request(path: str, token: str | None = None) -> urllib.request.Request:
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
        "User-Agent": "github-app-server",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return urllib.request.Request(f"https://api.github.com{path}", headers=headers)


def lookup_account(login: str) -> tuple[int, str]:
    """Resolve a username to the numeric ID and current login of a person's account."""
    account = _github_json(_api_request(f"/users/{login}"))
    if account.get("type") != "User":
        raise ServerError(f"github-app: '{login}' is not a user account")
    return account["id"], account["login"]


def signed_in_account(config: Config, code: str, verifier: str) -> tuple[int, str]:
    """Exchange the sign-in code and read the user. The user token is then dropped."""
    body = urlencode(
        {
            "client_id": config.client_id,
            "client_secret": config.client_secret,
            "code": code,
            "redirect_uri": f"{config.url}/auth/callback",
            "code_verifier": verifier,
        }
    ).encode("ascii")
    request = urllib.request.Request(
        "https://github.com/login/oauth/access_token",
        data=body,
        headers={"Accept": "application/json", "User-Agent": "github-app-server"},
    )
    # GitHub reports a refused exchange with status 200 and an "error" field.
    token = _github_json(request).get("access_token")
    if not token:
        raise ServerError("github-app: GitHub refused the sign-in")
    user = _github_json(_api_request("/user", token))
    return user["id"], user["login"]


def open_store(config: Config) -> Store:
    """Open the database, creating the first administrator if there is none."""
    store = Store(config.database, load_master_key(config.master_key_file))
    try:
        if not store.has_admin():
            store.add_user(*lookup_account(config.admin), is_admin=True)
    except BaseException:
        store.close()
        raise
    return store


@dataclass
class Response:
    status: int = 200
    body: bytes = b""
    content_type: str = "text/html; charset=utf-8"
    headers: list[tuple[str, str]] = field(default_factory=list)


def _page(html: str, status: int = 200) -> Response:
    return Response(status, html.encode("utf-8"))


def _redirect(location: str) -> Response:
    return Response(303, headers=[("Location", location)])


def _cookie(name: str, value: str, max_age: int) -> tuple[str, str]:
    return (
        "Set-Cookie",
        f"{name}={value}; Max-Age={max_age}; Path=/; Secure; HttpOnly; SameSite=Lax",
    )


def _csrf_token(session: str) -> str:
    return hashlib.sha256(f"csrf:{session}".encode()).hexdigest()


class App:
    """A single-instance ASGI application."""

    def __init__(self, config: Config, store: Store) -> None:
        self.config = config
        self.store = store
        self._hits: dict[str, list[float]] = {}
        logo = resources.files("github_app.plugin_assets.antigravity") / "assets" / "logo.svg"
        self._static = {
            "/style.css": (pages.STYLE.encode("utf-8"), "text/css; charset=utf-8"),
            "/logo.svg": (logo.read_bytes(), "image/svg+xml"),
        }

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            return
        try:
            response = await self._respond(scope, receive)
        except ServerError as exc:
            _log.warning("%s", exc)
            response = self._message(502, "Something went wrong", "GitHub did not answer. Retry.")
        headers = [
            ("Content-Type", response.content_type),
            ("Content-Length", str(len(response.body))),
            *_SECURITY_HEADERS,
            *response.headers,
        ]
        if scope["path"] not in self._static:
            headers.append(("Cache-Control", "no-store"))
        await send(
            {
                "type": "http.response.start",
                "status": response.status,
                "headers": [(k.lower().encode(), v.encode("latin-1")) for k, v in headers],
            }
        )
        await send({"type": "http.response.body", "body": response.body})

    def _message(self, status: int, title: str, text: str) -> Response:
        return _page(pages.message(self.config.host, title, text), status)

    def _limited(self, client: str) -> bool:
        now = time.monotonic()
        self._hits = {k: v for k, v in self._hits.items() if now - v[-1] < _RATE_SECONDS}
        recent = [t for t in self._hits.get(client, []) if now - t < _RATE_SECONDS]
        self._hits[client] = [*recent, now][-(_RATE_LIMIT + 1) :]
        return len(recent) >= _RATE_LIMIT

    async def _respond(self, scope, receive) -> Response:
        method, path = scope["method"], scope["path"]
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]}
        query = {k: v[0] for k, v in parse_qs(scope["query_string"].decode("latin-1")).items()}
        cookies: SimpleCookie = SimpleCookie()
        try:
            cookies.load(headers.get("cookie", ""))
        except CookieError:
            cookies = SimpleCookie()
        session = cookies[_SESSION_COOKIE].value if _SESSION_COOKIE in cookies else ""
        user = self.store.session_user(session) if session else None

        if method == "GET" and path in self._static:
            body, content_type = self._static[path]
            return Response(body=body, content_type=content_type)

        if method == "GET" and (
            path in ("/login", "/auth/callback") or path.startswith("/invite/")
        ):
            client = (scope.get("client") or ("",))[0]
            if self._limited(client):
                return self._message(429, "Too many attempts", "Wait a few minutes and retry.")
            if path == "/login":
                return self._login(query.get("invite", ""))
            if path == "/auth/callback":
                login = cookies[_LOGIN_COOKIE].value if _LOGIN_COOKIE in cookies else ""
                return await self._callback(query, login, session)
            return self._invitation(path.removeprefix("/invite/"))

        if method == "GET" and path == "/":
            if user is None:
                return _page(pages.sign_in(self.config.host))
            return _page(pages.home(user, _csrf_token(session)))

        admin_paths = {("GET", "/users"), ("POST", "/users/invite"), ("POST", "/users/disable")}
        if (method, path) not in admin_paths | {("POST", "/logout")}:
            return self._message(404, "Not found", "There is no page at this address.")
        if user is None:
            return _redirect("/")

        form: dict[str, str] = {}
        if method == "POST":
            body = b""
            more = True
            while more:
                event = await receive()
                body += event.get("body", b"")
                more = event.get("more_body", False)
                if len(body) > _MAX_BODY:
                    return self._message(413, "Request too large", "The form was not accepted.")
            form = {k: v[0] for k, v in parse_qs(body.decode("utf-8", errors="replace")).items()}
            same_origin = headers.get("origin", self.config.url) == self.config.url
            sent = form.get("csrf", "").encode("utf-8")
            if not same_origin or not hmac.compare_digest(sent, _csrf_token(session).encode()):
                return self._message(403, "Request refused", "Reload the page and try again.")

        if path == "/logout":
            self.store.delete_session(session)
            response = _redirect("/")
            response.headers.append(_cookie(_SESSION_COOKIE, "", 0))
            return response
        if not user["is_admin"]:
            return self._message(404, "Not found", "There is no page at this address.")
        if path == "/users/invite":
            return await self._invite(user, session, form)
        if path == "/users/disable":
            target = form.get("user", "")
            if target.isdecimal() and int(target) != user["id"]:
                self.store.disable_user(int(target))
            return _redirect("/users")
        return self._users(user, session)

    def _users(self, user, session: str, status: int = 200, **notice: Any) -> Response:
        rows = self.store.list_users()
        return _page(pages.users(user, _csrf_token(session), rows, **notice), status)

    async def _invite(self, user, session: str, form: Mapping[str, str]) -> Response:
        login = form.get("login", "").strip()
        if not _LOGIN_RE.fullmatch(login):
            return self._users(user, session, 400, error="Enter a GitHub username.")
        try:
            github_id, login = await asyncio.to_thread(lookup_account, login)
        except ServerError as exc:
            _log.warning("%s", exc)
            error = f"GitHub has no user account named {login}, or did not answer."
            return self._users(user, session, 400, error=error)
        existing = self.store.user_by_github_id(github_id)
        if existing is not None and not existing["disabled"]:
            return self._users(user, session, 400, error=f"{login} is already a user.")
        code = self.store.create_invitation(
            github_id=github_id,
            login=login,
            is_admin=form.get("admin") == "1",
            inviter_id=user["id"],
        )
        link = f"{self.config.url}/invite/{code}"
        return self._users(user, session, created=(login, link))

    def _invitation(self, code: str) -> Response:
        invitation = self.store.invitation(code)
        if invitation is None:
            return self._message(
                404,
                "Invitation not valid",
                "This link has expired or was already used. Ask an administrator for a new one.",
            )
        return _page(
            pages.invitation(
                self.config.host,
                login=invitation["login"],
                operator=self.config.operator,
                code=code,
            )
        )

    def _login(self, invite: str) -> Response:
        if invite and not _CODE_RE.fullmatch(invite):
            return self._invitation(invite)
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        query = urlencode(
            {
                "client_id": self.config.client_id,
                "redirect_uri": f"{self.config.url}/auth/callback",
                "state": state,
                "code_challenge": challenge.rstrip(b"=").decode("ascii"),
                "code_challenge_method": "S256",
            }
        )
        response = _redirect(f"https://github.com/login/oauth/authorize?{query}")
        value = f"{state}.{verifier}.{invite}"
        response.headers.append(_cookie(_LOGIN_COOKIE, value, _LOGIN_SECONDS))
        return response

    async def _callback(self, query: Mapping[str, str], cookie: str, old_session: str) -> Response:
        state, _, rest = cookie.partition(".")
        verifier, _, invite = rest.partition(".")
        code = query.get("code", "")
        if not state or not hmac.compare_digest(query.get("state", "").encode(), state.encode()):
            return self._message(400, "Sign-in expired", "Start the sign-in again.")
        if not code:
            return self._message(400, "Sign-in cancelled", "GitHub did not authorize the sign-in.")
        github_id, login = await asyncio.to_thread(signed_in_account, self.config, code, verifier)

        if invite:
            user_id = self.store.accept_invitation(invite, github_id, login)
            if user_id is None:
                return self._message(
                    403,
                    "Invitation not accepted",
                    f"You signed in as {login}. This invitation is for another account, has"
                    " expired, or was already used.",
                )
        else:
            user = self.store.user_by_github_id(github_id)
            if user is None:
                return self._message(
                    403,
                    "Not invited",
                    f"You signed in as {login}, which has no invitation to this server.",
                )
            if user["disabled"]:
                return self._message(
                    403, "Account disabled", "An administrator disabled this account."
                )
            user_id = user["id"]

        if old_session:
            self.store.delete_session(old_session)
        response = _redirect("/")
        session = self.store.create_session(user_id)
        response.headers.append(_cookie(_SESSION_COOKIE, session, SESSION_SECONDS))
        response.headers.append(_cookie(_LOGIN_COOKIE, "", 0))
        return response


def run(config: Config, host: str, port: int) -> None:
    try:
        import uvicorn
    except ImportError as exc:
        raise ServerError(
            "github-app: server support is not installed (install 'github-app[server]')"
        ) from exc
    store = open_store(config)
    try:
        # No access log: paths and query strings carry invitation and sign-in codes.
        uvicorn.run(
            App(config, store),
            host=host,
            port=port,
            access_log=False,
            lifespan="off",
            ws="none",
            server_header=False,
        )
    finally:
        store.close()
