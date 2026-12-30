import asyncio
import base64
import hashlib
import io
import json
import re
import sys
import urllib.error
import urllib.request
from contextlib import closing
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
import uvicorn

from github_app import cli, server
from github_app.store import Store

KEY = bytes(range(32))
URL = "https://bots.example.com"
ACCOUNTS = {"owner": 1, "dev-ana": 2, "dev-rui": 3}


class FakeGitHub:
    """Answers the three GitHub calls the server makes, and records them."""

    def __init__(self):
        self.signed_in = "owner"
        self.requests = []
        self.fail = None

    def urlopen(self, request, timeout):
        self.requests.append(request)
        if self.fail:
            raise self.fail
        path = urlsplit(request.full_url).path
        if path == "/login/oauth/access_token":
            body = {"access_token": "gho_test"} if self.signed_in else {"error": "bad_code"}
        elif path == "/user":
            body = self._account(self.signed_in)
        else:
            login = path.removeprefix("/users/")
            if login == "an-org":
                body = {"id": 9, "login": login, "type": "Organization"}
            elif login in ACCOUNTS:
                body = self._account(login)
            else:
                raise urllib.error.HTTPError(request.full_url, 404, "no", {}, None)
        return io.BytesIO(json.dumps(body).encode())

    @staticmethod
    def _account(login):
        return {"id": ACCOUNTS[login], "login": login, "type": "User"}


@pytest.fixture
def github(monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr(urllib.request, "urlopen", fake.urlopen)
    return fake


@pytest.fixture
def env(tmp_path):
    (tmp_path / "master.key").write_bytes(base64.b64encode(KEY))
    (tmp_path / "secret").write_text("client-secret\n", encoding="utf-8")
    return {
        "GITHUB_APP_SERVER_URL": URL + "/",
        "GITHUB_APP_SERVER_ADMIN": "owner",
        "GITHUB_APP_SERVER_CLIENT_ID": "Iv1.test",
        "GITHUB_APP_SERVER_CLIENT_SECRET_FILE": str(tmp_path / "secret"),
        "GITHUB_APP_SERVER_MASTER_KEY_FILE": str(tmp_path / "master.key"),
        "GITHUB_APP_SERVER_DATABASE": str(tmp_path / "server.db"),
    }


@pytest.fixture
def app(env, github):
    config = server.load_config(env)
    with closing(server.open_store(config)) as store:
        yield server.App(config, store)


class Browser:
    """Calls the ASGI app and keeps cookies, like a browser."""

    def __init__(self, app, address="203.0.113.1"):
        self.app = app
        self.address = address
        self.cookies = {}

    def request(self, method, target, form=None, headers=None, body=None):
        parts = urlsplit(target)
        sent = dict(headers or {})
        if self.cookies:
            sent.setdefault("cookie", "; ".join(f"{k}={v}" for k, v in self.cookies.items()))
        if body is None:
            body = urlencode(form or {}).encode()
        scope = {
            "type": "http",
            "method": method,
            "path": parts.path,
            "query_string": parts.query.encode(),
            "headers": [(k.encode(), v.encode()) for k, v in sent.items()],
            "client": (self.address, 1234),
        }
        events = [
            {"type": "http.request", "body": body[:5], "more_body": True},
            {"type": "http.request", "body": body[5:]},
        ]
        messages = []

        async def receive():
            return events.pop(0)

        async def send(message):
            messages.append(message)

        asyncio.run(self.app(scope, receive, send))
        response = Result(messages)
        for cookie in response.cookies:
            name, value = cookie.split(";")[0].split("=", 1)
            if "Max-Age=0" in cookie:
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = value
        return response

    def get(self, target, **kwargs):
        return self.request("GET", target, **kwargs)

    def post(self, target, form=None, **kwargs):
        page = self.get("/")
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page.text)
        data = {"csrf": csrf.group(1) if csrf else "", **(form or {})}
        return self.request("POST", target, data, **kwargs)

    def sign_in(self, github, login, invite=""):
        github.signed_in = login
        start = self.get("/login" + (f"?invite={invite}" if invite else ""))
        state = parse_qs(urlsplit(start.headers["location"]).query)["state"][0]
        return self.get(f"/auth/callback?code=abc&state={state}")


class Result:
    def __init__(self, messages):
        start, body = messages
        self.status = start["status"]
        pairs = [(k.decode(), v.decode()) for k, v in start["headers"]]
        self.headers = dict(pairs)
        self.cookies = [v for k, v in pairs if k == "set-cookie"]
        self.text = body["body"].decode("utf-8")


@pytest.fixture
def admin(app, github):
    browser = Browser(app)
    assert browser.sign_in(github, "owner").status == 303
    return browser


def invite(inviter, login, **form):
    page = inviter.post("/users/invite", {"login": login, **form})
    assert page.status == 200, page.text
    return re.search(rf"<code>{URL}/invite/([A-Za-z0-9_-]+)</code>", page.text).group(1)


def join(app, github, inviter, login, **form):
    code = invite(inviter, login, **form)
    browser = Browser(app, address=login)
    assert browser.sign_in(github, login, code).status == 303
    return browser


def test_public_pages_show_only_the_product_and_sign_in(app):
    browser = Browser(app)
    home = browser.get("/")
    assert home.status == 200
    assert "Continue with GitHub" in home.text
    assert "bots.example.com" in home.text
    assert "owner" not in home.text
    assert browser.get("/style.css").headers["content-type"].startswith("text/css")
    assert "cache-control" not in browser.get("/logo.svg").headers
    assert browser.get("/nothing").status == 404
    for path in ("/users", "/logout"):
        method = "POST" if path == "/logout" else "GET"
        assert browser.request(method, path).headers["location"] == "/"


def test_security_headers(app):
    headers = Browser(app).get("/").headers
    assert "default-src 'none'" in headers["content-security-policy"]
    assert "form-action 'self' https://github.com" in headers["content-security-policy"]
    assert headers["strict-transport-security"].startswith("max-age=")
    assert headers["x-frame-options"] == "DENY"
    assert headers["cache-control"] == "no-store"


def test_sign_in_uses_state_and_pkce_and_drops_the_token(app, github):
    browser = Browser(app)
    start = browser.get("/login")
    location = urlsplit(start.headers["location"])
    query = {k: v[0] for k, v in parse_qs(location.query).items()}
    assert f"{location.netloc}{location.path}" == "github.com/login/oauth/authorize"
    assert query["redirect_uri"] == f"{URL}/auth/callback"
    assert query["code_challenge_method"] == "S256"

    done = browser.get(f"/auth/callback?code=abc&state={query['state']}")

    assert done.headers["location"] == "/"
    exchange = next(r for r in github.requests if "access_token" in r.full_url)
    sent = {k: v[0] for k, v in parse_qs(exchange.data.decode()).items()}
    digest = hashlib.sha256(sent["code_verifier"].encode()).digest()
    assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == query["code_challenge"]
    assert sent["client_secret"] == "client-secret"
    assert "(server admin)" in browser.get("/").text
    assert "gho_test" not in "\n".join(app.store.db.iterdump())
    assert browser.cookies["__Host-session"] not in "\n".join(app.store.db.iterdump())


def test_cookies_are_host_locked_and_rotated(app, github):
    browser = Browser(app)
    first = browser.sign_in(github, "owner")
    cookie = next(c for c in first.cookies if c.startswith("__Host-session="))
    for flag in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"):
        assert flag in cookie
    assert "Domain" not in cookie
    old = browser.cookies["__Host-session"]

    browser.sign_in(github, "owner")

    assert browser.cookies["__Host-session"] != old
    assert app.store.session_user(old) is None


@pytest.mark.parametrize("state", ["", "forged", "é"])
def test_callback_rejects_a_wrong_state(app, github, state):
    browser = Browser(app)
    browser.get("/login")
    result = browser.get("/auth/callback?" + urlencode({"code": "abc", "state": state}))
    assert result.status == 400
    assert "__Host-session" not in browser.cookies
    assert not any("access_token" in r.full_url for r in github.requests)


def test_callback_needs_the_cookie_and_a_code(app, github):
    assert Browser(app).get("/auth/callback?code=abc&state=x").status == 400
    browser = Browser(app)
    location = browser.get("/login").headers["location"]
    state = parse_qs(urlsplit(location).query)["state"][0]
    assert "cancelled" in browser.get(f"/auth/callback?error=access_denied&state={state}").text


def test_uninvited_account_is_refused(app, github):
    browser = Browser(app)
    result = browser.sign_in(github, "dev-rui")
    assert result.status == 403
    assert "Not invited" in result.text
    assert "__Host-session" not in browser.cookies


def test_github_failures_are_reported(app, github):
    browser = Browser(app)
    assert browser.sign_in(github, "").status == 502
    github.fail = OSError("down")
    assert browser.sign_in(github, "owner").status == 502


def test_invitation_is_accepted_once_by_the_invited_account_only(app, github, admin):
    code = invite(admin, "dev-ana")
    assert "Invited" in admin.get("/users").text

    page = Browser(app).get(f"/invite/{code}")
    assert "Accept with GitHub" in page.text
    assert "Only dev-ana can accept" in page.text

    other = Browser(app, "a")
    refused = other.sign_in(github, "dev-rui", code)
    assert refused.status == 403
    assert "__Host-session" not in other.cookies

    invited = Browser(app, "b")
    assert invited.sign_in(github, "dev-ana", code).status == 303
    assert "dev-ana" in invited.get("/").text
    assert "(server admin)" not in invited.get("/").text
    assert Browser(app, "c").sign_in(github, "dev-ana", code).status == 403
    assert Browser(app, "d").get(f"/invite/{code}").status == 404


def test_invitation_expires_and_is_replaced_by_a_new_one(app, github, admin):
    old = invite(admin, "dev-ana")
    new = invite(admin, "dev-ana")
    assert app.store.invitation(old) is None
    app.store.db.execute("UPDATE invitations SET expires_at = 0")
    assert Browser(app).get(f"/invite/{new}").status == 404
    assert Browser(app, "a").sign_in(github, "dev-ana", new).status == 403
    assert "Invited" not in admin.get("/users").text


def test_malformed_invitation_codes_never_reach_the_cookie(app):
    result = Browser(app).get("/login?" + urlencode({"invite": "x; Domain=evil"}))
    assert result.status == 404
    assert not result.cookies


def test_only_admins_manage_users(app, github, admin):
    user = join(app, github, admin, "dev-ana")
    assert user.get("/users").status == 404
    assert user.post("/users/invite", {"login": "dev-rui"}).status == 404
    assert user.post("/users/disable", {"user": "1"}).status == 404
    assert app.store.user_by_github_id(1)["disabled"] == 0

    second = join(app, github, admin, "dev-rui", admin="1")
    assert second.get("/users").status == 200


@pytest.mark.parametrize(
    ("login", "message"),
    [
        ("bad name!", "Enter a GitHub username"),
        ("ghost", "no user account"),
        ("an-org", "no user account"),
        ("owner", "already a user"),
    ],
)
def test_invite_rejects_bad_accounts(admin, login, message):
    result = admin.post("/users/invite", {"login": login})
    assert result.status == 400
    assert message in result.text


def test_disabling_a_user_ends_access_until_reinvited(app, github, admin):
    user = join(app, github, admin, "dev-ana")
    user_id = app.store.user_by_github_id(2)["id"]
    assert 'aria-label="Disable dev-ana"' in admin.get("/users").text
    assert 'aria-label="Disable owner"' not in admin.get("/users").text

    assert admin.post("/users/disable", {"user": str(user_id)}).status == 303

    assert "Continue with GitHub" in user.get("/").text
    assert "Disabled" in admin.get("/users").text
    assert "Account disabled" in Browser(app, "a").sign_in(github, "dev-ana").text

    join(app, github, admin, "dev-ana")
    assert app.store.user_by_github_id(2)["disabled"] == 0


@pytest.mark.parametrize("target", ["1", "nope"])
def test_admin_cannot_disable_self(app, admin, target):
    admin.post("/users/disable", {"user": target})
    assert app.store.user_by_github_id(1)["disabled"] == 0


def test_sign_out(app, admin):
    token = admin.cookies["__Host-session"]
    assert admin.post("/logout").headers["location"] == "/"
    assert app.store.session_user(token) is None
    assert "__Host-session" not in admin.cookies


@pytest.mark.parametrize("csrf", ["", "0" * 64, "é"])
def test_forms_need_the_session_csrf_token(app, admin, csrf):
    result = admin.request("POST", "/users/invite", {"csrf": csrf, "login": "dev-ana"})
    assert result.status == 403
    assert app.store.db.execute("SELECT COUNT(*) FROM invitations").fetchone()[0] == 0


def test_forms_reject_another_origin_and_large_bodies(admin):
    other = admin.post("/logout", headers={"origin": "https://evil.example"})
    assert other.status == 403
    assert admin.request("POST", "/logout", body=b"x" * 20_000).status == 413
    assert admin.post("/logout", headers={"origin": URL}).status == 303


def test_sign_in_is_rate_limited_per_client(app, monkeypatch):
    browser = Browser(app)
    for _ in range(30):
        assert browser.get("/login").status == 303
    assert browser.get("/login").status == 429
    assert Browser(app, "198.51.100.7").get("/login").status == 303
    later = server.time.monotonic() + 301
    monkeypatch.setattr(server.time, "monotonic", lambda: later)
    assert browser.get("/login").status == 303


def test_bad_cookies_and_other_protocols_are_ignored(app):
    result = Browser(app).get("/", headers={"cookie": 'a="; {bad}=1'})
    assert result.status == 200
    asyncio.run(app({"type": "websocket"}, None, None))


def test_cookie_parse_errors_are_ignored(app, monkeypatch):
    def broken(self, raw):
        raise server.CookieError("bad")

    monkeypatch.setattr(server.SimpleCookie, "load", broken)
    assert Browser(app).get("/").status == 200


@pytest.mark.parametrize(
    ("name", "value", "message"),
    [
        ("URL", "", "URL is not set"),
        ("URL", "http://bots.example.com", "https:// origin"),
        ("URL", "https://bots.example.com/app", "https:// origin"),
        ("ADMIN", "not a name", "not a GitHub username"),
        ("OPERATOR", "<script>", "not a GitHub username"),
        ("CLIENT_SECRET_FILE", "missing-file", "cannot read client secret"),
    ],
)
def test_config_is_checked(env, name, value, message):
    env[f"GITHUB_APP_SERVER_{name}"] = value
    with pytest.raises(server.ServerError, match=message):
        server.load_config(env)


def test_config_from_the_environment(env, monkeypatch):
    env["GITHUB_APP_SERVER_URL"] = "http://localhost:8000"
    env["GITHUB_APP_SERVER_OPERATOR"] = "dev-rui"
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    config = server.load_config()
    assert (config.host, config.operator) == ("localhost:8000", "dev-rui")
    assert "client-secret" not in repr(config)


def test_first_admin_is_created_only_once(env, github):
    config = server.load_config(env)
    server.open_store(config).close()
    github.requests.clear()
    server.open_store(config).close()
    assert github.requests == []


def test_first_start_fails_when_the_admin_cannot_be_resolved(env, github):
    github.fail = OSError("down")
    with pytest.raises(server.ServerError, match="could not reach GitHub"):
        server.open_store(server.load_config(env))


def test_serve_command(env, github, monkeypatch, capsys):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    served = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **options: served.update(options))

    assert cli.main(["serve", "--port", "9000"]) == 0
    assert (served["host"], served["port"], served["access_log"]) == ("127.0.0.1", 9000, False)

    monkeypatch.setitem(sys.modules, "uvicorn", None)
    assert cli.main(["serve"]) == 1
    assert "github-app[server]" in capsys.readouterr().err


@pytest.mark.parametrize(
    "args",
    [["--port"], ["--bad", "1"], ["--port", "x"], ["rotate-key"], ["rotate-key", "--host", "x"]],
)
def test_serve_rejects_bad_options(args, capsys):
    assert cli.main(["serve", *args]) == 1
    assert "github-app:" in capsys.readouterr().err


def test_rotate_key_command(env, tmp_path, monkeypatch, capsys):
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    new_key = bytes(range(32, 64))
    new_file = tmp_path / "new.key"
    new_file.write_bytes(base64.b64encode(new_key))
    database = env["GITHUB_APP_SERVER_DATABASE"]
    Store(database, KEY).close()

    assert cli.main(["serve", "rotate-key", "--new-key-file", str(new_file)]) == 0

    Store(database, new_key).close()
    assert cli.main(["serve", "rotate-key", "--new-key-file", str(new_file)]) == 1
    assert "does not match" in capsys.readouterr().err
