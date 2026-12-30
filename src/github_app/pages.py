"""Server-rendered pages for server mode, following the approved web design."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from html import escape
from typing import Any

PROJECT_URL = "https://github.com/cfassoni/github-app"

STYLE = """
body{margin:0;background:#F2F5FA;color:#101B33;font:400 15px/1.5 system-ui,sans-serif}
a{color:#1D4ED8}a:hover{color:#163A9F}
a:focus-visible,button:focus-visible,input:focus-visible{outline:3px solid #7FA6FF;outline-offset:2px}
h1{margin:0;font-size:32px;line-height:1.2;font-weight:600;letter-spacing:-.01em}
h2{margin:0;font-size:19px;font-weight:600}
p,dl,dd{margin:0}
.muted{color:#55617A}.small{font-size:14px}
.button{display:inline-flex;align-items:center;justify-content:center;gap:10px;min-height:44px;
box-sizing:border-box;padding:0 20px;border-radius:6px;border:1px solid #1D4ED8;background:#1D4ED8;
color:#fff;font:600 15px system-ui,sans-serif;text-decoration:none;cursor:pointer}
.button:hover{color:#fff;background:#163A9F}
.button.large{min-height:52px}
.button.plain{background:#fff;color:#101B33;border-color:#AEB8CA}
.split{min-height:100vh;display:flex;flex-wrap:wrap;background:#0D1730;color:#fff;font-size:16px}
.brand{flex:1 1 420px;box-sizing:border-box;padding:56px;display:flex;flex-direction:column;
justify-content:space-between;gap:64px}
.brand>div,.stack>div:first-child{display:flex;flex-direction:column;gap:12px}
.stack>div:first-child{gap:8px}
.brand>img{align-self:flex-start}
.brand-name{font-size:64px;line-height:1;font-weight:600;letter-spacing:-.03em}
.brand-host{font-family:ui-monospace,Consolas,monospace;font-size:15px;color:#BECBE6}
.panel{flex:1 1 420px;box-sizing:border-box;background:#F2F5FA;color:#101B33;padding:56px;
display:flex;flex-direction:column;justify-content:center}
.stack{max-width:400px;display:flex;flex-direction:column;gap:24px}
.stack h1{font-size:36px;line-height:1.15;letter-spacing:-.02em}
.facts{background:#fff;border:1px solid #D5DBE6;border-radius:8px;padding:4px 20px}
.facts div{display:flex;justify-content:space-between;gap:16px;padding:14px 0}
.facts div+div{border-top:1px solid #D5DBE6}
.facts dt{color:#55617A}.facts dd{font-weight:600}
header{background:#0D1730;color:#fff}
.bar{max-width:1120px;margin:0 auto;padding:8px 24px;display:flex;flex-wrap:wrap;
align-items:center;gap:8px 28px}
.logo{display:flex;align-items:center;gap:10px;font-weight:600;font-size:17px}
nav{display:flex;gap:4px;flex:1 1 auto}
nav a{display:inline-flex;align-items:center;min-height:44px;padding:0 14px;color:#BECBE6;
font-weight:500;text-decoration:none}
nav a[aria-current]{color:#fff;font-weight:600;box-shadow:inset 0 -3px 0 #6E9BFF}
nav a:hover{color:#fff}
.account{display:flex;align-items:center;gap:16px;font-size:14px}
.account .role{color:#BECBE6}
.link{background:none;border:0;padding:0;min-height:44px;color:#fff;font:inherit;
text-decoration:underline;cursor:pointer}
main.page{max-width:1120px;margin:0 auto;padding:40px 24px 64px;display:flex;
flex-direction:column;gap:28px}
.intro{display:flex;flex-direction:column;gap:6px;max-width:680px}
.card{background:#fff;border:1px solid #D5DBE6;border-radius:8px;padding:28px;display:flex;
flex-direction:column;gap:20px}
.card-form{display:flex;flex-direction:column;gap:20px}
.field{display:block;font-weight:600;font-size:14px;margin-bottom:6px}
input[type=text]{width:100%;max-width:420px;min-height:44px;box-sizing:border-box;padding:0 12px;
border:1px solid #8793A9;border-radius:6px;background:#fff;color:#101B33;
font:400 15px system-ui,sans-serif}
.row{display:flex;flex-wrap:wrap;align-items:center;gap:20px}
.check{display:inline-flex;align-items:center;gap:10px;min-height:44px}
.check input{width:20px;height:20px;accent-color:#1D4ED8}
.notice{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;
gap:12px 20px;padding:16px 20px;border-radius:6px;background:#E6EEFF}
.notice strong{display:block;font-weight:600}
.notice code{font:14px ui-monospace,Consolas,monospace;overflow-wrap:anywhere}
.table{overflow-x:auto;background:#fff;border:1px solid #D5DBE6;border-radius:8px}
table{width:100%;min-width:680px;border-collapse:collapse}
th,td{text-align:left;padding:14px 20px;border-bottom:1px solid #D5DBE6}
thead th{padding:12px 20px;background:#F8FAFD;font-size:13px;color:#55617A}
tbody tr:last-child>*{border-bottom:0}
.badge{display:inline-block;padding:3px 10px;border-radius:4px;font-size:13px;font-weight:600;
white-space:nowrap;background:#DCE7FF;color:#173A9E}
.badge.invited{background:#FFEFD6;color:#7A4300}
.badge.disabled{background:#E4E8F0;color:#3D475C}
"""


_EXTERNAL_ICON = (
    '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none"'
    ' stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5">'
    "</path></svg>"
)


def _document(title: str, body: str) -> str:
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>{escape(title)}</title>"
        '<link rel="icon" href="/logo.svg"><link rel="stylesheet" href="/style.css">'
        f"</head><body>{body}</body></html>"
    )


def _split(title: str, host: str, content: str) -> str:
    return _document(
        title,
        '<div class="split"><div class="brand">'
        '<img src="/logo.svg" width="72" height="72" alt="">'
        '<div><div class="brand-name">github-app</div>'
        f'<div class="brand-host">{escape(host)}</div></div></div>'
        f'<main class="panel"><div class="stack">{content}</div></main></div>',
    )


def sign_in(host: str) -> str:
    return _split(
        "Sign in",
        host,
        '<div><h1>Sign in</h1><p class="muted">Use the GitHub account that was invited to this'
        " server.</p></div>"
        '<a class="button large" href="/login">Continue with GitHub '
        f"{_EXTERNAL_ICON}</a>"
        '<p class="muted small">No password is created or stored here. New users need an'
        " invitation from an administrator.</p>",
    )


def message(host: str, title: str, text: str) -> str:
    """A refusal or error, on the sign-in layout."""
    return _split(
        title,
        host,
        f'<div><h1>{escape(title)}</h1><p class="muted">{escape(text)}</p></div>'
        '<a class="button large" href="/">Back to sign in</a>',
    )


def invitation(host: str, *, login: str, operator: str, code: str) -> str:
    login, operator = escape(login), escape(operator)
    return _split(
        "Accept invitation",
        host,
        f'<div><h1>You’re invited</h1><p class="muted">Join {operator}’s server to create and'
        " run your own GitHub bots.</p></div>"
        f'<dl class="facts"><div><dt>GitHub account</dt><dd>{login}</dd></div>'
        "<div><dt>Your own bots</dt><dd>Create and manage</dd></div></dl>"
        f'<p>This server is run by <a href="https://github.com/{operator}" target="_blank"'
        f' rel="noopener">{operator}</a>. Your bots’ keys will be stored on it. You can also'
        f' <a href="{PROJECT_URL}" target="_blank" rel="noopener">set up your own</a>.</p>'
        f'<a class="button large" href="/login?invite={escape(code)}">Accept with GitHub '
        f"{_EXTERNAL_ICON}</a>"
        f'<p class="muted small">Only {login} can accept. Signing in with another account won’t'
        " work. The invitation expires in 7 days.</p>",
    )


def _shell(title: str, user: Mapping[str, Any], csrf: str, current: str, content: str) -> str:
    links = [("/", "Bots")] + ([("/users", "Users")] if user["is_admin"] else [])
    nav = "".join(
        f'<a href="{href}"{" aria-current=page" if href == current else ""}>{name}</a>'
        for href, name in links
    )
    role = ' <span class="role">(server admin)</span>' if user["is_admin"] else ""
    return _document(
        title,
        '<header><div class="bar"><div class="logo">'
        '<img src="/logo.svg" width="32" height="32" alt="">github-app</div>'
        f'<nav aria-label="Main">{nav}</nav>'
        f'<div class="account"><span>{escape(user["login"])}{role}</span>'
        f'<form method="post" action="/logout">{_csrf_field(csrf)}'
        '<button class="link">Sign out</button></form></div></div></header>'
        f'<main class="page">{content}</main>',
    )


def _csrf_field(csrf: str) -> str:
    return f'<input type="hidden" name="csrf" value="{escape(csrf)}">'


def home(user: Mapping[str, Any], csrf: str) -> str:
    return _shell(
        "Bots",
        user,
        csrf,
        "/",
        '<div class="intro"><h1>Bots</h1><p class="muted">No bots yet. Bot registration is not'
        " available on this server.</p></div>",
    )


def _user_row(row: Mapping[str, Any], user: Mapping[str, Any], csrf: str) -> str:
    action = ""
    if row["status"] == "Active" and row["id"] != user["id"]:
        action = (
            f'<form method="post" action="/users/disable">{_csrf_field(csrf)}'
            f'<input type="hidden" name="user" value="{row["id"]}">'
            f'<button class="button plain" aria-label="Disable {escape(row["login"])}">'
            "Disable</button></form>"
        )
    return (
        f'<tr><th scope="row">{escape(row["login"])}</th>'
        f"<td>{'Admin' if row['is_admin'] else 'User'}</td><td>{row['bots']}</td>"
        f'<td><span class="badge {row["status"].lower()}">{row["status"]}</span></td>'
        f"<td>{action}</td></tr>"
    )


def users(
    user: Mapping[str, Any],
    csrf: str,
    rows: Iterable[Mapping[str, Any]],
    *,
    created: tuple[str, str] | None = None,
    error: str = "",
) -> str:
    """The Users page. `created` holds the invited login and its link."""
    notice = ""
    if created:
        login, link = created
        notice = (
            f'<div class="notice" role="status"><div><strong>Invitation ready for {escape(login)}'
            f"</strong><code>{escape(link)}</code></div>"
            f'<a class="button plain" href="{escape(link)}">Preview invitation</a></div>'
        )
    elif error:
        notice = f'<div class="notice" role="alert">{escape(error)}</div>'
    body = "".join(_user_row(row, user, csrf) for row in rows)
    return _shell(
        "Users",
        user,
        csrf,
        "/users",
        '<div class="intro"><h1>Users</h1><p class="muted">Only invited people can sign in. Each'
        " person creates their own bots and can’t see anyone else’s unless they are shared.</p>"
        "</div>"
        '<section class="card"><h2>Invite a user</h2>'
        f'<form class="card-form" method="post" action="/users/invite">{_csrf_field(csrf)}'
        '<p><label class="field" for="gh">GitHub username</label>'
        '<input id="gh" name="login" type="text" required maxlength="39"></p>'
        '<div class="row"><button class="button">Create invitation</button>'
        '<label class="check"><input type="checkbox" name="admin" value="1">Server admin: can'
        " also invite and disable users</label></div></form>"
        f"{notice}"
        '<p class="muted small">Inviting someone doesn’t give them any of your bots. To share'
        " one, open the bot and choose People.</p></section>"
        '<div class="table"><table aria-label="Users"><thead><tr>'
        '<th scope="col">GitHub account</th><th scope="col">Server role</th>'
        '<th scope="col">Own bots</th><th scope="col">Status</th>'
        '<th scope="col">Actions</th></tr></thead>'
        f"<tbody>{body}</tbody></table></div>",
    )
