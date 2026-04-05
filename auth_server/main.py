from __future__ import annotations

import base64
import html
import hashlib
import os
import secrets
import sqlite3
import time
from typing import Optional

import jwt
from urllib.parse import quote
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
import logging

DB_PATH = os.path.join(os.path.dirname(__file__), "data.db")
KEY_DIR = os.path.join(os.path.dirname(__file__), "keys")
PRIVATE_KEY_PATH = os.path.join(KEY_DIR, "private_key.pem")
PUBLIC_KEY_PATH = os.path.join(KEY_DIR, "public_key.pem")
SESSION_SECRET = os.environ.get("AUTH_SESSION_SECRET", "dev-secret-change-me")
ISSUER = os.environ.get("AUTH_ISSUER", "http://localhost:8000")

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("auth_server")

app = FastAPI(title="Auth Server")
app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET,
    same_site="lax",
    session_cookie="auth_session",
)

PRIVATE_KEY = None
PUBLIC_KEY = None
KEY_ID = None


# ----------------- DB -----------------

def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            display_name TEXT NOT NULL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS clients (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            client_id TEXT NOT NULL UNIQUE,
            client_secret TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            name TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        )
        """
    )
    # Backward compatible migration for older sqlite created before active column.
    try:
        cur.execute("ALTER TABLE clients ADD COLUMN active INTEGER NOT NULL DEFAULT 1")
    except sqlite3.OperationalError:
        pass
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS auth_codes (
            code TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            client_id TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            scope TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS access_tokens (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            client_id TEXT NOT NULL,
            scope TEXT NOT NULL,
            expires_at INTEGER NOT NULL
        )
        """
    )
    conn.commit()

    # Seed data
    cur.execute("SELECT COUNT(*) AS c FROM users")
    if cur.fetchone()["c"] == 0:
        cur.execute(
            "INSERT INTO users (username, password, display_name) VALUES (?, ?, ?)",
            ("alice", "123", "Alice Chen"),
        )
    else:
        # Keep demo credentials stable for quick manual testing.
        cur.execute("UPDATE users SET password = ? WHERE username = ?", ("123", "alice"))

    cur.execute("SELECT COUNT(*) AS c FROM clients")
    if cur.fetchone()["c"] == 0:
        cur.execute(
            "INSERT INTO clients (client_id, client_secret, redirect_uri, name) VALUES (?, ?, ?, ?)",
            ("client_a", "secret_a", "http://localhost:8001/auth/callback", "Project A"),
        )
        cur.execute(
            "INSERT INTO clients (client_id, client_secret, redirect_uri, name) VALUES (?, ?, ?, ?)",
            ("client_b", "secret_b", "http://localhost:8002/auth/callback", "Project B"),
        )
    conn.commit()
    conn.close()


@app.on_event("startup")
def on_startup() -> None:
    init_db()
    init_keys()


# ----------------- Helpers -----------------

def get_current_user_id(request: Request) -> Optional[int]:
    return request.session.get("user_id")


def b64url_uint(val: int) -> str:
    raw = val.to_bytes((val.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def init_keys() -> None:
    global PRIVATE_KEY, PUBLIC_KEY, KEY_ID
    os.makedirs(KEY_DIR, exist_ok=True)
    if os.path.exists(PRIVATE_KEY_PATH):
        with open(PRIVATE_KEY_PATH, "rb") as f:
            PRIVATE_KEY = serialization.load_pem_private_key(f.read(), password=None)
    else:
        PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with open(PRIVATE_KEY_PATH, "wb") as f:
            f.write(
                PRIVATE_KEY.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
    PUBLIC_KEY = PRIVATE_KEY.public_key()
    with open(PUBLIC_KEY_PATH, "wb") as f:
        f.write(
            PUBLIC_KEY.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    public_der = PUBLIC_KEY.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    KEY_ID = base64.urlsafe_b64encode(hashlib.sha256(public_der).digest()).rstrip(b"=").decode("ascii")


def log_request_context(request: Request, note: str) -> None:
    cookie_names = list(request.cookies.keys())
    logger.info(
        "%s | url=%s host=%s session_keys=%s cookies=%s",
        note,
        str(request.url),
        request.headers.get("host"),
        list(request.session.keys()),
        cookie_names,
    )


def ensure_client(client_id: str, redirect_uri: str) -> sqlite3.Row:
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM clients WHERE client_id = ? AND redirect_uri = ?",
        (client_id, redirect_uri),
    )
    row = cur.fetchone()
    conn.close()
    if row is None:
        raise HTTPException(status_code=400, detail="Invalid client or redirect_uri")
    if row["active"] == 0:
        raise HTTPException(status_code=400, detail="Client is disabled")
    return row


def require_auth_login(request: Request) -> Optional[RedirectResponse]:
    if not get_current_user_id(request):
        next_url = quote(str(request.url), safe="")
        return RedirectResponse(f"/login?next={next_url}", status_code=302)
    return None


def query_clients(redirect_uri: Optional[str] = None) -> list[sqlite3.Row]:
    conn = get_db()
    cur = conn.cursor()
    if redirect_uri:
        cur.execute(
            "SELECT id, client_id, client_secret, redirect_uri, name, active FROM clients WHERE redirect_uri = ? ORDER BY id ASC",
            (redirect_uri,),
        )
    else:
        cur.execute(
            "SELECT id, client_id, client_secret, redirect_uri, name, active FROM clients ORDER BY id ASC"
        )
    rows = cur.fetchall()
    conn.close()
    return rows


def generate_code() -> str:
    return secrets.token_urlsafe(32)


def generate_token() -> str:
    return secrets.token_urlsafe(48)


def build_auth_redirect(redirect_uri: str, code: Optional[str] = None, state: Optional[str] = None, error: Optional[str] = None) -> str:
    params = []
    if code:
        params.append(f"code={code}")
    if error:
        params.append(f"error={error}")
    if state:
        params.append(f"state={state}")
    if not params:
        return redirect_uri
    return f"{redirect_uri}?{'&'.join(params)}"


def issue_auth_code(user_id: int, client_id: str, redirect_uri: str, scope: str, state: Optional[str]) -> RedirectResponse:
    code = generate_code()
    expires_at = int(time.time()) + 300
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO auth_codes (code, user_id, client_id, redirect_uri, scope, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        (code, user_id, client_id, redirect_uri, scope, expires_at),
    )
    conn.commit()
    conn.close()
    return RedirectResponse(build_auth_redirect(redirect_uri, code=code, state=state), status_code=302)


# ----------------- Views -----------------

@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    user_id = get_current_user_id(request)
    if user_id:
        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))
        user = cur.fetchone()
        conn.close()
        name = user["display_name"] if user else "Unknown"
        body = f"""
        <div class="card">
            <div class="badge">AUTHORITY</div>
            <h1>Auth Server</h1>
            <p class="muted">Central Identity Hub</p>
            <div class="divider"></div>
            <p>Logged in as <strong>{name}</strong></p>
            <a class="btn" href="/admin/clients">Open Admin</a>
            <a class="btn" href="/logout">Logout</a>
        </div>
        """
    else:
        body = """
        <div class="card">
            <div class="badge">AUTHORITY</div>
            <h1>Auth Server</h1>
            <p class="muted">Central Identity Hub</p>
            <div class="divider"></div>
            <p>Not logged in.</p>
            <a class="btn" href="/login">Login</a>
        </div>
        """
    return HTMLResponse(render_page("Auth Server", body, accent="#5D2E2E"))


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = "/"):
    log_request_context(request, "login_form")
    body = f"""
    <div class="card">
        <div class="badge">SECURE LOGIN</div>
        <h1>Sign In</h1>
        <p class="muted">Authorize access for connected applications.</p>
        <form method="post" action="/login" class="form">
            <input type="hidden" name="next" value="{next}">
            <label>
                <span>Username</span>
                <input name="username" placeholder="alice" />
            </label>
            <label>
                <span>Password</span>
                <input type="password" name="password" placeholder="123" />
            </label>
            <button class="btn" type="submit">Login</button>
        </form>
    </div>
    """
    return HTMLResponse(render_page("Auth Login", body, accent="#5D2E2E"))


@app.post("/login")
def login_action(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form("/"),
):
    log_request_context(request, "login_action")
    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM users WHERE username = ? AND password = ?",
        (username, password),
    )
    user = cur.fetchone()
    conn.close()
    if user is None:
        return HTMLResponse(
            render_page(
                "Auth Login",
                "<div class=\"card\"><h1>Invalid credentials</h1><p><a class=\"btn\" href=\"/login\">Try again</a></p></div>",
                accent="#5D2E2E",
            ),
            status_code=401,
        )
    request.session["user_id"] = user["id"]
    return RedirectResponse(sanitize_next(next), status_code=302)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=302)


# ----------------- Admin -----------------


@app.get("/admin")
def admin_root():
    return RedirectResponse("/admin/clients", status_code=302)


@app.get("/admin/clients", response_class=HTMLResponse)
def admin_clients_page(request: Request):
    gate = require_auth_login(request)
    if gate:
        return gate
    clients = query_clients()
    rows_html = ""
    for row in clients:
        active_text = "Active" if row["active"] else "Disabled"
        toggle_text = "Disable" if row["active"] else "Enable"
        rows_html += f"""
        <tr>
            <td>{row["id"]}</td>
            <td>{row["name"]}</td>
            <td><code>{row["client_id"]}</code></td>
            <td><code>{row["client_secret"]}</code></td>
            <td><code>{row["redirect_uri"]}</code></td>
            <td>{active_text}</td>
            <td>
                <form method="post" action="/admin/clients/{row["id"]}/toggle">
                    <button class="btn btn-small" type="submit">{toggle_text}</button>
                </form>
            </td>
        </tr>
        """

    body = f"""
    <div class="card card-wide">
        <div class="badge">ADMIN</div>
        <h1>Client Registry</h1>
        <p class="muted">Manage OAuth/OIDC client applications.</p>
        <div class="divider"></div>
        <form method="post" action="/admin/clients" class="form">
            <label><span>Name</span><input name="name" required placeholder="Mock App Alpha"/></label>
            <label><span>Client ID</span><input name="client_id" required placeholder="mock_alpha"/></label>
            <label><span>Client Secret</span><input name="client_secret" required placeholder="secret_alpha"/></label>
            <label><span>Redirect URI</span><input name="redirect_uri" required placeholder="http://localhost:8010/auth/callback"/></label>
            <button class="btn" type="submit">Add Client</button>
        </form>
        <div class="divider"></div>
        <table>
            <thead>
                <tr><th>ID</th><th>Name</th><th>Client ID</th><th>Client Secret</th><th>Redirect URI</th><th>Status</th><th>Action</th></tr>
            </thead>
            <tbody>{rows_html}</tbody>
        </table>
    </div>
    """
    return HTMLResponse(render_page("Admin Clients", body, accent="#5D2E2E"))


@app.post("/admin/clients")
def admin_create_client(
    request: Request,
    name: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...),
    redirect_uri: str = Form(...),
):
    gate = require_auth_login(request)
    if gate:
        return gate
    conn = get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO clients (client_id, client_secret, redirect_uri, name, active) VALUES (?, ?, ?, ?, 1)",
            (client_id.strip(), client_secret.strip(), redirect_uri.strip(), name.strip()),
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="client_id already exists")
    conn.close()
    return RedirectResponse("/admin/clients", status_code=302)


@app.post("/admin/clients/{client_row_id}/toggle")
def admin_toggle_client(request: Request, client_row_id: int):
    gate = require_auth_login(request)
    if gate:
        return gate
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT active FROM clients WHERE id = ?", (client_row_id,))
    row = cur.fetchone()
    if row is None:
        conn.close()
        raise HTTPException(status_code=404, detail="client not found")
    next_active = 0 if row["active"] else 1
    cur.execute("UPDATE clients SET active = ? WHERE id = ?", (next_active, client_row_id))
    conn.commit()
    conn.close()
    return RedirectResponse("/admin/clients", status_code=302)


@app.get("/admin/api/clients")
def admin_list_clients_api(
    redirect_uri: Optional[str] = Query(default=None),
    include_secret: bool = Query(default=False),
):
    rows = query_clients(redirect_uri=redirect_uri)
    payload = []
    for row in rows:
        item = {
            "id": row["id"],
            "name": row["name"],
            "client_id": row["client_id"],
            "redirect_uri": row["redirect_uri"],
            "active": bool(row["active"]),
        }
        if include_secret:
            item["client_secret"] = row["client_secret"]
        payload.append(item)
    return {"clients": payload}


# ----------------- OAuth -----------------

@app.get("/oauth/authorize")
def oauth_authorize(
    request: Request,
    response_type: str,
    client_id: str,
    redirect_uri: str,
    scope: str = "openid profile",
    state: Optional[str] = None,
):
    log_request_context(request, "oauth_authorize")
    if response_type != "code":
        raise HTTPException(status_code=400, detail="Unsupported response_type")

    ensure_client(client_id, redirect_uri)

    user_id = get_current_user_id(request)
    if not user_id:
        next_url = str(request.url)
        return RedirectResponse(f"/login?next={quote(next_url, safe='')}", status_code=302)

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT username, display_name FROM users WHERE id = ?", (user_id,))
    user = cur.fetchone()
    conn.close()
    client_name = html.escape(ensure_client(client_id, redirect_uri)["name"])
    user_display_name = html.escape(user["display_name"] if user else "Unknown User")
    user_name = html.escape(user["username"] if user else "unknown")
    body = f"""
    <div class="card">
        <div class="badge">AUTH CONSENT</div>
        <h1>Authorize Access</h1>
        <p class="muted">Confirm sign-in for this client application.</p>
        <div class="divider"></div>
        <div class="identity-row">
            <div class="avatar">{user_display_name[:1]}</div>
            <div>
                <p><strong>{user_display_name}</strong></p>
                <p class="muted">@{user_name}</p>
            </div>
        </div>
        <div class="divider"></div>
        <p><strong>Application:</strong> {client_name}</p>
        <p><strong>Client ID:</strong> <code>{html.escape(client_id)}</code></p>
        <p><strong>Requested scope:</strong> <code>{html.escape(scope)}</code></p>
        <form method="post" action="/oauth/authorize/decision" class="form">
            <input type="hidden" name="client_id" value="{html.escape(client_id)}" />
            <input type="hidden" name="redirect_uri" value="{html.escape(redirect_uri)}" />
            <input type="hidden" name="scope" value="{html.escape(scope)}" />
            <input type="hidden" name="state" value="{html.escape(state or '')}" />
            <div class="inline-actions">
                <button class="btn" type="submit" name="action" value="approve">Continue as {user_display_name}</button>
                <button class="btn btn-ghost" type="submit" name="action" value="deny">Cancel</button>
            </div>
        </form>
    </div>
    """
    return HTMLResponse(render_page("Authorize Access", body, accent="#5D2E2E"))


@app.post("/oauth/authorize/decision")
def oauth_authorize_decision(
    request: Request,
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: str = Form("openid profile"),
    state: Optional[str] = Form(None),
    action: str = Form(...),
):
    ensure_client(client_id, redirect_uri)
    user_id = get_current_user_id(request)
    if not user_id:
        return RedirectResponse(f"/login?next={quote(str(request.url), safe='')}", status_code=302)
    if action == "deny":
        return RedirectResponse(build_auth_redirect(redirect_uri, state=state, error="access_denied"), status_code=302)
    return issue_auth_code(user_id=user_id, client_id=client_id, redirect_uri=redirect_uri, scope=scope, state=state)


@app.post("/oauth/token")
def oauth_token(
    grant_type: str = Form(...),
    code: str = Form(None),
    redirect_uri: str = Form(...),
    client_id: str = Form(...),
    client_secret: str = Form(...),
):
    logger.info(
        "oauth_token | client_id=%s redirect_uri=%s grant_type=%s",
        client_id,
        redirect_uri,
        grant_type,
    )
    if grant_type != "authorization_code":
        raise HTTPException(status_code=400, detail="Unsupported grant_type")

    conn = get_db()
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM clients WHERE client_id = ? AND client_secret = ?",
        (client_id, client_secret),
    )
    client = cur.fetchone()
    if client is None:
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid client credentials")

    cur.execute(
        "SELECT * FROM auth_codes WHERE code = ?",
        (code,),
    )
    row = cur.fetchone()
    if row is None:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid code")
    if row["used"] == 1:
        conn.close()
        raise HTTPException(status_code=400, detail="Code already used")
    if row["redirect_uri"] != redirect_uri:
        conn.close()
        raise HTTPException(status_code=400, detail="redirect_uri mismatch")
    if row["client_id"] != client_id:
        conn.close()
        raise HTTPException(status_code=400, detail="client_id mismatch")
    if row["expires_at"] < int(time.time()):
        conn.close()
        raise HTTPException(status_code=400, detail="Code expired")

    access_token = generate_token()
    now = int(time.time())
    expires_at = now + 3600
    cur.execute(
        "INSERT INTO access_tokens (token, user_id, client_id, scope, expires_at) VALUES (?, ?, ?, ?, ?)",
        (access_token, row["user_id"], client_id, row["scope"], expires_at),
    )
    cur.execute(
        "UPDATE auth_codes SET used = 1 WHERE code = ?",
        (code,),
    )
    cur.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],))
    user = cur.fetchone()
    conn.commit()
    conn.close()

    response = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "scope": row["scope"],
    }
    if "openid" in row["scope"].split():
        id_payload = {
            "iss": ISSUER,
            "sub": str(user["id"]),
            "aud": client_id,
            "exp": expires_at,
            "iat": now,
            "name": user["display_name"],
            "preferred_username": user["username"],
        }
        response["id_token"] = jwt.encode(
            id_payload,
            PRIVATE_KEY,
            algorithm="RS256",
            headers={"kid": KEY_ID},
        )
        logger.info("id_token_issued | sub=%s aud=%s kid=%s", id_payload["sub"], id_payload["aud"], KEY_ID)
    return response


@app.get("/userinfo")
def userinfo(request: Request):
    auth = request.headers.get("authorization")
    if not auth or not auth.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing token")
    token = auth.split(" ", 1)[1]

    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT * FROM access_tokens WHERE token = ?", (token,))
    token_row = cur.fetchone()
    if token_row is None:
        conn.close()
        raise HTTPException(status_code=401, detail="Invalid token")
    if token_row["expires_at"] < int(time.time()):
        conn.close()
        raise HTTPException(status_code=401, detail="Token expired")

    cur.execute("SELECT * FROM users WHERE id = ?", (token_row["user_id"],))
    user = cur.fetchone()
    conn.close()
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")

    return {
        "sub": str(user["id"]),
        "preferred_username": user["username"],
        "name": user["display_name"],
    }


@app.get("/.well-known/openid-configuration")
def openid_configuration():
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/oauth/authorize",
        "token_endpoint": f"{ISSUER}/oauth/token",
        "userinfo_endpoint": f"{ISSUER}/userinfo",
        "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile"],
    }


@app.get("/.well-known/jwks.json")
def jwks():
    numbers = PUBLIC_KEY.public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": KEY_ID,
                "n": b64url_uint(numbers.n),
                "e": b64url_uint(numbers.e),
            }
        ]
    }


def render_page(title: str, body: str, accent: str) -> str:
    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>{title}</title>
        <link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:wght@500;600&family=Fira+Sans:wght@400;600&display=swap" rel="stylesheet">
        <style>
            :root {{
                --accent: {accent};
                --ink: #1a1a1a;
                --muted: #5d5d5d;
                --paper: #f6f2ee;
                --veil: rgba(255, 255, 255, 0.8);
            }}
            * {{ box-sizing: border-box; }}
            body {{
                margin: 0;
                font-family: "Fira Sans", sans-serif;
                color: var(--ink);
                background: radial-gradient(circle at 20% 20%, #ffffff 0%, #f1e6de 45%, #e9d2c4 100%);
                min-height: 100vh;
                display: grid;
                place-items: center;
                padding: 40px 20px;
            }}
            .card {{
                width: min(560px, 92vw);
                background: var(--veil);
                border: 1px solid rgba(0,0,0,0.08);
                box-shadow: 0 24px 60px rgba(0,0,0,0.12);
                padding: 36px;
                border-radius: 20px;
                backdrop-filter: blur(6px);
            }}
            .card-wide {{
                width: min(1100px, 96vw);
            }}
            h1 {{
                font-family: "Cormorant Garamond", serif;
                font-size: 40px;
                margin: 6px 0 8px;
                letter-spacing: 0.5px;
            }}
            .muted {{
                color: var(--muted);
                margin-top: 0;
            }}
            .badge {{
                display: inline-block;
                font-size: 12px;
                letter-spacing: 2px;
                text-transform: uppercase;
                color: var(--accent);
                border: 1px solid var(--accent);
                padding: 6px 10px;
                border-radius: 999px;
            }}
            .divider {{
                height: 1px;
                background: rgba(0,0,0,0.08);
                margin: 18px 0;
            }}
            .form {{
                display: grid;
                gap: 14px;
                margin-top: 18px;
            }}
            label {{
                display: grid;
                gap: 8px;
                font-weight: 600;
            }}
            input {{
                padding: 12px 14px;
                border-radius: 12px;
                border: 1px solid rgba(0,0,0,0.15);
                font-size: 16px;
                background: #fff;
            }}
            .btn {{
                display: inline-flex;
                align-items: center;
                justify-content: center;
                padding: 12px 18px;
                background: var(--accent);
                color: white;
                border-radius: 12px;
                text-decoration: none;
                font-weight: 600;
                border: none;
                cursor: pointer;
                margin-top: 10px;
                box-shadow: 0 12px 24px rgba(0,0,0,0.18);
            }}
            .btn-ghost {{
                background: transparent;
                color: var(--accent);
                border: 1px solid var(--accent);
                box-shadow: none;
            }}
            .btn-small {{
                padding: 8px 12px;
                margin-top: 0;
                box-shadow: none;
            }}
            .identity-row {{
                display: flex;
                align-items: center;
                gap: 12px;
            }}
            .inline-actions {{
                display: flex;
                gap: 12px;
                flex-wrap: wrap;
            }}
            .avatar {{
                width: 42px;
                height: 42px;
                border-radius: 50%;
                display: grid;
                place-items: center;
                font-weight: 700;
                background: rgba(93,46,46,0.12);
                color: var(--accent);
            }}
            code {{
                background: rgba(0,0,0,0.06);
                padding: 2px 6px;
                border-radius: 6px;
                font-size: 12px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                font-size: 14px;
            }}
            th, td {{
                border-bottom: 1px solid rgba(0,0,0,0.08);
                text-align: left;
                padding: 10px 8px;
                vertical-align: middle;
            }}
        </style>
    </head>
    <body>
        {body}
    </body>
    </html>
    """


def sanitize_next(next_url: str) -> str:
    if next_url.startswith("/") or next_url.startswith(ISSUER):
        return next_url
    return "/"
