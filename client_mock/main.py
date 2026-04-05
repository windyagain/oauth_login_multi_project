from __future__ import annotations

import json
import logging
import os
import secrets
from typing import Optional

import httpx
import jwt
from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from jwt.algorithms import RSAAlgorithm
from starlette.middleware.sessions import SessionMiddleware

AUTH_SERVER = os.environ.get("AUTH_SERVER", "http://localhost:8000")
ISSUER = os.environ.get("AUTH_ISSUER", AUTH_SERVER)
REDIRECT_URI = os.environ.get("MOCK_REDIRECT_URI", "http://localhost:8010/auth/callback")
SCOPE = "openid profile"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("client_mock")

app = FastAPI(title="Client Mock")
app.add_middleware(
    SessionMiddleware,
    secret_key="client-mock-secret",
    session_cookie="client_mock_session",
)


def fetch_clients() -> list[dict]:
    url = f"{AUTH_SERVER}/admin/api/clients"
    resp = httpx.get(
        url,
        params={"redirect_uri": REDIRECT_URI, "include_secret": "true"},
        timeout=5.0,
        trust_env=False,
    )
    resp.raise_for_status()
    rows = resp.json().get("clients", [])
    return [row for row in rows if row.get("active")]


def get_selected_client(request: Request) -> Optional[dict]:
    return request.session.get("selected_client")


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    try:
        clients = fetch_clients()
        load_error = None
    except Exception as exc:
        clients = []
        load_error = str(exc)

    user = request.session.get("user")
    id_claims = request.session.get("id_claims")
    selected = get_selected_client(request)

    options = ""
    for c in clients:
        options += f"<option value=\"{c['client_id']}\">{c['name']} ({c['client_id']})</option>"

    selected_block = ""
    if selected:
        selected_block = (
            f"<p><strong>当前模拟应用:</strong> {selected['name']} "
            f"(<code>{selected['client_id']}</code>)</p>"
        )

    claims_block = ""
    if id_claims:
        claims_block = f"""
        <div class="divider"></div>
        <p class="muted">OIDC id_token claims</p>
        <pre class="code">{json.dumps(id_claims, indent=2)}</pre>
        """

    error_block = ""
    if load_error:
        error_block = f"<p style='color:#8d2f2f;'><strong>加载客户端失败:</strong> {load_error}</p>"

    if user:
        body = f"""
        <div class="card card-wide">
            <div class="badge">MOCK CLIENT</div>
            <h1>Client Mock Console</h1>
            <p class="muted">模拟任意已接入应用发起 OAuth/OIDC 登录</p>
            <div class="divider"></div>
            {selected_block}
            <p>当前登录用户：<strong>{user.get('name')}</strong></p>
            <a class="btn" href="/logout">Logout</a>
            {claims_block}
            <div class="divider"></div>
            <form method="post" action="/simulate/start" class="form-inline">
                <label>切换应用</label>
                <select name="client_id" required>{options}</select>
                <button class="btn" type="submit">重新模拟登录</button>
            </form>
            {error_block}
        </div>
        """
    else:
        body = f"""
        <div class="card card-wide">
            <div class="badge">MOCK CLIENT</div>
            <h1>Client Mock Console</h1>
            <p class="muted">固定回调地址：<code>{REDIRECT_URI}</code></p>
            <p class="muted">选择一个已注册应用，模拟该应用发起登录。</p>
            <div class="divider"></div>
            <form method="post" action="/simulate/start" class="form-inline">
                <label>选择应用</label>
                <select name="client_id" required>{options}</select>
                <button class="btn" type="submit">开始模拟登录</button>
            </form>
            {error_block}
        </div>
        """

    return HTMLResponse(render_page("Client Mock", body, accent="#7A3E1F"))


@app.post("/simulate/start")
def simulate_start(request: Request, client_id: str = Form(...)):
    try:
        clients = fetch_clients()
    except Exception as exc:
        return HTMLResponse(
            render_page(
                "Client Mock",
                f"<div class='card'><h1>加载客户端失败</h1><p>{exc}</p></div>",
                accent="#7A3E1F",
            ),
            status_code=500,
        )

    selected = next((c for c in clients if c["client_id"] == client_id), None)
    if selected is None:
        return HTMLResponse(
            render_page(
                "Client Mock",
                "<div class='card'><h1>无效 client_id</h1><p>请回到首页重新选择应用。</p></div>",
                accent="#7A3E1F",
            ),
            status_code=400,
        )

    state = secrets.token_urlsafe(16)
    request.session["oauth_state"] = state
    request.session["selected_client"] = selected

    authorize_url = (
        f"{AUTH_SERVER}/oauth/authorize"
        f"?response_type=code&client_id={selected['client_id']}"
        f"&redirect_uri={REDIRECT_URI}"
        f"&scope=openid%20profile&state={state}"
    )
    return RedirectResponse(authorize_url, status_code=302)


@app.get("/auth/callback")
def auth_callback(request: Request, code: str, state: Optional[str] = None):
    expected_state = request.session.get("oauth_state")
    if state != expected_state:
        return HTMLResponse("Invalid state", status_code=400)

    selected = get_selected_client(request)
    if not selected:
        return HTMLResponse("Missing selected client context", status_code=400)

    token_resp = httpx.post(
        f"{AUTH_SERVER}/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": selected["client_id"],
            "client_secret": selected["client_secret"],
        },
        timeout=5.0,
        trust_env=False,
    )
    if token_resp.status_code != 200:
        return HTMLResponse(
            render_page(
                "Client Mock",
                f"<div class='card'><h1>Token error</h1><p>{token_resp.text}</p></div>",
                accent="#7A3E1F",
            ),
            status_code=400,
        )

    token_data = token_resp.json()
    request.session["token_data"] = token_data

    id_token = token_data.get("id_token")
    if id_token:
        claims = verify_id_token(id_token, selected["client_id"])
        request.session["id_claims"] = claims
        request.session["user"] = {
            "sub": claims.get("sub"),
            "name": claims.get("name"),
            "preferred_username": claims.get("preferred_username"),
        }
        logger.info(
            "mock_id_token_verified | client_id=%s sub=%s",
            selected["client_id"],
            claims.get("sub"),
        )
    else:
        request.session["id_claims"] = None
        request.session["user"] = None

    return RedirectResponse("/", status_code=302)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=302)


def verify_id_token(id_token: str, client_id: str) -> dict:
    config = httpx.get(
        f"{AUTH_SERVER}/.well-known/openid-configuration", timeout=5.0, trust_env=False
    ).json()
    jwks_uri = config["jwks_uri"]
    jwks = httpx.get(jwks_uri, timeout=5.0, trust_env=False).json()

    headers = jwt.get_unverified_header(id_token)
    jwk = next((k for k in jwks["keys"] if k["kid"] == headers.get("kid")), None)
    if jwk is None:
        raise ValueError("No matching JWK")
    public_key = RSAAlgorithm.from_jwk(json.dumps(jwk))

    payload = jwt.decode(
        id_token,
        public_key,
        algorithms=["RS256"],
        audience=client_id,
        issuer=ISSUER,
    )
    return payload


def render_page(title: str, body: str, accent: str) -> str:
    return f"""
    <!doctype html>
    <html lang="zh-CN">
    <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>{title}</title>
        <link href="https://fonts.googleapis.com/css2?family=DM+Serif+Display&family=IBM+Plex+Sans:wght@400;600&display=swap" rel="stylesheet">
        <style>
            :root {{
                --accent: {accent};
                --ink: #161616;
                --muted: #4f4f4f;
            }}
            * {{ box-sizing: border-box; }}
            body {{
                margin: 0;
                font-family: "IBM Plex Sans", sans-serif;
                color: var(--ink);
                background: linear-gradient(140deg, #fff8f2 0%, #f2e0d1 45%, #e2c3aa 100%);
                min-height: 100vh;
                display: grid;
                place-items: center;
                padding: 40px 20px;
            }}
            .card {{
                width: min(720px, 96vw);
                background: rgba(255,255,255,0.9);
                border: 1px solid rgba(0,0,0,0.08);
                border-radius: 22px;
                box-shadow: 0 24px 60px rgba(0,0,0,0.16);
                padding: 32px;
            }}
            .card-wide {{ width: min(960px, 96vw); }}
            h1 {{
                margin: 8px 0 10px;
                font-family: "DM Serif Display", serif;
                font-size: 42px;
            }}
            .muted {{ color: var(--muted); margin: 0 0 8px; }}
            .badge {{
                display: inline-block;
                font-size: 11px;
                letter-spacing: 2px;
                text-transform: uppercase;
                color: var(--accent);
                border: 1px solid var(--accent);
                border-radius: 999px;
                padding: 6px 10px;
            }}
            .divider {{ height: 1px; background: rgba(0,0,0,0.08); margin: 16px 0; }}
            .btn {{
                display: inline-flex;
                align-items: center;
                justify-content: center;
                padding: 12px 18px;
                border-radius: 12px;
                border: none;
                text-decoration: none;
                background: var(--accent);
                color: white;
                font-weight: 600;
                cursor: pointer;
            }}
            .form-inline {{
                display: grid;
                gap: 10px;
                align-items: center;
                max-width: 700px;
            }}
            select {{
                padding: 12px;
                border-radius: 12px;
                border: 1px solid rgba(0,0,0,0.18);
                font-size: 14px;
            }}
            code {{
                background: rgba(0,0,0,0.06);
                padding: 2px 6px;
                border-radius: 6px;
            }}
            .code {{
                background: rgba(0,0,0,0.05);
                padding: 12px;
                border-radius: 12px;
                overflow-x: auto;
                font-size: 12px;
            }}
        </style>
    </head>
    <body>
        {body}
    </body>
    </html>
    """
