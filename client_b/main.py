from __future__ import annotations

import json
import logging
import os
import secrets
from typing import Optional

import httpx
import jwt
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from starlette.middleware.sessions import SessionMiddleware
from jwt.algorithms import RSAAlgorithm

AUTH_SERVER = os.environ.get("AUTH_SERVER", "http://localhost:8000")
ISSUER = os.environ.get("AUTH_ISSUER", AUTH_SERVER)
CLIENT_ID = "client_b"
CLIENT_SECRET = "secret_b"
REDIRECT_URI = "http://localhost:8002/auth/callback"

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("client_b")

app = FastAPI(title="Project B")
app.add_middleware(
    SessionMiddleware,
    secret_key="client-b-secret",
    session_cookie="client_b_session",
)


@app.middleware("http")
async def canonical_host_redirect(request: Request, call_next):
    # Avoid state/session loss when user opens 0.0.0.0 but callback uses localhost.
    if request.url.hostname == "0.0.0.0":
        canonical = request.url.replace(netloc=f"localhost:{request.url.port}")
        return RedirectResponse(str(canonical), status_code=302)
    return await call_next(request)


def get_user(request: Request) -> Optional[dict]:
    return request.session.get("user")


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    user = get_user(request)
    id_claims = request.session.get("id_claims")
    if user:
        claims_block = ""
        if id_claims:
            claims_block = f"""
            <div class="divider"></div>
            <p class="muted">OIDC id_token claims</p>
            <pre class="code">{json.dumps(id_claims, indent=2)}</pre>
            """
        body = f"""
        <div class="card">
            <div class="badge">PROJECT B</div>
            <h1>Atlas Workspace</h1>
            <p class="muted">Client Application</p>
            <div class="divider"></div>
            <p>Logged in as <strong>{user['name']}</strong></p>
            <a class="btn" href="/logout">Logout</a>
            {claims_block}
        </div>
        """
    else:
        body = """
        <div class="card">
            <div class="badge">PROJECT B</div>
            <h1>Atlas Workspace</h1>
            <p class="muted">Client Application</p>
            <div class="divider"></div>
            <p>Not logged in.</p>
            <a class="btn" href="/login">Login with Auth Server</a>
        </div>
        """
    return HTMLResponse(render_page("Project B", body, accent="#0F6B5E"))


@app.get("/login")
def login(request: Request):
    state = secrets.token_urlsafe(16)
    request.session["oauth_state"] = state
    authorize_url = (
        f"{AUTH_SERVER}/oauth/authorize"
        f"?response_type=code&client_id={CLIENT_ID}"
        f"&redirect_uri={REDIRECT_URI}"
        f"&scope=openid%20profile&state={state}"
    )
    return RedirectResponse(authorize_url, status_code=302)


@app.get("/auth/callback")
def auth_callback(request: Request, code: str, state: Optional[str] = None):
    expected_state = request.session.get("oauth_state")
    if state != expected_state:
        logger.info("state_mismatch | expected=%s got=%s", expected_state, state)
        return HTMLResponse("Invalid state", status_code=400)

    token_resp = httpx.post(
        f"{AUTH_SERVER}/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        },
        timeout=5.0,
        trust_env=False,
    )
    if token_resp.status_code != 200:
        return HTMLResponse(render_page("Project B", f"<div class='card'><h1>Token error</h1><p>{token_resp.text}</p></div>", accent="#0F6B5E"), status_code=400)

    token_data = token_resp.json()
    id_token = token_data.get("id_token")
    if id_token:
        try:
            claims = verify_id_token(id_token)
            request.session["user"] = claims
            request.session["id_claims"] = claims
        except Exception as exc:
            return HTMLResponse(render_page("Project B", f"<div class='card'><h1>ID token error</h1><p>{exc}</p></div>", accent="#0F6B5E"), status_code=400)
    else:
        access_token = token_data.get("access_token")
        user_resp = httpx.get(
            f"{AUTH_SERVER}/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=5.0,
            trust_env=False,
        )
        if user_resp.status_code != 200:
            return HTMLResponse(render_page("Project B", f"<div class='card'><h1>Userinfo error</h1><p>{user_resp.text}</p></div>", accent="#0F6B5E"), status_code=400)
        request.session["user"] = user_resp.json()
    return RedirectResponse("/", status_code=302)


@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=302)


def verify_id_token(id_token: str) -> dict:
    config = httpx.get(f"{AUTH_SERVER}/.well-known/openid-configuration", timeout=5.0, trust_env=False).json()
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
        audience=CLIENT_ID,
        issuer=ISSUER,
    )
    logger.info("id_token_verified | sub=%s aud=%s iss=%s", payload.get("sub"), payload.get("aud"), payload.get("iss"))
    return {
        "sub": payload.get("sub"),
        "name": payload.get("name"),
        "preferred_username": payload.get("preferred_username"),
    }


def render_page(title: str, body: str, accent: str) -> str:
    return f"""
    <!doctype html>
    <html lang="en">
    <head>
        <meta charset="utf-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1" />
        <title>{title}</title>
        <link href="https://fonts.googleapis.com/css2?family=Archivo:wght@400;600&family=Ojuju:wght@500;700&display=swap" rel="stylesheet">
        <style>
            :root {{
                --accent: {accent};
                --ink: #0f1310;
                --muted: #4a5b55;
                --paper: #f0f5f2;
            }}
            * {{ box-sizing: border-box; }}
            body {{
                margin: 0;
                font-family: "Archivo", sans-serif;
                color: var(--ink);
                background:
                    radial-gradient(circle at 10% 15%, rgba(15,107,94,0.15), rgba(255,255,255,0)),
                    linear-gradient(140deg, #f4f8f5 0%, #e0ece5 45%, #cfe1d5 100%);
                min-height: 100vh;
                display: grid;
                place-items: center;
                padding: 40px 20px;
            }}
            .card {{
                width: min(560px, 92vw);
                background: rgba(255,255,255,0.9);
                border: 1px solid rgba(0,0,0,0.08);
                box-shadow: 0 24px 60px rgba(9,20,14,0.18);
                padding: 36px;
                border-radius: 22px;
                backdrop-filter: blur(6px);
            }}
            h1 {{
                font-family: "Ojuju", sans-serif;
                font-size: 36px;
                margin: 8px 0 10px;
                text-transform: uppercase;
                letter-spacing: 1px;
            }}
            .muted {{ color: var(--muted); margin: 0; }}
            .badge {{
                display: inline-block;
                font-size: 11px;
                letter-spacing: 2px;
                text-transform: uppercase;
                color: var(--accent);
                border: 1px solid var(--accent);
                padding: 6px 12px;
                border-radius: 999px;
            }}
            .divider {{
                height: 1px;
                background: rgba(0,0,0,0.08);
                margin: 18px 0;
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
                box-shadow: 0 12px 24px rgba(15,107,94,0.28);
            }}
            .code {{
                background: rgba(0,0,0,0.04);
                padding: 12px;
                border-radius: 12px;
                font-size: 12px;
                overflow-x: auto;
            }}
        </style>
    </head>
    <body>
        {body}
    </body>
    </html>
    """
