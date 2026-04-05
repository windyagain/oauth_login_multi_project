# OAuth SSO Demo (FastAPI)

This workspace contains:
- `auth_server`: authorization server (login + OAuth endpoints)
- `client_a`: Project A (OAuth client)
- `client_b`: Project B (OAuth client)
- `client_mock`: mock client for testing multiple registered apps

## Quick Start

1. Create a virtualenv and install deps:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

2. Run auth server:

```bash
uvicorn auth_server.main:app --port 8000 --reload
```

3. Run client A:

```bash
uvicorn client_a.main:app --port 8001 --reload
```

4. Run client B:

```bash
uvicorn client_b.main:app --port 8002 --reload
```

5. Run client mock:

```bash
uvicorn client_mock.main:app --port 8010 --reload
```

## One-Command Start (background)

```bash
uvicorn auth_server.main:app --port 8000 --reload &
uvicorn client_a.main:app --port 8001 --reload &
uvicorn client_b.main:app --port 8002 --reload &
uvicorn client_mock.main:app --port 8010 --reload &
```

## Test Flow

1. Open `http://localhost:8000` and login with:
   - username: `alice`
   - password: `123`
2. Open `http://localhost:8001` and click "Login with Auth Server".
3. Open `http://localhost:8002` and click "Login with Auth Server".
   - Because you are already logged in at the auth server, B will log in without re-entering credentials.

## OIDC Endpoints

- Discovery: `http://localhost:8000/.well-known/openid-configuration`
- JWKS: `http://localhost:8000/.well-known/jwks.json`

## Admin + Mock Flow

1. Login auth server: `http://localhost:8000`
2. Open admin page: `http://localhost:8000/admin/clients`
3. Add a new client with redirect URI fixed to:
   - `http://localhost:8010/auth/callback`
4. Open mock client: `http://localhost:8010`
5. Select any registered client and start simulated login

## Notes

- This demo issues `id_token` (JWT) and clients verify it locally using JWKS.
- For production: use HTTPS, PKCE, hashed passwords, CSRF protection, key rotation, and proper session security.
