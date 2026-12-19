# Passwordless-Authentication-System

AccessHub is a passkey-based, passwordless authentication and access-management platform. This repository holds the two applications:

- `backend/` — FastAPI API, PostgreSQL with row-level security, Keycloak integration, Alembic migrations, and tests.
- `frontend/` — React + Vite passkey portal (admin, account, privileged-access and invitation pages).

## Prerequisites

- Python 3.11+
- Node.js 20+ and npm
- Docker with Docker Compose

## Local setup

1. Create the local environment file. It holds generated secrets and is git-ignored:

   ```bash
   python scripts/generate_dev_env.py
   # later, when .env.example gains variables:
   python scripts/generate_dev_env.py --add-missing
   ```

2. Start the stack (PostgreSQL, Keycloak, Mailpit, API, and the one-shot database migration):

   ```bash
   docker compose up --build
   ```

   Exposed addresses: API `http://localhost:8010`, Keycloak `http://localhost:8080`, portal `http://localhost:5173`.

3. Configure Keycloak from the project root with the backend virtualenv. The script shows a plan first; `--apply` applies it:

   ```bash
   backend/.venv/Scripts/python scripts/keycloak_setup.py
   backend/.venv/Scripts/python scripts/keycloak_setup.py --apply
   ```

   Use `scripts/keycloak_setup.py --help` for additional options (including demo applications).

## Backend development

```bash
cd backend
python -m venv .venv
.venv\Scripts\activate          # Windows; macOS/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
pytest                          # unit tests: fast, no Docker required
```

Integration, browser E2E and real-portal suites are opt-in and need the Docker stack; see `backend/pyproject.toml` for the pytest markers (`integration`, `e2e`, `portal_e2e`).

## Frontend development

```bash
cd frontend
npm ci
npm run dev                     # http://localhost:5173
npm test                        # Vitest suite
npm run build                   # production build
```

Public settings come from `PORTAL_API_URL`, `PORTAL_KEYCLOAK_URL`, `PORTAL_KEYCLOAK_REALM` and `PORTAL_OIDC_CLIENT_ID`. In development they default to the local stack above (see `frontend/portal-env.ts`); a production build requires them explicitly.

## Security notes

- `.env`, `.env.*`, private keys and generated files are ignored. Only `.env.example`, containing `__GENERATE__` placeholders, is committed.
- Never commit real secrets, `node_modules`, `.venv` or build output.
