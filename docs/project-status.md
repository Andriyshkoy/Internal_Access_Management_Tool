# Project Status And Demo Readiness

Last updated: 2026-05-29

## Current State

AccessHub is a working production-like MVP, not a static mockup. The repo contains:

- FastAPI and SQLAlchemy backend with PostgreSQL/SQLite support for local validation.
- React, TypeScript and Vite frontend.
- Docker Compose demo stack with Postgres, backend and frontend.
- Seeded demo data for six roles.
- Documentation for product concept, architecture, security model, deployment, future features and demo presentation.

The strongest implemented areas are access request approval, provisioning jobs, temporary access handling, revocation requests, access review campaigns, manual tasks, in-app notifications, audit export/integrity checks, session-aware auth and the internal encrypted vault workflow.

## Verified Locally

Run these before a demo or handoff:

```bash
docker compose config --quiet
(cd backend && ../.venv/bin/python -m ruff check .)
(cd frontend && npm run lint)
(cd frontend && npm run typecheck)
(cd frontend && npm run build)
```

Full backend tests are in `backend/tests/test_accesshub.py`. They are broad and useful for regression checks, but can take longer than the frontend checks:

```bash
(cd backend && ../.venv/bin/python -m pytest)
```

## Demo Entry Point

Use the normal local flow:

```bash
cp .env.example .env
docker compose up --build
```

Then open:

- Frontend: http://localhost:5173
- Backend API: http://localhost:8000
- OpenAPI: http://localhost:8000/docs

If local PostgreSQL or another app already uses the default ports, set `POSTGRES_PORT`, `BACKEND_PORT`, `FRONTEND_PORT`, `VITE_API_BASE_URL` and `CORS_ORIGINS` in `.env`. For example:

```bash
POSTGRES_PORT=5433 \
BACKEND_PORT=8001 \
FRONTEND_PORT=5174 \
VITE_API_BASE_URL=http://localhost:8001 \
CORS_ORIGINS='["http://localhost:5174","http://127.0.0.1:5174"]' \
docker compose up --build
```

Demo users use password `demo123` only in local demo password mode.

## Presentation Path

The shortest reliable demo path is:

1. Log in as `admin@accesshub.local`.
2. Show dashboard, session/MFA chips, notifications and risk counters.
3. Create or inspect an access request and show policy route/next step.
4. Approve and run/complete the provisioning job.
5. Show resulting access grant and temporary access filters.
6. Create/approve/execute a revocation request or complete a linked manual task.
7. Show access review campaign decisions.
8. Reveal and rotate a vault secret with reason and acknowledgement.
9. Show audit filters, export and integrity check.
10. Log in as `auditor@accesshub.local` and confirm read-only behavior.

For the longer scripted version, use `README.md` and `docs/software-presentation.md`.

## Known MVP Boundaries

- Mock OIDC is readiness/demo only. It is a client-submitted mock callback for existing active employees, not a production IdP integration.
- Demo password users and demo secrets must stay local-only.
- There is no rate limiting or account lockout yet.
- The employee directory, service catalog and high-level dashboard are broad authenticated views by MVP design.
- Startup migrations are custom helper code, not Alembic migrations.
- Provisioning, revocation, notification delivery and vault rotation are internal/demo workflows unless external connectors are added.
- Audit integrity is application-level hash-chain verification, not WORM/SIEM/notarized evidence.

## Cleanup Notes

Ignored generated directories may exist after local work:

- `.venv/`
- `frontend/node_modules/`
- `frontend/dist/`
- `.ruff_cache/`
- `.pytest_cache/`
- `__pycache__/`
- `*.egg-info/`

Only source, docs and configuration files should be committed. Generated dependency directories should remain ignored.

## Best Next Improvements

1. Add basic login throttling or lockout for demo password mode.
2. Split the large frontend `App.tsx` into feature components once current behavior is frozen.
3. Add Playwright smoke tests for the 5-7 minute demo script.
4. Move schema evolution to Alembic before real shared environments.
5. Add production-safe config profile checks that reject demo auth/data outside local/demo environments.
