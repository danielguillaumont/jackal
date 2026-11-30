# Progress

## 2026-11-29 — Bootstrap
- Initial commit, `.gitignore`, `.gitattributes`; private GitHub repo created and `main` pushed.

## 2026-11-29 — M0 Scaffold
- Backend: FastAPI app factory, env-driven settings, SQLModel session, `/health`, Alembic wiring.
- Frontend: Vite + React + TS + Tailwind v4 shell; `/api` proxied to the backend.
- Docker: backend + nginx frontend + one-shot `seed` job; host ports configurable.
- Gates: ruff, black, mypy, pytest green; `docker compose up` serves API + UI.
