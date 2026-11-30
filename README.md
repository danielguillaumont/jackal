# Jackal

> An authorization-gated, purple-team-native social-engineering engagement platform
> (OSINT, persona lifecycle, phishing/vishing simulation, deepfake-detection training), mapped to MITRE ATT&CK.

Jackal runs an **authorized** human-focused offensive engagement end to end:

**recon → legend → campaign → detection mirror → debrief**

with provable authorization (the *Commission*) at its spine and a tamper-evident, hash-chained audit log
recording every operational action. The red operator and the blue hunter ("Bianca") work in the same room.

## What Jackal will not do (by design)

These are hard architectural constraints, enforced by tests:

- **No credential or secret capture.** A simulated "click" lands on a static awareness/training page with no
  input fields and no capture endpoint. Only engagement events (`sent`, `opened`, `clicked`, `reported`,
  `trained`) are recorded.
- **No cloning of real people.** The deepfake/vishing module is detection + training only, using bundled
  synthetic samples. No voice cloning, face swap, or likeness generation.
- **Personas are fictional.** There is no import path for real identities or documents.
- **No live exploitation payloads, C2, or MFA-bypass proxying.** Jackal orchestrates and simulates.
- **Nothing operational runs without a signed Commission** covering the target, channel, and time window.
  Refusals are explicit and audited.

## Quick start

```bash
cp .env.example .env            # optional; all defaults are offline-safe
docker compose up --build       # API on :8000, UI on :8080
docker compose run --rm seed    # load the fictional "Grey Holdings" engagement
```

If port 8080 is taken, set `JACKAL_UI_PORT` (e.g. `JACKAL_UI_PORT=8088 docker compose up`).

### Local development

```bash
cd backend && python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]"
uvicorn app.main:app --reload
pytest && ruff check . && black --check . && mypy app

cd frontend && npm install && npm run dev   # http://localhost:5173, proxies /api to :8000
```

## Status

See [`PROGRESS.md`](PROGRESS.md) and [`JACKAL_BUILD_PLAN.md`](JACKAL_BUILD_PLAN.md).
