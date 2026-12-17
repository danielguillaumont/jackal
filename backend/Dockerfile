FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/backend

# Installed against the lock file, so an image built from a tag has the dependencies it was
# tested with.
COPY backend/pyproject.toml backend/constraints.txt ./
COPY backend/app ./app
RUN pip install --no-cache-dir ".[postgres]" -c constraints.txt

COPY backend/alembic.ini ./
COPY backend/alembic ./alembic
COPY fixtures /srv/fixtures
COPY scripts /srv/scripts

# Run as an unprivileged user; /data holds the SQLite file in the demo.
RUN useradd --system --uid 10001 --home-dir /srv jackal && mkdir -p /data && chown jackal /data
USER 10001

ENV JACKAL_FIXTURES_DIR=/srv/fixtures \
    JACKAL_DATABASE_URL=sqlite:////data/jackal.db

EXPOSE 8000
# The demo migrates on start. A Kubernetes deployment runs `alembic upgrade head` once, as a
# Helm hook, and starts uvicorn alone (deploy/helm/jackal).
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-access-log"]
