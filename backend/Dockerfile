FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/backend

COPY backend/pyproject.toml ./
COPY backend/app ./app
RUN pip install --no-cache-dir ".[postgres]"

COPY backend/alembic.ini ./
COPY backend/alembic ./alembic
COPY fixtures /srv/fixtures
COPY scripts /srv/scripts

ENV JACKAL_FIXTURES_DIR=/srv/fixtures \
    JACKAL_DATABASE_URL=sqlite:////data/jackal.db

EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000 --no-access-log"]
