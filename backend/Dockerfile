FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY backend/pyproject.toml backend/
COPY backend/migrations/ backend/migrations/
COPY backend/sentinel/ backend/sentinel/
COPY backend/requirements.production.lock.txt backend/
RUN pip install --no-cache-dir -r backend/requirements.production.lock.txt && pip install --no-cache-dir --no-deps ./backend && useradd --create-home --uid 10001 sentinel && mkdir -p /app/data && chown -R sentinel:sentinel /app
WORKDIR /app/backend
ENV SENTINEL_DATABASE_URL=postgresql+psycopg://sentinel:replace@db:5432/sentinel
USER sentinel
CMD ["sh","-c","python -m alembic upgrade head && python -m sentinel.cli init && exec uvicorn sentinel.api:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*' --no-access-log"]
