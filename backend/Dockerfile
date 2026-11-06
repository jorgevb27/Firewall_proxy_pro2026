# Control plane API image. The data plane agent is NOT containerised (see docs/ARCHITECTURE.md §9).
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

COPY pyproject.toml ./
COPY fwpro ./fwpro
COPY alembic ./alembic
COPY alembic.ini ./
RUN pip install --no-cache-dir . && useradd --system --uid 10001 --no-create-home fwpro

USER fwpro
EXPOSE 8000
# Migrations first, then serve. --proxy-headers: client IPs for audit come from the reverse proxy.
CMD ["sh", "-c", "alembic -c /app/alembic.ini upgrade head && exec uvicorn fwpro.api.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*'"]
