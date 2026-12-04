FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY backend/pyproject.toml ./
# Install runtime deps from the project metadata before copying source so the
# dependency layer is cached across code changes.
RUN pip install --upgrade pip && pip install .

COPY backend/alembic.ini ./
COPY backend/alembic ./alembic
COPY backend/app ./app

# Brand intelligence is shared with the Flutter client: one file, two runtimes.
COPY shared ./shared

RUN useradd --create-home --uid 10001 safelink && chown -R safelink:safelink /app
USER safelink

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3).status==200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
