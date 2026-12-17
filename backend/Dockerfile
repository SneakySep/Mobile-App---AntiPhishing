# --- build stage -------------------------------------------------------------
# Wheels are built here, where a compiler and headers are available. The runtime
# stage then stays slim: no build-essential, no libssl-dev.
FROM python:3.11-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY backend/pyproject.toml ./
# Runtime deps come from the project metadata, before the source, so the
# dependency layer is cached across code changes.
RUN pip install --upgrade pip && pip wheel --no-cache-dir --wheel-dir /wheels .


# --- runtime stage -----------------------------------------------------------
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# ca-certificates only: the app opens TLS connections to threat-intel APIs and
# scanned hosts. Everything else (compilers, headers) stays in the builder.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels safelink-ph-backend \
    && rm -rf /wheels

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
