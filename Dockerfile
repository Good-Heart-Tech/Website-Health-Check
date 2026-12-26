# Single container, no storage volume (see PLAT-001 exception in app.yml).
# Debian slim (glibc) because curl_cffi wheels need it.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY static ./static
COPY .ghobs/VERSION ./.ghobs/VERSION

# Run as non-root. Nothing in the app writes to disk.
RUN useradd --system --no-create-home appuser
USER appuser

EXPOSE 8080

# No Docker HEALTHCHECK: Sliplane already polls this app itself. A Python check here started a
# full interpreter every 30 seconds and used about 1% of the server's CPU for nothing.

# One worker on purpose: the scan cache and rate limits live in memory.
ENTRYPOINT ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1 --no-server-header"]
