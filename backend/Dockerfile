# AccessHub API image.
# Base image pinned by tag AND digest: the digest guarantees the exact bytes we tested.
FROM python:3.11.17-slim-bookworm@sha256:f06d01d4ba3f8ad5af45a3ec87df19c1d317d8e8961edc0fabda61811af6f7cf

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Dependencies first, so code changes do not re-download packages.
COPY requirements.txt constraints.txt ./
RUN pip install -r requirements.txt

# Unprivileged runtime user. Code stays owned by root, so the app cannot modify itself.
RUN groupadd --system --gid 10001 accesshub \
 && useradd --system --uid 10001 --gid accesshub --no-create-home --shell /usr/sbin/nologin accesshub

COPY alembic.ini ./
COPY alembic ./alembic
COPY app ./app

USER accesshub
EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --retries=5 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2).status == 200 else 1)"]

# --no-server-header: do not advertise the server software/version.
# --no-proxy-headers: uvicorn must never rewrite the client address from X-Forwarded-For itself; the app
#   decides with its own trusted-proxy list (app/core/client_address.py), so the rate limit cannot be
#   dodged with a forged header.
CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000", "--no-server-header", "--no-proxy-headers"]
