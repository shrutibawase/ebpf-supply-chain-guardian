# Stage 1: Dependency wheel builder
FROM python:3.13-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt

# Stage 2: Hardened non-root production runtime
FROM python:3.13-slim AS runtime
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels /wheels/*.whl && rm -rf /wheels

RUN groupadd -g 10001 guardian && useradd -u 10001 -g 10001 -s /usr/sbin/nologin guardian
COPY guardian ./guardian
COPY cli.py ./cli.py
RUN chown -R 10001:10001 /app

USER 10001:10001
EXPOSE 9112

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9112/healthz', timeout=3)" || exit 1

ENTRYPOINT ["python", "cli.py", "--serve", "--port", "9112"]
