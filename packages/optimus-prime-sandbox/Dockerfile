FROM python:3.12.10-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

LABEL org.opencontainers.image.title="Optimus-Prime"

WORKDIR /app
COPY --chown=10001:10001 . /app
RUN pip install --no-cache-dir .
USER 10001:10001

CMD ["python", "-m", "optimus_prime_cli", "--json"]
