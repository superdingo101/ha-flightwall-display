# syntax=docker/dockerfile:1
# Shared multi-arch base used by the physical lab.
FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2 AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app
WORKDIR /app

FROM base AS bridge
COPY requirements-service.txt /app/requirements-service.txt
RUN python -m pip install --no-cache-dir --only-binary=:all: --no-deps -r /app/requirements-service.txt && python -m pip check
COPY flightwall_bridge/*.py /app/flightwall_bridge/
COPY flightwall_trust.py /app/flightwall_trust.py
USER 65532:65532
ENTRYPOINT ["python", "-m", "flightwall_bridge"]
CMD ["--config", "/config/bridge.json", "--service"]

FROM base AS routing
RUN apt-get update && apt-get install -y --no-install-recommends nftables iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY routing/*.py /app/routing/
COPY flightwall_trust.py /app/flightwall_trust.py
ENTRYPOINT ["python", "-m", "routing.service"]
CMD ["--config", "/config/routing.json", "--state-dir", "/state"]
