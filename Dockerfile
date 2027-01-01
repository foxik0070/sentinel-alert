FROM python:3.12-slim

# arp-scan/nmap/iputils for scanner + collector; openssh-client for SSH collection
RUN apt-get update && apt-get install -y --no-install-recommends \
        arp-scan nmap iputils-ping openssh-client \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements-py312.lock .
RUN pip install --no-cache-dir --require-hashes --no-deps -r requirements-py312.lock

COPY . .

# Configuration and data as volumes (see docker-compose.yml)
ENV SENTINEL_CONF=/etc/sentinel/sentinel-alert.conf
EXPOSE 5056 2222 8080

# Healthcheck via /healthz
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:5056/healthz',timeout=4).status==200 else 1)"

CMD ["python", "app.py"]
