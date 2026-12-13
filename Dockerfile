FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FW_DASHBOARD_HOST=0.0.0.0 \
    FW_DASHBOARD_PORT=8050

WORKDIR /app

# Install runtime networking and nftables system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    nftables \
    libpcap-dev \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies (skip optional host-kernel bcc build in slim image)
COPY requirements.txt .
RUN grep -v '^bcc' requirements.txt > /tmp/requirements-docker.txt && \
    pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r /tmp/requirements-docker.txt && \
    rm -f /tmp/requirements-docker.txt

COPY . .

RUN mkdir -p /app/data /app/logs /app/models

EXPOSE 8050

HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8050/api/health', timeout=3)" || exit 1

CMD ["python", "main.py"]
