FROM python:3.12-slim

WORKDIR /app

# Install system deps for DNS and networking
RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsutils curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install Python deps
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy app
COPY app/ ./app/
COPY static/ ./static/

# Non-root user
RUN useradd -r -u 10001 papt && chown -R papt /app
USER papt

EXPOSE 8080

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]
