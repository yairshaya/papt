FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsutils iputils-ping curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Allow binding port 53 without root
RUN setcap 'cap_net_bind_service=+ep' /usr/local/bin/python3.12 2>/dev/null || true

EXPOSE 53/udp 53/tcp 8080/tcp 8081/tcp 8443/tcp

ENV PYTHONUNBUFFERED=1

CMD ["python", "server.py"]
