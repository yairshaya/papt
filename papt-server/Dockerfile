FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    dnsutils iputils-ping curl ca-certificates libcap2-bin unzip \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Download real malware sample from theZoo, modify to create unique hash.
# prepare_sample.py runs at build time on EC2 — file never touches developer machine.
RUN python3 /app/prepare_sample.py || true

# Grant NET_BIND_SERVICE to ALL python binary names (they may be symlinks)
RUN for bin in /usr/local/bin/python /usr/local/bin/python3 /usr/local/bin/python3.12; do \
      [ -f "$bin" ] && setcap 'cap_net_bind_service=+ep' "$bin" 2>/dev/null || true; \
    done

EXPOSE 53/udp 53/tcp 9090/tcp 8081/tcp

ENV PYTHONUNBUFFERED=1

# Run as root — required for port 53 on most Linux hosts
CMD ["python", "server.py"]
