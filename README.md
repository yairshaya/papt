# PAPT — Prisma Access CDSS Proof-of-Value Testing Platform

A containerized security validation platform for Palo Alto Networks Prisma Access SE demos.
Runs real attack simulations against each CDSS engine — customers see live blocks in Prisma
Access logs, not slides.

> **Disclaimer:** This is a personal tool created by Yair Shaya, Palo Alto Networks SE.
> This is NOT an official Palo Alto Networks product. Use only in authorized environments.

---

## Architecture

The server and client live in **separate repositories**. The server half holds
offensive tooling (malware generator, C2 profiles, DNS tunnel) and is kept in a
private repo so it is only ever checked out on the cloud VM that runs it —
never on a demo laptop, where endpoint AV will quarantine it.

```
yairshaya/papt-server (private)  ← Deploy on AWS (papt.shop)
  DNS tunnel server (port 53)   — real iodine-style tunneling
  C2 HTTP listener (port 8081)  — Cobalt Strike + Sliver profiles
  WildFire file server          — fresh PE/PDF/Office on every request
  Status API (port 9090)        — client verifies if attacks arrived

app/                ← this repo; run on demo laptop (GP-connected to Prisma)
  7 CDSS engine panels, 36 attack tests
  Smart block-page detection (custom signature support)
  Traffic Inspector — shows raw request/response
  Attack Brief — explains what each attack does
```

---

## Quick Start — Demo Laptop (Client)

Requires Python 3.11+ and GlobalProtect connected to Prisma Access.

```bash
git clone https://github.com/yairshaya/papt.git
cd papt
python -m venv .venv

# Windows
.venv\Scripts\pip install fastapi "uvicorn[standard]" httpx dnspython python-multipart pydantic aiofiles
.venv\Scripts\uvicorn app.main:app --host 0.0.0.0 --port 8080

# macOS / Linux
.venv/bin/pip install fastapi "uvicorn[standard]" httpx dnspython python-multipart pydantic aiofiles
.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8080
```

Or use the launch scripts:
```bash
# Windows
.\start.ps1

# macOS / Linux
chmod +x start.sh && ./start.sh
```

Open **http://localhost:8080** in your browser.

**First-time setup:**
1. Click ⚙️ in the top right
2. Enter your **Block Page Signature** (the hidden string you added to your Prisma custom block page)
3. Set **DNS Sinkhole IP** (Prisma default: `72.5.65.111`)
4. Click **Test Detection** — should show ✅ if Prisma is active

---

## Deploy the PAPT Server on AWS

The PAPT server lives in its own private repo —
[yairshaya/papt-server](https://github.com/yairshaya/papt-server) — and runs on a
cloud VM. Do not clone it onto a demo laptop. It provides:
- Real DNS tunnel listener at `tunnel.papt.shop`
- Real C2 HTTP listener (Cobalt Strike + Sliver profiles)
- Fresh WildFire test files (new hash on every request)
- Status API to verify if attacks arrived or were blocked

### Step 1 — Provision an AWS EC2 instance

Recommended: **t3.small**, Ubuntu 22.04, minimum 1GB RAM.

Open these ports in the Security Group:
| Port | Protocol | Purpose |
|------|----------|---------|
| 53   | UDP+TCP  | DNS tunnel server |
| 8080 | TCP      | Status / admin API |
| 8081 | TCP      | C2 HTTP listener  |

### Step 2 — DNS records (at your domain registrar)

Replace `YOUR_AWS_IP` with your instance's public IP:

```
A     papt.shop           YOUR_AWS_IP
A     *.papt.shop         YOUR_AWS_IP
A     server.papt.shop    YOUR_AWS_IP
NS    tunnel.papt.shop    server.papt.shop
```

> The NS record for `tunnel.papt.shop` is critical — it delegates the DNS tunnel
> zone to your server so real DNS tunneling queries reach port 53.

### Step 3 — Install Docker and deploy

```bash
# SSH into your AWS instance
ssh ubuntu@YOUR_AWS_IP

# Install Docker
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER
newgrp docker

# Clone the private server repo (needs a deploy key or PAT with repo scope)
git clone https://github.com/yairshaya/papt-server.git
cd papt-server

# Set your server IP
echo "SERVER_IP=$(curl -s ifconfig.me)" > .env

# Build and start
docker compose up -d

# Verify
curl http://localhost:8080/api/status
```

Expected output:
```json
{"domain":"papt.shop","server_ip":"...","total_c2_checkins":0,"total_dns_events":0}
```

### Step 4 — Verify DNS delegation (after DNS propagates ~5 min)

```bash
# From any machine — should return your server IP
nslookup test.tunnel.papt.shop

# From the client laptop
curl http://papt.shop:8080/api/status
```

---

## CDSS Engines Covered

| Engine | Tests | Key Attack Simulated |
|--------|-------|----------------------|
| 🔵 Advanced DNS Security | 5 | Real DNS tunneling to tunnel.papt.shop |
| 🌐 Advanced URL Filtering | 7 | PA official test URLs + WICAR exploits |
| 🔥 Advanced WildFire | 7 | Fresh PE/PDF/Office + EICAR |
| 🛡️ Advanced Threat Prevention | 6 | Real CS beacon to clean papt.shop:8081 |
| 🔒 Advanced IP Defense | 4 | Tor nodes, bulletproof hosting, direct-IP |
| 📋 Enterprise DLP | 4 | Fake CC/SSN/API key exfiltration |
| ☁️ SaaS Security (CASB) | 3 | Unsanctioned cloud storage, Pastebin |

---

## Adding Your Custom Block Page Signature

In Prisma Access → Security Services → Response Pages → URL Filtering Block Page,
add this anywhere in the custom HTML:

```html
<div style="display:none" id="papt">PAPT_BLOCKED_TRUE</div>
```

Then enter `PAPT_BLOCKED_TRUE` in the PAPT Settings ⚙️ panel.
This gives 100% reliable block detection vs heuristic-only detection.
