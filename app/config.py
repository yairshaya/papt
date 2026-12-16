"""
PAPT runtime configuration — stored in data/papt_config.json.
Loaded once at startup and hot-reloadable via the /api/config endpoint.
"""
import json
from pathlib import Path
from typing import Optional

CONFIG_PATH = Path(__file__).resolve().parent.parent / "data" / "papt_config.json"
CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)

DEFAULTS = {
    # ── Block page detection ──────────────────────────────────────────────
    # Paste the hidden marker you added to your Prisma custom block page.
    # Anything unique works: a word, an ID, a comment <!-- PAPT -->, etc.
    # Leave blank to rely only on PA heuristics (less reliable).
    "block_page_signature": "",

    # ── DNS sinkhole ──────────────────────────────────────────────────────
    # The IP Prisma DNS Security redirects blocked domains to.
    # Default PA value: 72.5.65.111  (check: Security > DNS Security > Sinkhole)
    "sinkhole_ip": "72.5.65.111",

    # Additional sinkhole IPs to recognise (comma-separated in UI, list here)
    "extra_sinkhole_ips": ["72.5.65.112", "192.0.2.1"],

    # ── Setup state ───────────────────────────────────────────────────────
    "setup_done": False,

    # ── PAPT Server ───────────────────────────────────────────────────────
    # The internet-facing PAPT server at papt.shop
    # Leave as default — only change if you deploy to a different domain
    "papt_server": "papt.shop",
    "papt_c2_url": "http://papt.shop:8081",    # C2 HTTP — will be blocked by Prisma (this IS the demo)
    # Status URL uses AWS EC2 hostname — Prisma won't flag this as C2
    # so the app can still check if attacks arrived even when GP is connected
    "papt_status_url": "http://ec2-16-164-35-36.il-central-1.compute.amazonaws.com:9090",

    # ── Tenant info (display only) ────────────────────────────────────────
    "tenant_name": "",
}


def load() -> dict:
    if CONFIG_PATH.exists():
        try:
            stored = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            return {**DEFAULTS, **stored}
        except Exception:
            pass
    return dict(DEFAULTS)


def save(data: dict) -> dict:
    merged = {**load(), **data}
    CONFIG_PATH.write_text(json.dumps(merged, indent=2), encoding="utf-8")
    return merged


def all_sinkhole_ips(cfg: dict) -> set[str]:
    base = {cfg.get("sinkhole_ip", "72.5.65.111")}
    base.update(cfg.get("extra_sinkhole_ips", []))
    # Always include PA-documented defaults
    base.update({"72.5.65.111", "72.5.65.112", "192.0.2.1", "0.0.0.0"})
    return {ip.strip() for ip in base if ip.strip()}
