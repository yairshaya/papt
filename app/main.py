"""
PAPT — Prisma Access CDSS Proof-of-Value Testing Platform
Backend API server (FastAPI).
"""
import json
import asyncio
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse, JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

import app.config as cfg
from app.tester import TestRunner
from app.engines import dns_security, url_filtering, wildfire, advanced_threat, ip_defense, dlp, saas_security, evasion

# ---------------------------------------------------------------------------
# Engine registry
# ---------------------------------------------------------------------------

ENGINE_REGISTRY = {
    "dns_security": {
        "module": dns_security,
        "label": "Advanced DNS Security",
        "icon": "🔵",
        "color": "#0EA5E9",
        "description": "DNS tunneling, C2 domains, DGA, sinkhole detection",
    },
    "url_filtering": {
        "module": url_filtering,
        "label": "Advanced URL Filtering",
        "icon": "🌐",
        "color": "#8B5CF6",
        "description": "Phishing, malware hosting, C2 URLs, drive-by downloads",
    },
    "wildfire": {
        "module": wildfire,
        "label": "Advanced WildFire",
        "icon": "🔥",
        "color": "#F97316",
        "description": "Malicious files, EICAR, PDFs, Office macros, APKs",
    },
    "advanced_threat": {
        "module": advanced_threat,
        "label": "Advanced Threat Prevention",
        "icon": "🛡️",
        "color": "#EF4444",
        "description": "C2 beaconing, SQL injection, exploits, domain fronting",
    },
    "ip_defense": {
        "module": ip_defense,
        "label": "Advanced IP Defense",
        "icon": "🔒",
        "color": "#64748B",
        "description": "Direct-to-IP C2, Tor nodes, bulletproof hosting",
    },
    "dlp": {
        "module": dlp,
        "label": "Enterprise DLP",
        "icon": "📋",
        "color": "#10B981",
        "description": "Credit card, SSN, API keys, medical records exfiltration",
    },
    "saas_security": {
        "module": saas_security,
        "label": "SaaS Security (CASB)",
        "icon": "☁️",
        "color": "#6366F1",
        "description": "Unsanctioned apps, shadow IT, anonymous file upload",
    },
    "evasion": {
        "module": evasion,
        "label": "SSE Evasion Showcase",
        "icon": "🕵️",
        "color": "#FF6B35",
        "description": "DoH bypass, polyglot files, steganographic C2, LOLBins — attacks competitors miss",
    },
}

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(title="PAPT", version="2.0.0", docs_url=None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"


def get_runner() -> TestRunner:
    return TestRunner(cfg.load())


# ---------------------------------------------------------------------------
# Config API
# ---------------------------------------------------------------------------

class ConfigUpdate(BaseModel):
    block_page_signature: str = ""
    sinkhole_ip: str = "72.5.65.111"
    tenant_name: str = ""
    setup_done: bool = False
    papt_server: str = "papt.shop"
    papt_c2_url: str = "http://papt.shop:8081"
    papt_status_url: str = "http://ec2-16-164-35-36.il-central-1.compute.amazonaws.com:9090"


@app.get("/api/config")
async def get_config():
    c = cfg.load()
    # Mask signature partially for display
    sig = c.get("block_page_signature", "")
    return {**c, "block_page_signature_preview": sig[:30] + "..." if len(sig) > 30 else sig}


@app.post("/api/config")
async def save_config(update: ConfigUpdate):
    saved = cfg.save(update.model_dump())
    return {"ok": True, "config": saved}


@app.post("/api/config/test-detection")
async def test_detection():
    """
    Hits the PA official test URL and tries to detect a block page using
    the configured signature + PA heuristics. Used in the setup wizard.
    """
    runner = get_runner()
    result = await runner.run_http_test(
        "http://urlfiltering.paloaltonetworks.com/test-command-and-control",
        timeout=12.0,
    )
    config = cfg.load()
    sig = config.get("block_page_signature", "")
    return {
        "verdict": result["verdict"],
        "confidence": result["confidence"],
        "details": result["details"],
        "signature_configured": bool(sig),
        "signature_detected": bool(sig and sig in (result.get("response_html") or "")),
        "pa_heuristic_detected": result.get("evidence", {}).get("detection_method") in ("pa_heuristic", "custom_signature"),
        "response_html": result.get("response_html"),
        "suggestion": (
            "✅ Detection working! Ready to run tests."
            if result["verdict"] == "BLOCKED"
            else (
                "⚠️ Prisma block page not detected. Make sure: "
                "1) GlobalProtect is connected, "
                "2) URL Filtering subscription is active, "
                "3) If you added a custom signature, check it matches exactly what you entered."
            )
        ),
    }


@app.get("/api/prisma-status")
async def prisma_status():
    runner = get_runner()
    # Check connectivity
    conn = await runner.run_http_test("https://www.google.com/", timeout=8.0)
    has_internet = conn["verdict"] != "UNKNOWN"
    # Check PA test URL
    pa = await runner.run_http_test(
        "http://urlfiltering.paloaltonetworks.com/test-command-and-control",
        timeout=10.0,
    )
    prisma_active = pa["verdict"] == "BLOCKED"
    config = cfg.load()
    return {
        "has_internet": has_internet,
        "prisma_active": prisma_active,
        "signature_configured": bool(config.get("block_page_signature")),
        "sinkhole_ip": config.get("sinkhole_ip", "72.5.65.111"),
        "confidence": pa.get("confidence", "LOW"),
        "details": pa.get("details", ""),
        "pa_response_html": pa.get("response_html"),
    }


# ---------------------------------------------------------------------------
# Catalog API
# ---------------------------------------------------------------------------

@app.get("/api/catalog")
async def get_catalog():
    catalog = {}
    for engine_id, engine_info in ENGINE_REGISTRY.items():
        module = engine_info["module"]
        tests = []
        for test_id, test_def in module.TESTS.items():
            tests.append({
                "id": test_id,
                "name": test_def.get("name", test_id),
                "description": test_def.get("description", ""),
                "severity": test_def.get("severity", "HIGH"),
                "mitre_id": test_def.get("mitre_id", ""),
                "mitre_name": test_def.get("mitre_name", ""),
                "log_location": test_def.get("log_location", "Monitor > Threat"),
                "expected_threat_name": test_def.get("expected_threat_name", ""),
                "engine": engine_id,
            })
        catalog[engine_id] = {
            "id": engine_id,
            "label": engine_info["label"],
            "icon": engine_info["icon"],
            "color": engine_info["color"],
            "description": engine_info["description"],
            "tests": tests,
        }
    return catalog


# ---------------------------------------------------------------------------
# Test execution API
# ---------------------------------------------------------------------------

@app.post("/api/run/{engine_id}/{test_id}")
async def run_test(engine_id: str, test_id: str):
    if engine_id not in ENGINE_REGISTRY:
        raise HTTPException(404, f"Engine '{engine_id}' not found")
    module = ENGINE_REGISTRY[engine_id]["module"]
    if test_id not in module.TESTS:
        raise HTTPException(404, f"Test '{test_id}' not found")

    test_def = module.TESTS[test_id]
    runner = get_runner()
    start = time.monotonic()

    try:
        result = await test_def["fn"](runner)
    except Exception as e:
        result = {
            "verdict": "ERROR",
            "confidence": "LOW",
            "details": f"Test execution error: {type(e).__name__}: {str(e)[:300]}",
            "evidence": {},
            "response_html": None,
            "response_code": None,
            "duration_ms": int((time.monotonic() - start) * 1000),
        }

    return {
        "test_id": test_id,
        "test_name": test_def.get("name", test_id),
        "engine": engine_id,
        "status": result.get("verdict", "ERROR"),
        "confidence": result.get("confidence", "LOW"),
        "details": result.get("details", ""),
        "evidence": result.get("evidence", {}),
        "response_html": result.get("response_html"),
        "response_code": result.get("response_code"),
        "response_headers": result.get("response_headers", {}),
        "request_capture": result.get("request_capture", {}),
        "resolved_ips": result.get("resolved_ips", []),
        "duration_ms": result.get("duration_ms", 0),
        # Attack intelligence (from test definition)
        "log_location": test_def.get("log_location", ""),
        "expected_threat_name": test_def.get("expected_threat_name", ""),
        "mitre_id": test_def.get("mitre_id", ""),
        "mitre_name": test_def.get("mitre_name", ""),
        "description": test_def.get("description", ""),
        "attack_detail": test_def.get("attack_detail", ""),
        "attacker_goal": test_def.get("attacker_goal", ""),
        "what_prisma_does": test_def.get("what_prisma_does", ""),
        "severity": test_def.get("severity", "HIGH"),
    }


@app.post("/api/run-engine/{engine_id}")
async def run_engine_stream(engine_id: str):
    if engine_id not in ENGINE_REGISTRY:
        raise HTTPException(404, f"Engine '{engine_id}' not found")
    module = ENGINE_REGISTRY[engine_id]["module"]
    runner = get_runner()

    async def generate():
        for test_id, test_def in module.TESTS.items():
            start = time.monotonic()
            try:
                result = await test_def["fn"](runner)
            except Exception as e:
                result = {
                    "verdict": "ERROR", "confidence": "LOW",
                    "details": str(e)[:200], "evidence": {},
                    "response_html": None, "response_code": None,
                    "duration_ms": int((time.monotonic() - start) * 1000),
                }
            data = {
                "test_id": test_id,
                "test_name": test_def.get("name", test_id),
                "engine": engine_id,
                "status": result.get("verdict", "ERROR"),
                "confidence": result.get("confidence", "LOW"),
                "details": result.get("details", ""),
                "evidence": result.get("evidence", {}),
                "response_html": result.get("response_html"),
                "response_code": result.get("response_code"),
                "response_headers": result.get("response_headers", {}),
                "request_capture": result.get("request_capture", {}),
                "resolved_ips": result.get("resolved_ips", []),
                "duration_ms": result.get("duration_ms", 0),
                "log_location": test_def.get("log_location", ""),
                "expected_threat_name": test_def.get("expected_threat_name", ""),
                "mitre_id": test_def.get("mitre_id", ""),
                "mitre_name": test_def.get("mitre_name", ""),
                "description": test_def.get("description", ""),
                "attack_detail": test_def.get("attack_detail", ""),
                "attacker_goal": test_def.get("attacker_goal", ""),
                "what_prisma_does": test_def.get("what_prisma_does", ""),
                "severity": test_def.get("severity", "HIGH"),
            }
            yield f"data: {json.dumps(data)}\n\n"
            await asyncio.sleep(0.1)
        yield 'data: {"done": true}\n\n'

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.get("/api/papt-server-status")
async def papt_server_status():
    """Proxy check to the remote PAPT server — avoids browser CORS issues."""
    config = cfg.load()
    status_url = config.get("papt_status_url", "http://ec2-16-164-35-36.il-central-1.compute.amazonaws.com:9090")
    try:
        import httpx
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.get(f"{status_url}/api/status")
            data = r.json()
            return {"reachable": True, "server": config.get("papt_server", "papt.shop"), **data}
    except Exception as e:
        return {"reachable": False, "server": config.get("papt_server", "papt.shop"), "error": str(e)[:100]}


def _git_version() -> str:
    """Return short git commit hash + date so the UI always shows what's deployed."""
    import subprocess
    try:
        sha = subprocess.check_output(
            ["git", "log", "-1", "--format=%h %cd", "--date=format:%d %b %H:%M"],
            cwd=Path(__file__).parent.parent,
            stderr=subprocess.DEVNULL,
        ).decode().strip()
        return sha or "unknown"
    except Exception:
        return "unknown"


GIT_VERSION = _git_version()


@app.get("/api/health")
async def health():
    return {"status": "ok", "version": GIT_VERSION, "engines": list(ENGINE_REGISTRY.keys())}


# ---------------------------------------------------------------------------
# Frontend
# ---------------------------------------------------------------------------

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

@app.get("/")
@app.get("/{path:path}")
async def serve_frontend(path: str = ""):
    return FileResponse(str(STATIC_DIR / "index.html"))
