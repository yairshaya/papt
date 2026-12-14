"""
Core test execution engine.
Every attack test goes through here — this keeps engine files simple (data only)
and puts all the intelligence here.
"""
import time
import socket
import httpx
from typing import Optional
from app.inspector import Inspector
from app.config import all_sinkhole_ips


async def _raw_http(
    url: str,
    method: str = "GET",
    headers: Optional[dict] = None,
    data: Optional[str] = None,
    json_body: Optional[dict] = None,
    timeout: float = 15.0,
    follow_redirects: bool = True,
) -> dict:
    """Make a raw HTTP request. Returns body, status_code, headers, error, AND request_capture."""
    import json as _json
    from urllib.parse import urlparse

    req_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        **(headers or {}),
    }

    # Capture what we're about to send — shown in Traffic Inspector
    parsed = urlparse(url)
    request_body_display = None
    if data:
        # URL-decode for readability, truncate
        from urllib.parse import unquote_plus
        request_body_display = unquote_plus(data)[:2000]
    elif json_body:
        request_body_display = _json.dumps(json_body, indent=2)[:2000]

    request_capture = {
        "method": method.upper(),
        "url": url,
        "host": parsed.netloc,
        "path": parsed.path + (("?" + parsed.query) if parsed.query else ""),
        "headers": req_headers,
        "body": request_body_display,
        "body_size": len(data.encode() if data else (json_body or b"")),
    }

    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=follow_redirects,
            verify=False,
        ) as client:
            if method.upper() == "POST":
                resp = await client.post(url, headers=req_headers, content=data, json=json_body)
            else:
                resp = await client.get(url, headers=req_headers)

            try:
                body = resp.text[:100_000]
            except Exception:
                body = ""

            return {
                "body": body,
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "error": None,
                "request_capture": request_capture,
                "final_url": str(resp.url),
            }

    except httpx.ConnectError as e:
        return {"body": "", "status_code": None, "headers": {}, "error": f"ConnectError: {e}",
                "request_capture": request_capture, "final_url": url}
    except httpx.TimeoutException:
        return {"body": "", "status_code": None, "headers": {}, "error": "Connection timed out",
                "request_capture": request_capture, "final_url": url}
    except Exception as e:
        return {"body": "", "status_code": None, "headers": {}, "error": f"{type(e).__name__}: {e}",
                "request_capture": request_capture, "final_url": url}


def _dns_resolve(domain: str, timeout: float = 5.0) -> dict:
    """Resolve a domain. Returns ips list (empty = NXDOMAIN or failure)."""
    try:
        socket.setdefaulttimeout(timeout)
        results = socket.getaddrinfo(domain, None, socket.AF_INET)
        ips = list({r[4][0] for r in results})
        return {"ips": ips, "error": None}
    except socket.gaierror as e:
        return {"ips": [], "error": str(e)}
    except Exception as e:
        return {"ips": [], "error": str(e)}


class TestRunner:
    def __init__(self, config: dict):
        self.config = config
        self.inspector = Inspector(config)
        self.sinkhole_ips = all_sinkhole_ips(config)

    async def run_http_test(
        self,
        url: str,
        method: str = "GET",
        headers: Optional[dict] = None,
        data: Optional[str] = None,
        json_body: Optional[dict] = None,
        timeout: float = 15.0,
        expected_content: Optional[str] = None,
    ) -> dict:
        """
        Execute an HTTP attack test and return a fully-analyzed result dict:
        { verdict, confidence, details, evidence, response_html, response_code, duration_ms }
        """
        start = time.monotonic()
        raw = await _raw_http(url, method, headers, data, json_body, timeout)
        duration = int((time.monotonic() - start) * 1000)

        if raw["error"] and not raw["body"]:
            # Connection completely failed — no block page available
            return {
                "verdict": "UNKNOWN",
                "confidence": "LOW",
                "details": (
                    f"Connection failed: {raw['error']}. "
                    "If Prisma is active this may indicate a network-level block, but we cannot "
                    "confirm without a block page. Check Prisma logs."
                ),
                "evidence": {},
                "response_html": None,
                "response_code": None,
                "request_capture": raw.get("request_capture", {}),
                "final_url": raw.get("final_url", url),
                "duration_ms": duration,
            }

        result = self.inspector.analyze_http(
            raw["body"], raw["status_code"], raw["headers"], expected_content
        )
        return {
            **result,
            "response_html": raw["body"],
            "response_code": raw["status_code"],
            "response_headers": raw.get("headers", {}),
            "request_capture": raw.get("request_capture", {}),
            "final_url": raw.get("final_url", url),
            "duration_ms": duration,
        }

    async def run_dns_test(
        self,
        domain: str,
        also_fetch_http: bool = True,
        http_path: str = "/",
        timeout: float = 10.0,
    ) -> dict:
        """
        Execute a DNS Security test:
        1. Resolve domain
        2. If sinkhole IP → fetch sinkhole HTTP page → capture block page
        3. If real IP → try HTTP to domain → check for block page
        4. Inspector makes the final verdict
        """
        start = time.monotonic()
        dns = _dns_resolve(domain)

        http_result = None
        if also_fetch_http:
            if dns["ips"]:
                # Try the first IP — if it's sinkhole, the HTTP page IS the block page
                target_ip = dns["ips"][0]
                is_sinkhole_ip = target_ip in self.sinkhole_ips
                fetch_url = f"http://{target_ip}{http_path}" if is_sinkhole_ip else f"http://{domain}{http_path}"
                raw = await _raw_http(fetch_url, timeout=timeout)
                http_result = raw
            else:
                # NXDOMAIN — try HTTP anyway in case proxy returns a block page
                raw = await _raw_http(f"http://{domain}{http_path}", timeout=timeout)
                http_result = raw

        duration = int((time.monotonic() - start) * 1000)
        result = self.inspector.analyze_dns_then_http(domain, dns["ips"], http_result)
        # Build a DNS-specific request capture
        req_capture = {
            "method": "DNS + HTTP",
            "url": f"dns://{domain} → http://{domain}{http_path}",
            "host": domain,
            "path": http_path,
            "headers": {"Query-Type": "A (IPv4)", "Resolver": "System DNS (routed via Prisma)"},
            "body": None,
            "dns_query": domain,
            "resolved_ips": dns["ips"],
        }
        if http_result:
            req_capture.update({
                "http_target": f"http://{(dns['ips'] or [domain])[0]}{http_path}",
                "http_method": "GET",
            })
        return {
            **result,
            "resolved_ips": dns["ips"],
            "dns_error": dns["error"],
            "response_html": (http_result or {}).get("body"),
            "response_code": (http_result or {}).get("status_code"),
            "response_headers": (http_result or {}).get("headers", {}),
            "request_capture": req_capture,
            "duration_ms": duration,
        }
