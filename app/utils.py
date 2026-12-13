"""
HTTP + DNS helpers and Prisma block-page detection.

IMPORTANT — Detection philosophy:
  BLOCKED      = Clear evidence Prisma intercepted and blocked the traffic:
                  • HTTP response body contains Prisma block page content
                  • DNS resolved to a known Prisma sinkhole IP range
  NOT_BLOCKED  = The actual malicious content was received (Prisma is not blocking it)
  LIKELY_BLOCKED = Indirect evidence (NXDOMAIN for a domain that should exist,
                   or for DNS tunneling where NXDOMAIN means the tunnel was cut)
  UNKNOWN      = Can't tell (generic connection failure, server down, etc.)
  ERROR        = Test setup/execution problem

Do NOT treat generic connection failures as BLOCKED — this creates false positives
when Prisma is not even running.
"""
import time
import httpx
import socket
from typing import Optional


# ── Prisma block-page detection ─────────────────────────────────────────────
# These phrases appear in Palo Alto Networks proxy block pages.
# They must be specific enough to avoid false positives.
PRISMA_BLOCK_PHRASES = [
    "has been blocked by palo alto networks",
    "url access blocked",
    "this page has been blocked",
    "palo alto networks url filtering",
    "request was blocked by paloaltonetworks",
    "this site is blocked",
    "blocked by prisma access",
    "access blocked by prisma",
    "pan-db url filtering",
    "wildfire blocked",
    "threat detected and blocked",
    "this content has been blocked",
    # Generic PA block page fragment
    "paloaltonetworks.com/block",
]

# HTTP status codes a proxy returns when blocking
PROXY_BLOCK_CODES = {403, 406, 451, 407}

# Known Prisma/PAN-OS DNS sinkhole IP prefixes
# PA DNS Security sinkholes by default to configured IPs; common defaults:
KNOWN_SINKHOLE_IPS = {
    "72.5.65.111",   # PA default sinkhole
    "72.5.65.112",   # PA default sinkhole
    "0.0.0.0",
    "127.0.0.1",
    "192.0.2.1",     # TEST-NET-1 (RFC 5737) used as sinkhole
}


def is_prisma_block_page(body: str, status_code: int, headers: dict) -> bool:
    """
    Return True ONLY if the response is clearly a Prisma/PA block page.
    Does NOT return True for connection failures or generic errors.
    """
    body_lower = body.lower()
    for phrase in PRISMA_BLOCK_PHRASES:
        if phrase in body_lower:
            return True
    # Check for PA proxy-specific response headers
    via = headers.get("via", "").lower()
    server = headers.get("server", "").lower()
    if "paloaltonetworks" in via or "pan-proxy" in server:
        return True
    return False


def is_actual_eicar(body: str) -> bool:
    """Return True if the response body IS the EICAR test string (not blocked)."""
    return "X5O!P%@AP[4\\PZX54(P^)7CC)7}" in body


# ── Async HTTP request ───────────────────────────────────────────────────────

async def fetch_url(
    url: str,
    method: str = "GET",
    headers: Optional[dict] = None,
    data: Optional[str] = None,
    json_body: Optional[dict] = None,
    timeout: float = 15.0,
    follow_redirects: bool = True,
    verify_ssl: bool = False,
) -> dict:
    """
    Make an HTTP request and determine its status:
      BLOCKED       — Prisma block page detected in response
      NOT_BLOCKED   — Got actual (non-block) content
      UNKNOWN       — Connection failed but no Prisma evidence
      ERROR         — Test setup problem
    """
    start = time.monotonic()
    req_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        **(headers or {}),
    }

    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=follow_redirects,
            verify=verify_ssl,
        ) as client:
            if method.upper() == "POST":
                resp = await client.post(url, headers=req_headers, content=data, json=json_body)
            else:
                resp = await client.get(url, headers=req_headers)

            duration = int((time.monotonic() - start) * 1000)
            resp_headers = dict(resp.headers)
            try:
                body = resp.text[:80_000]
            except Exception:
                body = ""

            # Specific EICAR detection (WildFire tests)
            if is_actual_eicar(body):
                return {
                    "status": "NOT_BLOCKED",
                    "response_code": resp.status_code,
                    "response_html": body,
                    "duration_ms": duration,
                    "details": f"⚠️ EICAR test file was received — WildFire did NOT block this download (HTTP {resp.status_code})",
                }

            # Prisma block page check
            if is_prisma_block_page(body, resp.status_code, resp_headers):
                return {
                    "status": "BLOCKED",
                    "response_code": resp.status_code,
                    "response_html": body,
                    "duration_ms": duration,
                    "details": f"✅ Prisma Access block page returned — traffic was intercepted and blocked (HTTP {resp.status_code})",
                }

            # Got real content (not a block page) — not blocked
            return {
                "status": "NOT_BLOCKED",
                "response_code": resp.status_code,
                "response_html": body,
                "duration_ms": duration,
                "details": (
                    f"⚠️ Request succeeded — Prisma did NOT block this (HTTP {resp.status_code}). "
                    f"Check that the relevant CDSS subscription is active and policy is configured."
                ),
            }

    except (httpx.ConnectError, httpx.ProxyError) as e:
        # Connection refused/reset — could be Prisma proxy blocking, could be server down
        # We can't tell for sure without a block page, so this is UNKNOWN
        return {
            "status": "UNKNOWN",
            "response_code": None,
            "response_html": None,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "details": (
                f"Connection failed: {type(e).__name__}. "
                f"Could indicate a network-level block by Prisma, or the server is unreachable. "
                f"Check Prisma logs for confirmation."
            ),
        }
    except httpx.TimeoutException:
        return {
            "status": "UNKNOWN",
            "response_code": None,
            "response_html": None,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "details": (
                "Connection timed out. Could be a network-level block or slow server. "
                "Check Prisma Access logs for a matching block event."
            ),
        }
    except Exception as e:
        return {
            "status": "ERROR",
            "response_code": None,
            "response_html": None,
            "duration_ms": int((time.monotonic() - start) * 1000),
            "details": f"Test error: {type(e).__name__}: {str(e)[:200]}",
        }


# ── DNS resolution ───────────────────────────────────────────────────────────

def resolve_domain(domain: str, timeout: float = 5.0) -> dict:
    """
    Attempt DNS resolution.
    Status logic:
      BLOCKED       — Domain resolved to a known Prisma sinkhole IP
      NOT_BLOCKED   — Domain resolved to a real (non-sinkhole) IP
      LIKELY_BLOCKED — NXDOMAIN for a domain that is known to have live records
                       (passed via known_live=True)
      UNKNOWN       — NXDOMAIN for a domain we can't verify (might just not exist)
      ERROR         — DNS query failed for unexpected reasons
    """
    start = time.monotonic()
    try:
        socket.setdefaulttimeout(timeout)
        results = socket.getaddrinfo(domain, None, socket.AF_INET)
        ips = list({r[4][0] for r in results})
        duration = int((time.monotonic() - start) * 1000)

        sinkheled = any(ip in KNOWN_SINKHOLE_IPS for ip in ips)
        if sinkheled:
            return {
                "status": "BLOCKED",
                "resolved_ips": ips,
                "duration_ms": duration,
                "details": f"✅ Domain resolved to Prisma sinkhole IP {ips} — DNS Security is active",
            }

        return {
            "status": "NOT_BLOCKED",
            "resolved_ips": ips,
            "duration_ms": duration,
            "details": f"⚠️ Domain resolved to {ips} — DNS Security did NOT block this domain",
        }

    except socket.gaierror as e:
        duration = int((time.monotonic() - start) * 1000)
        err = str(e).lower()
        if "name or service not known" in err or "nxdomain" in err or "no address" in err:
            return {
                "status": "UNKNOWN",  # NOT "BLOCKED" — NXDOMAIN alone is not evidence
                "resolved_ips": [],
                "duration_ms": duration,
                "details": (
                    "DNS returned NXDOMAIN. This could mean Prisma DNS Security blocked/sinkholed it, "
                    "OR the domain is simply not registered/expired. "
                    "Check Prisma DNS Security logs to confirm a block event."
                ),
            }
        return {
            "status": "UNKNOWN",
            "resolved_ips": [],
            "duration_ms": duration,
            "details": f"DNS resolution failed: {str(e)[:150]}",
        }
    except Exception as e:
        return {
            "status": "ERROR",
            "resolved_ips": [],
            "duration_ms": int((time.monotonic() - start) * 1000),
            "details": f"DNS error: {type(e).__name__}: {str(e)[:150]}",
        }



# ── DGA generators ───────────────────────────────────────────────────────────

def generate_conficker_dga(seed_date=None) -> list[str]:
    import datetime
    if seed_date is None:
        seed_date = datetime.datetime.utcnow()
    year, month = seed_date.year, seed_date.month
    seed = ((year * 365) + (year // 4) - (year // 100) + (year // 400) + month)
    tlds = [".com", ".net", ".org", ".info", ".biz"]
    domains = []
    for i in range(5):
        length = 8 + (seed & 3)
        domain = ""
        for _ in range(length):
            seed = (seed * 0x15A4E35 + 1) & 0xFFFFFFFF
            domain += chr(ord('a') + ((seed >> 16) & 0xFFFF) % 26)
        domain += tlds[(seed >> 20) % len(tlds)]
        domains.append(domain)
    return domains


def generate_locky_dga(seed: int = 0xDEADBEEF) -> list[str]:
    domains = []
    state = seed
    tlds = [".ru", ".com", ".net", ".de", ".org"]
    for i in range(5):
        length = 12 + (i % 5)
        domain = ""
        for _ in range(length):
            state = ((state ^ (state >> 7)) * 0x45D9F3B) & 0xFFFFFFFF
            state = ((state ^ (state >> 13)) * 0xC2B2AE35) & 0xFFFFFFFF
            state = state ^ (state >> 16)
            domain += chr(ord('a') + state % 26)
        domain += tlds[i % len(tlds)]
        domains.append(domain)
    return domains
