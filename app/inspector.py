"""
Smart response inspector — the brain of PAPT.

For every HTTP response, determines:
  BLOCKED      — Prisma intercepted and blocked this request (high confidence)
  NOT_BLOCKED  — The actual target content was received (Prisma missed this)
  UNKNOWN      — Cannot determine from the response alone

Detection hierarchy (first match wins):
  1. Custom PAPT signature (admin-added marker in Prisma block page)  — certainty: 100%
  2. DNS sinkhole IP resolved + sinkhole block page fetched           — certainty: 95%
  3. Known Prisma block page HTML indicators                          — certainty: 85%
  4. Expected content found (EICAR, actual HTML, etc.)               — certainty: 90%
  5. Connection failure / ambiguous                                   — certainty: 0% → UNKNOWN
"""

import re
from typing import Optional
from app.config import all_sinkhole_ips


# ── PA block page identifiers ──────────────────────────────────────────────
# Phrases that only appear inside Prisma/PAN-OS block pages.
# These are specific enough to have near-zero false-positive rate.
PA_BLOCK_PHRASES = [
    # Official PA block page text
    "this site has been blocked by palo alto networks",
    "url access blocked",
    "palo alto networks url filtering block page",
    "access to this page is blocked",
    "web access blocked",
    # Prisma Access application policy block page (HTTP 503)
    "application blocked",
    "has been blocked in accordance with company policy",
    "in accordance with company policy",
    "blocked in accordance with",
    # Threat-specific blocks
    "wildfire blocked this file",
    "wildfire: malware detected",
    "this file has been blocked",
    "malware detected by wildfire",
    "advanced threat prevention",
    "threat detected and blocked",
    # DLP blocks
    "data loss prevention",
    "dlp violation",
    "sensitive data detected",
    # DNS sinkhole pages
    "dns security blocked this domain",
    "dns sinkhole",
    "this domain has been blocked",
    "blocked by dns security",
    # Generic PA proxy markers
    "pan-os", "pan_proxy", "panw-block",
    "paloaltonetworks.com/block",
    "paloaltonetworks.com/url-block",
    # URL category blocks
    "url category:", "url-category",
    "threat name:", "threat-name",
]

# Content that proves the request was NOT blocked
NOT_BLOCKED_INDICATORS = {
    # WildFire: if we got the EICAR string, WildFire didn't block it
    "eicar": "X5O!P%@AP[4\\PZX54(P^)7CC)7}",
    # WildFire test file marker
    "wildfire_test": "wildfire test",
}


class BlockEvidence:
    """Everything we could extract from a Prisma block page."""
    def __init__(self):
        self.engine: Optional[str] = None      # "URL Filtering", "WildFire", "DNS Security", etc.
        self.threat_name: Optional[str] = None
        self.url_category: Optional[str] = None
        self.reason: Optional[str] = None
        self.detection_method: str = "unknown"
        self.confidence: str = "LOW"            # HIGH / MEDIUM / LOW

    def to_dict(self) -> dict:
        return {
            "engine": self.engine,
            "threat_name": self.threat_name,
            "url_category": self.url_category,
            "reason": self.reason,
            "detection_method": self.detection_method,
            "confidence": self.confidence,
        }


def _extract_evidence(body: str) -> BlockEvidence:
    """Extract structured details from a PA block page HTML body."""
    ev = BlockEvidence()
    lower = body.lower()

    # Determine which engine blocked it
    if any(x in lower for x in ["wildfire", "malware", "sandbox"]):
        ev.engine = "Advanced WildFire"
    elif any(x in lower for x in ["dns security", "dns sinkhole", "dns block"]):
        ev.engine = "Advanced DNS Security"
    elif any(x in lower for x in ["dlp", "data loss", "sensitive data"]):
        ev.engine = "Enterprise DLP"
    elif any(x in lower for x in ["threat", "exploit", "c2", "command and control", "spyware"]):
        ev.engine = "Advanced Threat Prevention"
    elif any(x in lower for x in ["url", "category", "web access", "site blocked"]):
        ev.engine = "Advanced URL Filtering"
    else:
        ev.engine = "Prisma Access (engine unspecified)"

    # Try to extract threat name from common PA block page patterns
    for pattern in [
        r"threat(?:\s+name)?[:\s]+([^\n<,]{3,60})",
        r"<[^>]*threat[^>]*>([^<]{3,60})<",
        r"detected[:\s]+([^\n<,]{3,60})",
    ]:
        m = re.search(pattern, body, re.IGNORECASE)
        if m:
            ev.threat_name = m.group(1).strip()[:80]
            break

    # Try to extract URL category
    for pattern in [
        r"category[:\s]+([^\n<,]{3,50})",
        r"url[- ]category[:\s]+([^\n<,]{3,50})",
    ]:
        m = re.search(pattern, body, re.IGNORECASE)
        if m:
            ev.url_category = m.group(1).strip()[:60]
            break

    return ev


class Inspector:
    def __init__(self, config: dict):
        self.config = config
        self.signature = (config.get("block_page_signature") or "").strip()
        self.sinkhole_ips = all_sinkhole_ips(config)

    def analyze_http(
        self,
        body: str,
        status_code: Optional[int],
        headers: dict,
        expected_content: Optional[str] = None,
    ) -> dict:
        """
        Analyze an HTTP response and return a structured verdict.

        Returns:
          {
            verdict: "BLOCKED" | "NOT_BLOCKED" | "UNKNOWN",
            confidence: "HIGH" | "MEDIUM" | "LOW",
            details: str,
            evidence: { engine, threat_name, url_category, ... },
            response_html: str (the original body, for display)
          }
        """
        lower = body.lower() if body else ""

        # ── 1. Custom PAPT signature (highest priority) ─────────────────
        if self.signature and self.signature in body:
            ev = _extract_evidence(body)
            ev.detection_method = "custom_signature"
            ev.confidence = "HIGH"
            return {
                "verdict": "BLOCKED",
                "confidence": "HIGH",
                "details": f"✅ Custom PAPT signature detected — Prisma block page confirmed. Engine: {ev.engine or 'Prisma Access'}",
                "evidence": ev.to_dict(),
            }

        # ── 2. Expected content check (NOT_BLOCKED) ──────────────────────
        # Check for EICAR first — if we got it, WildFire is definitely NOT blocking
        if NOT_BLOCKED_INDICATORS["eicar"] in (body or ""):
            return {
                "verdict": "NOT_BLOCKED",
                "confidence": "HIGH",
                "details": "⚠️ EICAR test string received — WildFire did NOT block this download",
                "evidence": {"engine": "Advanced WildFire", "detection_method": "eicar_content"},
            }

        # If caller says "expect this content" and we got it
        if expected_content and expected_content.lower() in lower:
            return {
                "verdict": "NOT_BLOCKED",
                "confidence": "HIGH",
                "details": f"⚠️ Expected content received — Prisma did not block this request",
                "evidence": {"detection_method": "expected_content"},
            }

        # ── 3. PA heuristic block page detection ─────────────────────────
        # PA's 503 Application Blocked page always sends P3P: CP="CAO PSA OUR"
        p3p = headers.get("p3p", headers.get("P3P", ""))
        if "CAO PSA OUR" in p3p and status_code == 503:
            ev = _extract_evidence(body or "")
            ev.detection_method = "pa_503_policy_block"
            ev.confidence = "HIGH"
            ev.engine = "Prisma Access Policy"
            return {
                "verdict": "BLOCKED",
                "confidence": "HIGH",
                "details": "✅ Prisma Access policy block — HTTP 503 Application Blocked (P3P header confirmed PA proxy). Access denied by company policy.",
                "evidence": ev.to_dict(),
            }

        if body:
            for phrase in PA_BLOCK_PHRASES:
                if phrase in lower:
                    ev = _extract_evidence(body)
                    ev.detection_method = "pa_heuristic"
                    ev.confidence = "MEDIUM"
                    return {
                        "verdict": "BLOCKED",
                        "confidence": "MEDIUM",
                        "details": (
                            f"✅ PA block page indicators found in response. "
                            f"Engine: {ev.engine}. "
                            f"{'Threat: ' + ev.threat_name if ev.threat_name else ''} "
                            f"{'Category: ' + ev.url_category if ev.url_category else ''}"
                        ).strip(),
                        "evidence": ev.to_dict(),
                    }

        # ── 4. Got real content (200 OK with substantial body) ───────────
        if status_code == 200 and body and len(body) > 200:
            return {
                "verdict": "NOT_BLOCKED",
                "confidence": "MEDIUM",
                "details": (
                    f"⚠️ HTTP 200 with {len(body)} bytes of content — Prisma did NOT block this. "
                    f"Verify the relevant CDSS subscription is active and policy is configured."
                ),
                "evidence": {"detection_method": "http_200_content"},
            }

        # ── 5. Cannot determine ───────────────────────────────────────────
        reason = (
            f"HTTP {status_code}" if status_code else "No response / connection failed"
        )
        return {
            "verdict": "UNKNOWN",
            "confidence": "LOW",
            "details": (
                f"Cannot determine result ({reason}). "
                "If Prisma is active, check Monitor > Threat for a matching event. "
                "Consider adding a custom signature to your Prisma block page for reliable detection."
            ),
            "evidence": {"detection_method": "none"},
        }

    def analyze_dns_then_http(
        self,
        domain: str,
        resolved_ips: list[str],
        import_http_result: Optional[dict] = None,
    ) -> dict:
        """
        Determine DNS Security block status given resolved IPs and optional HTTP result.
        DNS sinkhole → fetch sinkhole page → analyze that page.
        """
        if not resolved_ips:
            # NXDOMAIN — cannot determine
            return {
                "verdict": "UNKNOWN",
                "confidence": "LOW",
                "details": (
                    "DNS returned NXDOMAIN. Could be Prisma blocking OR domain simply not registered. "
                    "Cannot distinguish without a sinkhole page. "
                    "Check Monitor > Threat > DNS Security for a matching event."
                ),
                "evidence": {},
            }

        # Check if any resolved IP is a known sinkhole
        for ip in resolved_ips:
            if ip in self.sinkhole_ips:
                # DNS Security is active — the sinkhole IP is proof
                # The HTTP test to the sinkhole IP should give us the block page
                if import_http_result:
                    r = self.analyze_http(
                        import_http_result.get("body", ""),
                        import_http_result.get("status_code"),
                        import_http_result.get("headers", {}),
                    )
                    if r["verdict"] == "BLOCKED":
                        r["details"] = f"✅ DNS sinkheled to {ip} AND block page confirmed. {r['details']}"
                        r["evidence"]["sinkhole_ip"] = ip
                        return r
                # Sinkhole IP without block page — still strong evidence
                return {
                    "verdict": "BLOCKED",
                    "confidence": "HIGH",
                    "details": f"✅ Domain resolved to Prisma sinkhole IP {ip} — DNS Security is active and blocking this domain.",
                    "evidence": {
                        "engine": "Advanced DNS Security",
                        "detection_method": "sinkhole_ip",
                        "sinkhole_ip": ip,
                        "confidence": "HIGH",
                    },
                }

        # Resolved to a real (non-sinkhole) IP — apply HTTP result
        if import_http_result:
            r = self.analyze_http(
                import_http_result.get("body", ""),
                import_http_result.get("status_code"),
                import_http_result.get("headers", {}),
            )
            if r["verdict"] == "BLOCKED":
                r["details"] = f"DNS resolved to {resolved_ips} (not sinkheled) but HTTP was blocked by Prisma. {r['details']}"
            elif r["verdict"] == "NOT_BLOCKED":
                r["details"] = f"Domain resolved to {resolved_ips} and HTTP returned content — DNS Security did NOT block this. {r['details']}"
            return r

        # Resolved to real IP, no HTTP result
        return {
            "verdict": "NOT_BLOCKED",
            "confidence": "MEDIUM",
            "details": f"Domain resolved to {resolved_ips} — not sinkheled. DNS Security did not block this domain.",
            "evidence": {"detection_method": "real_ip_resolved"},
        }
