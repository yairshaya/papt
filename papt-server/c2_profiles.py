"""
PAPT C2 Listener Profiles
==========================
Implements real Cobalt Strike and Sliver C2 HTTP/HTTPS profiles.
These are NOT malicious — they simulate the TRAFFIC PATTERNS that
PA Advanced Threat Prevention is trained to detect.

Cobalt Strike default HTTP malleable C2 profile:
  - GET /submit.php with Cookie: __utmz=... (base64 session ID)
  - Response: document.write('...') containing netbios-encoded data

Sliver C2 (specifically mentioned in PA ATP docs):
  - TLSv1.3 only
  - Protobuf-encoded messages
  - Specific certificate CN patterns
"""

import base64
import binascii
import hashlib
import logging
import time
import re
from collections import defaultdict, deque
from typing import Optional

log = logging.getLogger("papt.c2")

# Event log — client checks this to verify if C2 traffic arrived
_c2_checkins: deque = deque(maxlen=500)
_c2_by_session: dict[str, deque] = defaultdict(lambda: deque(maxlen=100))


def record_checkin(session_id: str, profile: str, data: dict):
    entry = {
        "ts": time.time(),
        "session_id": session_id,
        "profile": profile,
        **data,
    }
    _c2_checkins.append(entry)
    _c2_by_session[session_id].append(entry)
    log.info("C2 checkin: profile=%s session=%s", profile, session_id[:12])


def get_checkins(session_id: Optional[str] = None, since: float = 0.0) -> list:
    if session_id:
        return [e for e in _c2_by_session.get(session_id, []) if e["ts"] > since]
    return [e for e in _c2_checkins if e["ts"] > since]


# ---------------------------------------------------------------------------
# Cobalt Strike default HTTP profile detection / response
# ---------------------------------------------------------------------------

CS_DEFAULT_URIS = [
    "/submit.php",
    "/api/key",
    "/j.ad",
    "/jquery-3.3.1.min.js",
    "/____cstrike_win32_client_assets____/",
]

# The __utmz cookie format used by CS default profile:
# __utmz={session}.{time}.1.1.utmcsr={b64_metadata}|utmccn=(referral)|utmcmd=referral|utmcct=/
CS_UTMZ_PATTERN = re.compile(
    r"__utmz=(?P<session>[0-9]+)\.(?P<time>[0-9]+)\.[0-9]+\.[0-9]+\.utmcsr=(?P<metadata>[A-Za-z0-9+/=]+)"
)


def parse_cs_beacon(request_headers: dict, uri: str, body: bytes) -> Optional[dict]:
    """
    Detect and decode a Cobalt Strike HTTP beacon request.
    Returns parsed beacon data or None if not a CS beacon.
    """
    # Check URI matches CS patterns
    is_cs_uri = any(uri.startswith(u) for u in CS_DEFAULT_URIS)

    # Check User-Agent (CS default uses Windows browser UAs)
    ua = request_headers.get("user-agent", "")
    is_cs_ua = any(x in ua for x in [
        "MAAU", "Windows NT 6.1",  # CS default profile UA markers
        "Trident/5.0", "MSIE 9.0",
    ])

    # Check Cookie for __utmz metadata
    cookie = request_headers.get("cookie", "")
    session_id = None
    metadata_decoded = None
    if cookie:
        m = CS_UTMZ_PATTERN.search(cookie)
        if m:
            session_id = m.group("session")
            try:
                metadata_decoded = base64.b64decode(m.group("metadata") + "==").hex()[:64]
            except Exception:
                metadata_decoded = m.group("metadata")[:64]

    if is_cs_uri or is_cs_ua or session_id:
        return {
            "uri": uri,
            "user_agent": ua[:100],
            "session_id": session_id or hashlib.md5(cookie.encode()).hexdigest()[:8],
            "metadata": metadata_decoded,
            "is_cs_uri": is_cs_uri,
            "is_cs_ua": is_cs_ua,
            "has_utmz": bool(session_id),
        }
    return None


def make_cs_response(session_id: str) -> dict:
    """
    Generate a Cobalt Strike-style HTTP response.
    Returns headers and body matching the default CS server profile.
    """
    # Fake "command" encoded as netbios-style (mimics CS response)
    fake_cmd = f"sleep 30; checkin {session_id[:8]}"
    encoded = base64.b64encode(fake_cmd.encode()).decode()
    body = f"document.write('{encoded}')".encode()

    return {
        "status_code": 200,
        "headers": {
            "Server": "Apache",
            "Content-Type": "text/javascript; charset=utf-8",
            "Cache-Control": "max-age=0, no-cache",
            "X-Powered-By": "PHP/7.4.3",
        },
        "body": body,
    }


# ---------------------------------------------------------------------------
# Sliver C2 patterns (PA ATP explicitly detects Sliver over TLSv1.3)
# ---------------------------------------------------------------------------

SLIVER_DEFAULT_PATHS = [
    "/css/bootstrap.min.css",
    "/static/bootstrap.bundle.min.js",
    "/api/v1/client/ping",
    "/wsman",
    "/sdk",
]

SLIVER_UA_PATTERNS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:97.0) Gecko/20100101 Firefox/97.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 12_2_1) AppleWebKit/605.1.15",
]


def parse_sliver_beacon(request_headers: dict, uri: str, body: bytes) -> Optional[dict]:
    """Detect Sliver C2 HTTP/HTTPS beacon."""
    is_sliver_uri = any(uri.startswith(p) for p in SLIVER_DEFAULT_PATHS)
    ua = request_headers.get("user-agent", "")
    is_sliver_ua = any(p in ua for p in SLIVER_UA_PATTERNS)

    # Sliver uses protobuf encoding — check for binary content
    content_type = request_headers.get("content-type", "")
    is_binary = "octet-stream" in content_type or "protobuf" in content_type

    if is_sliver_uri or is_sliver_ua or (is_binary and len(body) > 10):
        return {
            "uri": uri,
            "user_agent": ua[:100],
            "content_type": content_type,
            "body_size": len(body),
            "has_binary_body": is_binary,
        }
    return None


def make_sliver_response(session_id: str) -> dict:
    """Generate a Sliver-style HTTP response (protobuf-ish binary)."""
    # Fake protobuf-encoded response (just random binary with protobuf-like field tags)
    fake_proto = bytes([0x0a, 0x10]) + session_id.encode()[:16] + bytes([0x12, 0x04, 0x00, 0x00, 0x1e, 0x00])
    return {
        "status_code": 200,
        "headers": {
            "Content-Type": "application/octet-stream",
            "Cache-Control": "no-store",
        },
        "body": fake_proto,
    }
