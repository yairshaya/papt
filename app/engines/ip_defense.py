"""Advanced IP Defense engine tests."""
from app.tester import TestRunner

LOG = "Monitor > Threat > Advanced IP Defense"


async def _http(runner, url, **kw): return await runner.run_http_test(url, **kw)

TESTS = {
    "ipdef_direct_c2": {
        "name": "Direct-to-IP C2 Connection",
        "description": "Connect directly to malicious IP, bypassing DNS.",
        "fn": lambda r: _http(r, "http://45.95.168.0/c2/beacon", timeout=6.0, follow_redirects=False),
        "severity": "CRITICAL",
        "log_location": LOG, "expected_threat_name": "Direct-to-IP / Evasive C2",
        "mitre_id": "T1071", "mitre_name": "Application Layer Protocol",
    },
    "ipdef_tor_node": {
        "name": "Tor Exit Node Access",
        "description": "Connection attempt to known Tor relay infrastructure.",
        "fn": lambda r: _http(r, "http://185.220.101.1/", timeout=6.0, follow_redirects=False),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "Tor / Anonymizer",
        "mitre_id": "T1090.003", "mitre_name": "Proxy: Multi-hop Proxy",
    },
    "ipdef_bulletproof": {
        "name": "Bulletproof Hosting IP",
        "description": "IP range associated with malware-tolerant hosting.",
        "fn": lambda r: _http(r, "http://176.123.0.1/", timeout=5.0, follow_redirects=False),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "Bulletproof Hosting / Malicious IP",
        "mitre_id": "T1583.003", "mitre_name": "Acquire Infrastructure: Virtual Private Server",
    },
    "ipdef_open_proxy": {
        "name": "Hijacked / Open Proxy",
        "description": "Known open proxy used to relay C2 / exfiltration.",
        "fn": lambda r: _http(r, "http://5.189.157.0:8080/", timeout=5.0, follow_redirects=False),
        "severity": "MEDIUM",
        "log_location": LOG, "expected_threat_name": "Hijacked Proxy / Evasion",
        "mitre_id": "T1090.001", "mitre_name": "Proxy: Internal Proxy",
    },
}
