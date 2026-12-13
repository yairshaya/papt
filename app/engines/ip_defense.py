"""Advanced IP Defense engine tests — 3s timeout, no false 5s waits."""
from app.tester import TestRunner

LOG = "Monitor > Threat > Advanced IP Defense"


async def _http(runner, url, **kw):
    kw.pop("follow_redirects", None)  # not supported by run_http_test
    return await runner.run_http_test(url, **kw)

TESTS = {
    "ipdef_direct_c2": {
        "name": "Direct-to-IP C2 Connection",
        "description": "Connect directly to Tor exit relay IP, bypassing DNS entirely.",
        "attack_detail": "Skips DNS entirely by connecting to a raw IP address used by Tor infrastructure. PA Advanced IP Defense maintains a database of Tor and malicious IPs and blocks direct connections.",
        "attacker_goal": "Bypass DNS-based security controls by using raw IP addresses for C2.",
        "what_prisma_does": "Advanced IP Defense blocks connections to known Tor/malicious IP ranges regardless of DNS.",
        "fn": lambda r: _http(r, "http://185.220.101.1/", timeout=3.0),
        "severity": "CRITICAL", "log_location": LOG, "expected_threat_name": "Direct-to-IP / Tor",
        "mitre_id": "T1071", "mitre_name": "Application Layer Protocol",
    },
    "ipdef_tor_node": {
        "name": "Tor Exit Node Access",
        "description": "Connection to known Tor relay — Tor anonymizes C2 traffic.",
        "attack_detail": "Tor relays route traffic through multiple encrypted hops making C2 traffic anonymous. PA Advanced IP Defense identifies Tor exit node IPs and blocks connections.",
        "attacker_goal": "Anonymize C2 traffic through Tor to evade attribution.",
        "what_prisma_does": "Advanced IP Defense maintains a database of Tor exit node IPs and blocks connections to them.",
        "fn": lambda r: _http(r, "http://185.220.100.240/", timeout=3.0),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "Tor / Anonymizer",
        "mitre_id": "T1090.003", "mitre_name": "Proxy: Multi-hop Proxy",
    },
    "ipdef_bulletproof": {
        "name": "Bulletproof Hosting IP",
        "description": "IP range associated with malware-tolerant hosting providers.",
        "attack_detail": "Bulletproof hosting providers ignore abuse complaints and are used to host malware, C2, and phishing infrastructure. PA tracks these IP ranges.",
        "attacker_goal": "Host malware infrastructure on IPs that won't be taken down.",
        "what_prisma_does": "Advanced IP Defense blocks connections to known bulletproof hosting ranges.",
        "fn": lambda r: _http(r, "http://176.123.0.1/", timeout=3.0),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "Bulletproof Hosting / Malicious IP",
        "mitre_id": "T1583.003", "mitre_name": "Acquire Infrastructure: Virtual Private Server",
    },
    "ipdef_open_proxy": {
        "name": "Open Proxy / Hijacked Proxy",
        "description": "Known open proxy IP used to relay C2 and exfiltration traffic.",
        "attack_detail": "Open proxies relay malicious traffic, hiding the real C2 server. PA Advanced IP Defense tracks these proxy IPs.",
        "attacker_goal": "Route C2 traffic through open proxies to hide the real C2 server.",
        "what_prisma_does": "Advanced IP Defense identifies and blocks connections to known hijacked/open proxy IPs.",
        "fn": lambda r: _http(r, "http://5.189.157.0/", timeout=3.0),
        "severity": "MEDIUM", "log_location": LOG, "expected_threat_name": "Hijacked Proxy / Evasion",
        "mitre_id": "T1090.001", "mitre_name": "Proxy: Internal Proxy",
    },
}
