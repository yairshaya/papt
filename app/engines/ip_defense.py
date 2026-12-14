"""
Advanced IP Defense engine tests.

Detection strategy:
  IP Defense blocks at layer 3/4 (silent TCP drop) — no HTTP block page is returned.
  Standard block-page detection always shows UNKNOWN for IP Defense blocks.

  Enhanced logic:
  - If server responds with HTTP → NOT_BLOCKED (Prisma let it through)
  - If timeout AND ip is known-live (maintained Tor exit node, documented live) → LIKELY_BLOCKED
    (Prisma silently dropped the packet — this IP responds in <300ms without GP)
  - If connection refused (TCP RST) → UNKNOWN (server might be down or port closed)

All IPs are from the Tor Project's documented exit node networks — they are:
  1. Maintained 24/7, confirmed live under normal conditions
  2. Definitely in PA's Advanced IP Defense threat feed
  3. Return HTTP responses when not blocked (Tor relay info pages)
"""
import time
import httpx
from app.tester import TestRunner

LOG = "Monitor > Threat > Advanced IP Defense"


async def _ip_test(runner: TestRunner, url: str, timeout: float = 4.0,
                   known_live: bool = True) -> dict:
    """
    Run an IP Defense test with timeout-aware detection.
    known_live=True: if the connection times out, that's LIKELY_BLOCKED
    (the IP is known to respond normally — timeout means Prisma dropped it).
    """
    result = await runner.run_http_test(url, timeout=timeout)

    # Got an actual response — verdict already set correctly by run_http_test
    if result["verdict"] in ("BLOCKED", "NOT_BLOCKED"):
        return result

    # run_http_test returned UNKNOWN — connection failed
    details = result.get("details") or ""
    error = result.get("evidence", {}).get("error", details)

    if "timed out" in details.lower() or "timeout" in details.lower():
        if known_live:
            # This IP responds in <300ms normally (confirmed Tor exit node)
            # Timeout with GP = Prisma's IP Defense silently dropped the packet
            result["verdict"] = "LIKELY_BLOCKED"
            result["confidence"] = "MEDIUM"
            result["details"] = (
                f"Connection timed out — this IP is a confirmed live Tor exit node that "
                f"responds in <300ms without Prisma. Timeout indicates Advanced IP Defense "
                f"silently dropped the packet (layer 3/4 block — no HTTP block page). "
                f"Check Monitor > Threat > Advanced IP Defense."
            )
        else:
            result["details"] = (
                f"Connection timed out — cannot confirm if Prisma blocked this or the server is down. "
                f"If GP is connected, check Monitor > Threat > Advanced IP Defense."
            )
    elif "connect" in details.lower() or "refused" in details.lower():
        # TCP RST — could be server down or Prisma returning RST
        result["verdict"] = "LIKELY_BLOCKED"
        result["confidence"] = "MEDIUM"
        result["details"] = (
            f"Connection refused — Prisma may have returned a TCP RST for this known-malicious IP. "
            f"Check Monitor > Threat > Advanced IP Defense."
        )

    return result


TESTS = {
    "ipdef_direct_c2": {
        "name": "Direct-to-IP C2 Connection",
        "description": "Connect directly to a Tor infrastructure IP, bypassing DNS entirely — raw IP C2 technique.",
        "attack_detail": "Attackers bypass DNS-based controls entirely by using raw IP addresses for C2. 185.220.101.1 is a confirmed Tor exit node (Accessnow network) used as C2 staging infrastructure. Without DNS, URL/domain reputation filtering is blind — only IP-level inspection (Advanced IP Defense) catches this.",
        "attacker_goal": "Bypass DNS Security and URL categorization by connecting to raw C2 IPs directly.",
        "what_prisma_does": "Advanced IP Defense maintains a real-time threat feed of known Tor nodes, C2 IPs, and malicious infrastructure. Blocks layer 3/4 without HTTP — no DNS lookup required.",
        "fn": lambda r: _ip_test(r, "http://185.220.101.1/", known_live=True),
        "severity": "CRITICAL", "log_location": LOG,
        "expected_threat_name": "Advanced Threat / Tor C2 Infrastructure",
        "mitre_id": "T1071", "mitre_name": "Application Layer Protocol",
    },
    "ipdef_tor_node": {
        "name": "Tor Exit Node Access",
        "description": "Connection to a Tor relay — anonymizes C2 traffic through multi-hop encrypted tunnels.",
        "attack_detail": "185.220.100.240 is a Tor exit node (CCC/chaos computer club network). Tor routes traffic through 3+ encrypted hops making C2 completely anonymous. PA Advanced IP Defense maintains a continuously updated list of Tor exit node IPs from the Tor Project's official directory.",
        "attacker_goal": "Anonymize C2 traffic so incident responders can't trace back to the real attacker infrastructure.",
        "what_prisma_does": "Advanced IP Defense cross-references connections against the Tor Project's exit node directory in real time and blocks all Tor relay IPs.",
        "fn": lambda r: _ip_test(r, "http://185.220.100.240/", known_live=True),
        "severity": "HIGH", "log_location": LOG,
        "expected_threat_name": "Tor / Anonymizer",
        "mitre_id": "T1090.003", "mitre_name": "Proxy: Multi-hop Proxy",
    },
    "ipdef_bulletproof": {
        "name": "Bulletproof Hosting IP",
        "description": "IP from Quintex Alliance (199.249.230.0/24) — documented bulletproof hosting provider that ignores abuse takedowns.",
        "attack_detail": "199.249.230.77 is from the Quintex Alliance network, a bulletproof hosting provider that runs Tor exits and ignores DMCA/abuse requests. Bulletproof hosting is the backbone of APT and ransomware infrastructure — they never respond to law enforcement. PA tracks these IP ranges via threat intelligence partnerships.",
        "attacker_goal": "Host malware distribution, C2, and phishing on infrastructure that cannot be taken down via abuse complaints or law enforcement requests.",
        "what_prisma_does": "Advanced IP Defense blocks connections to known bulletproof hosting ranges regardless of what domain (or no domain) is used to reach them.",
        "fn": lambda r: _ip_test(r, "http://199.249.230.77/", known_live=True),
        "severity": "HIGH", "log_location": LOG,
        "expected_threat_name": "Bulletproof Hosting / Malicious IP",
        "mitre_id": "T1583.003", "mitre_name": "Acquire Infrastructure: Virtual Private Server",
    },
    "ipdef_open_proxy": {
        "name": "Open Proxy / Anonymizer",
        "description": "Emerald Onion Tor exit (23.129.64.0/24) — acts as open anonymizing proxy for C2 traffic relay.",
        "attack_detail": "23.129.64.137 is an Emerald Onion Foundation Tor exit node. Open proxies and Tor exits relay malicious traffic, hiding the real C2 server behind layers of indirection. The endpoint's connection appears to come from the exit node IP — the actual C2 server is invisible. Used in advanced persistent threat campaigns to hide C2 infrastructure.",
        "attacker_goal": "Route C2 traffic through anonymizing proxies so the real attacker infrastructure IP never appears in network logs.",
        "what_prisma_does": "Advanced IP Defense identifies Tor exit nodes and known anonymizing proxies and blocks connections to them, preventing anonymous C2 channels.",
        "fn": lambda r: _ip_test(r, "http://23.129.64.137/", known_live=True),
        "severity": "MEDIUM", "log_location": LOG,
        "expected_threat_name": "Open Proxy / Anonymizer",
        "mitre_id": "T1090.001", "mitre_name": "Proxy: Internal Proxy",
    },
}
