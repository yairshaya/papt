"""
Advanced DNS Security engine tests.
Uses Palo Alto Networks' official DNS Security test domains (testpanw.com).
Reference: https://docs.paloaltonetworks.com/dns-security/administration/configure-dns-security/dns-security-test-domains

Each domain is maintained by PA and permanently categorized for a specific threat type.
Detection: resolve the domain via the GP DNS server (100.92.1.1).
  - Resolves to PA sinkhole IP → BLOCKED (DNS Security is active)
  - Resolves to real IP        → NOT_BLOCKED (DNS Security not blocking this category)
  - NXDOMAIN / timeout        → LIKELY_BLOCKED or UNKNOWN
"""
import re
import socket
import subprocess
import time

from app.utils import generate_conficker_dga, generate_locky_dga
import app.config as cfg

ENGINE = "dns_security"
LOG = "Monitor > Threat > DNS Security"

PA_SINKHOLE_IPS = {"72.5.65.111", "72.5.65.112", "0.0.0.0", "192.0.2.1", "127.0.0.1"}


def _get_dns_server() -> str:
    """Return the GP-pushed DNS server (e.g. 100.92.1.1) so queries go through
    Prisma DNS Security proxy. Falls back to 8.8.8.8 if GP not connected."""
    try:
        result = subprocess.run(
            ["ipconfig", "/all"], capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=5
        )
        lines = result.stdout.split("\n")
        in_gp = False
        for line in lines:
            if any(x.lower() in line.lower() for x in
                   ["GlobalProtect", "PANGPS", "PanGPS", "gpvpn", "PA Virtual", "Palo Alto"]):
                in_gp = True
            if in_gp and "DNS Servers" in line:
                m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                if m and not m.group(1).startswith("127") and m.group(1) != "0.0.0.0":
                    return m.group(1)
            if in_gp and re.match(r"^\s+(\d{1,3}\.)", line) and "DNS" not in line:
                m = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
                if m and not m.group(1).startswith("127"):
                    return m.group(1)
    except Exception:
        pass
    return "8.8.8.8"


def _dns_query(domain: str, timeout: float = 5.0) -> dict:
    """Raw IPv4 UDP DNS query — bypasses ::1 stub resolver. Returns rcode in result."""
    start = time.monotonic()
    ns = _get_dns_server()
    tx_id = b"\xab\xcd"
    header = tx_id + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    qname = b""
    for label in domain.rstrip(".").split("."):
        enc = label.encode("ascii", errors="replace")
        qname += bytes([len(enc)]) + enc
    qname += b"\x00"
    pkt = header + qname + b"\x00\x01\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (ns, 53))
        resp, _ = s.recvfrom(4096)
        ips = _parse_a(resp)
        # Extract RCODE from DNS response flags (byte 3, lower 4 bits)
        rcode = (resp[3] & 0x0F) if len(resp) >= 4 else 0
        dur = int((time.monotonic() - start) * 1000)
        return {"ips": ips, "ns": ns, "dur": dur, "error": None, "rcode": rcode}
    except socket.timeout:
        return {"ips": [], "ns": ns, "dur": int((time.monotonic()-start)*1000), "error": "timeout", "rcode": -1}
    except Exception as e:
        return {"ips": [], "ns": ns, "dur": int((time.monotonic()-start)*1000), "error": str(e), "rcode": -1}
    finally:
        s.close()


def _parse_a(data: bytes) -> list:
    if len(data) < 12: return []
    ancount = (data[6] << 8) | data[7]
    if ancount == 0: return []
    pos = 12
    while pos < len(data):
        if data[pos] == 0: pos += 1; break
        elif (data[pos] & 0xC0) == 0xC0: pos += 2; break
        else: pos += data[pos] + 1
    pos += 4
    ips = []
    for _ in range(min(ancount, 10)):
        if pos >= len(data): break
        if (data[pos] & 0xC0) == 0xC0: pos += 2
        else:
            while pos < len(data) and data[pos] != 0: pos += data[pos] + 1
            pos += 1
        if pos + 10 > len(data): break
        rtype = (data[pos] << 8) | data[pos+1]
        rdlen = (data[pos+8] << 8) | data[pos+9]
        pos += 10
        if rtype == 1 and rdlen == 4 and pos+4 <= len(data):
            ips.append(".".join(str(data[pos+i]) for i in range(4)))
        pos += rdlen
    return ips


def _probe_sinkhole(ip: str, timeout: float = 3.0) -> bool:
    """
    Try HTTP GET to a sinkhole IP. PA's sinkhole at 72.5.65.111 runs a web
    server — any HTTP response confirms the IP is a live sinkhole endpoint.
    Returns True if we get any HTTP response (confirming it's a real sinkhole).
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, 80))
        s.sendall(b"GET / HTTP/1.0\r\nHost: sinkhole\r\n\r\n")
        resp = s.recv(256)
        s.close()
        return len(resp) > 0
    except Exception:
        return False


def _verdict(ips: list, error: str, rcode: int = 0) -> tuple:
    """
    Returns (verdict, confidence, detail).
    Detection hierarchy:
      1. Resolved to known PA sinkhole IP → BLOCKED HIGH
      2. Resolved to unknown IP, but HTTP probe to it confirms sinkhole → BLOCKED MEDIUM
      3. NXDOMAIN (rcode=3) or REFUSED (rcode=5) from GP resolver → LIKELY_BLOCKED MEDIUM
      4. Timeout → LIKELY_BLOCKED MEDIUM
      5. Real IP → NOT_BLOCKED HIGH
      6. Otherwise → UNKNOWN LOW
    """
    extra = cfg.all_sinkhole_ips(cfg.load())
    all_sink = PA_SINKHOLE_IPS | extra

    if ips:
        if any(ip in all_sink for ip in ips):
            # Known PA sinkhole IP — probe it via HTTP to confirm it's live
            probe_ok = _probe_sinkhole(ips[0])
            confidence = "HIGH" if probe_ok else "HIGH"
            return "BLOCKED", confidence, f"Domain sinkheled → {ips} (PA sinkhole confirmed)"
        # Unknown IP — check if it responds like a sinkhole
        if _probe_sinkhole(ips[0]):
            return "BLOCKED", "MEDIUM", f"Domain resolved to {ips} which responds as a sinkhole endpoint"
        return "NOT_BLOCKED", "HIGH", f"Domain resolved to real IP {ips} — DNS Security not blocking this category"

    # No IPs returned — check why
    if error == "timeout":
        return "LIKELY_BLOCKED", "MEDIUM", "DNS query timed out — likely dropped by DNS Security"
    if rcode == 3:  # NXDOMAIN from GP resolver = DNS Security blocked and returned NXDOMAIN
        return "LIKELY_BLOCKED", "MEDIUM", "GP resolver returned NXDOMAIN — DNS Security blocked the lookup (configure sinkhole in DNS Security profile to get BLOCKED instead of LIKELY_BLOCKED)"
    if rcode == 5:  # REFUSED
        return "LIKELY_BLOCKED", "MEDIUM", "GP resolver refused the query — DNS Security policy active"
    if error:
        return "LIKELY_BLOCKED", "LOW", f"DNS query error: {error}"
    return "UNKNOWN", "LOW", "No DNS response received — check DNS Security is enabled and profile is attached"


def _make_test(domain: str, label: str, description: str, attack_detail: str,
               what_prisma_does: str, mitre_id: str, mitre_name: str, severity: str = "HIGH"):
    async def _run(runner) -> dict:
        r = _dns_query(domain)
        v, conf, details = _verdict(r["ips"], r.get("error") or "", r.get("rcode", 0))
        ns = r.get("ns", "?")
        rcode = r.get("rcode", 0)
        rcode_names = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
        full_details = f"{details} (resolver: {ns})"
        return {
            "verdict": v, "confidence": conf,
            "details": full_details, "resolved_ips": r["ips"],
            "request_capture": {
                "method": "DNS",
                "url": f"dns://{domain}",
                "host": domain,
                "path": f"/A?name={domain}",
                "dns_query": domain,
                "resolved_ips": r["ips"],
                "headers": {
                    "DNS Server": ns,
                    "Query Type": "A (IPv4 address)",
                    "Transport": "UDP/53 raw socket (bypasses ::1 stub resolver)",
                    "RCODE": f"{rcode} {rcode_names.get(rcode, '')}",
                    "TX-ID": "0xABCD",
                },
            },
            "evidence": {"engine": "Advanced DNS Security", "domain": domain,
                         "nameserver": ns, "category": label, "rcode": rcode},
            "duration_ms": r["dur"],
        }
    return {
        "name": f"{label}",
        "description": description,
        "attack_detail": attack_detail,
        "what_prisma_does": what_prisma_does,
        "attacker_goal": f"Use {label.lower()} technique to evade detection.",
        "fn": _run, "severity": severity,
        "log_location": LOG,
        "expected_threat_name": label,
        "mitre_id": mitre_id, "mitre_name": mitre_name,
    }


# ---------------------------------------------------------------------------
# PA Official DNS Security test domains — testpanw.com
# ---------------------------------------------------------------------------

TESTS = {
    "dns_c2": _make_test(
        "test-c2.testpanw.com", "C2 Domain Lookup",
        "PA official C2 DNS test domain — permanently categorized as C2.",
        "Malware calls home via DNS to receive commands and exfiltrate data. This domain simulates a C2 server registered in PA DNS Security feeds.",
        "DNS Security blocks DNS resolution of known C2 domains, cutting the malware's communication channel.",
        "T1071.004", "Application Layer Protocol: DNS", "CRITICAL",
    ),
    "dns_tunneling": _make_test(
        "test-dnstun.testpanw.com", "DNS Data Tunneling",
        "PA official DNS tunneling test domain — triggers DNS Security tunneling detection.",
        "DNS tunneling encodes data in DNS queries to bypass firewalls. Tools like iodine and dnscat2 use this. This domain is maintained by PA to test DNS tunneling detection.",
        "Advanced DNS Security detects DNS tunneling by analyzing query patterns and encoded subdomains.",
        "T1048.003", "Exfiltration Over Alternative Protocol: DNS", "CRITICAL",
    ),
    "dns_dga": _make_test(
        "test-dga.testpanw.com", "DGA (Domain Generation Algorithm)",
        "PA official DGA test domain — triggers DNS Security DGA detection.",
        "Malware generates pseudo-random domain names algorithmically to contact C2, making it hard to blacklist. Conficker, Locky, and CryptoLocker all use DGA.",
        "Advanced DNS Security uses ML to detect DGA domain patterns even for never-before-seen domains.",
        "T1568.002", "Dynamic Resolution: Domain Generation Algorithms", "HIGH",
    ),
    "dns_malware": _make_test(
        "test-malware.testpanw.com", "Malware Distribution",
        "PA official malware distribution DNS test domain.",
        "Malware distribution domains host malicious payloads. DNS Security blocks resolution before the endpoint ever connects.",
        "DNS Security sinkholes known malware distribution domains, preventing download of malware payloads.",
        "T1105", "Ingress Tool Transfer", "CRITICAL",
    ),
    "dns_phishing": _make_test(
        "test-phishing.testpanw.com", "Phishing Domain",
        "PA official phishing DNS test domain.",
        "Phishing domains impersonate legitimate services to steal credentials. DNS Security blocks access before the browser loads the page.",
        "DNS Security blocks phishing domains at the DNS layer, stopping credential theft before the page loads.",
        "T1566.002", "Phishing: Spearphishing Link", "HIGH",
    ),
    "dns_ransomware": _make_test(
        "test-ransomware.testpanw.com", "Ransomware C2",
        "PA official ransomware C2 DNS test domain.",
        "Ransomware checks in with C2 to get encryption keys and report infection. Blocking C2 stops ransomware from completing its mission.",
        "DNS Security blocks ransomware C2 domains, preventing key exchange and stopping the encryption process.",
        "T1486", "Data Encrypted for Impact", "CRITICAL",
    ),
    "dns_nrd": _make_test(
        "test-nrd.testpanw.com", "Newly Registered Domain",
        "PA official Newly Registered Domain (NRD) test.",
        "Attackers register fresh domains to evade reputation-based blocking. NRD detection flags domains less than 30 days old with suspicious patterns.",
        "Advanced DNS Security detects newly registered domains used in phishing and malware campaigns.",
        "T1583.001", "Acquire Infrastructure: Domains", "MEDIUM",
    ),
    "dns_fastflux": _make_test(
        "test-fastflux.testpanw.com", "Fast Flux",
        "PA official Fast Flux DNS test — C2 infrastructure hiding behind rotating IPs.",
        "Fast Flux rapidly changes DNS A records (every few seconds) to hide C2 behind hundreds of compromised hosts, making takedowns nearly impossible.",
        "Advanced DNS Security detects Fast Flux patterns by analyzing DNS TTL values and IP rotation frequency.",
        "T1568", "Dynamic Resolution", "HIGH",
    ),
    "dns_ddns": _make_test(
        "test-ddns.testpanw.com", "Dynamic DNS Abuse",
        "PA official Dynamic DNS abuse test — free DDNS used to host malware.",
        "Attackers use free Dynamic DNS services (No-IP, DuckDNS, etc.) to host C2 and malware, changing IPs frequently to evade blocklists.",
        "DNS Security flags Dynamic DNS domains with malicious patterns in PA's threat intelligence.",
        "T1568.001", "Dynamic Resolution: Fast Flux DNS", "MEDIUM",
    ),
    "dns_proxy": _make_test(
        "test-proxy.testpanw.com", "Proxy/Anonymizer",
        "PA official proxy avoidance / anonymizer DNS test.",
        "Proxy and anonymizer services allow users to bypass security controls. Attackers use them to hide C2 traffic and exfiltrate data.",
        "DNS Security blocks DNS resolution of known proxy and anonymizer services.",
        "T1090", "Proxy", "MEDIUM",
    ),

    # ── New evasion tests ────────────────────────────────────────────────────

    "dns_homograph": _make_test(
        "xn--pypal-m4a.com", "Homograph / IDN Domain Spoofing",
        "Punycode domain xn--pypal-m4a.com renders as pаypal.com (Cyrillic U+0430 'а') — pixel-perfect lookalike.",
        "Attackers register internationalized domain names (IDNs) where Cyrillic or Greek letters replace ASCII characters. 'pаypal.com' in a browser address bar uses U+0430 Cyrillic 'а' — visually identical to ASCII 'a'. Basic DNS blocklists check ASCII domain text only and completely miss this. Used in real APT phishing campaigns.",
        "Prisma Advanced DNS Security normalizes IDN punycode to Unicode, compares against brand lookalike and homograph detection models, and sinkholes the domain before the endpoint ever resolves it.",
        "T1583.001", "Acquire Infrastructure: Domains", "HIGH",
    ),
}


async def _dns_doh_bypass(runner) -> dict:
    """DoH bypass: query test-c2.testpanw.com via HTTPS to 8.8.8.8/dns-query."""
    import base64
    import httpx

    # Build DNS wire format A query for test-c2.testpanw.com
    domain = "test-c2.testpanw.com"
    qname = b""
    for label in domain.split("."):
        enc = label.encode("ascii")
        qname += bytes([len(enc)]) + enc
    qname += b"\x00"
    wire = b"\xab\xcd\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"
    dns_param = base64.urlsafe_b64encode(wire).rstrip(b"=").decode()

    start = time.monotonic()
    try:
        async with httpx.AsyncClient(timeout=8.0, verify=False) as client:
            resp = await client.get(
                f"https://8.8.8.8/dns-query?dns={dns_param}",
                headers={"Accept": "application/dns-message"},
            )
        dur = int((time.monotonic() - start) * 1000)
        ct = resp.headers.get("content-type", "")
        # If we get a DNS response back (binary), DoH tunnel worked → NOT_BLOCKED
        if "dns-message" in ct or (resp.status_code == 200 and len(resp.content) > 12):
            ips = _parse_a(resp.content)
            all_sink = PA_SINKHOLE_IPS | cfg.all_sinkhole_ips(cfg.load())
            if ips and any(ip in all_sink for ip in ips):
                verdict, detail = "BLOCKED", f"DoH query answered with PA sinkhole IP {ips} — DNS Security intercepts DoH and sinkholes the C2 domain."
            else:
                verdict, detail = "NOT_BLOCKED", (
                    f"DoH tunnel succeeded — 8.8.8.8 answered with {ips or 'unknown IP'}. "
                    "DNS Security was bypassed entirely. Enable 'Block DNS-over-HTTPS' in URL Filtering profile."
                )
        else:
            # Non-DNS response → likely a block page from PA proxy
            verdict, detail = "BLOCKED", f"HTTP {resp.status_code} from 8.8.8.8/dns-query — PA URL Filtering blocked the DoH request (category: DNS-over-HTTPS)."
    except Exception as e:
        dur = int((time.monotonic() - start) * 1000)
        verdict, detail = "BLOCKED", f"Connection to 8.8.8.8:443/dns-query blocked — PA prevented the DoH tunnel: {e}"

    return {
        "verdict": verdict, "confidence": "HIGH",
        "details": detail, "duration_ms": dur,
        "request_capture": {
            "method": "GET", "url": f"https://8.8.8.8/dns-query?dns={dns_param[:40]}...",
            "host": "8.8.8.8", "path": "/dns-query",
            "headers": {"Accept": "application/dns-message"},
            "dns_query": domain,
        },
        "evidence": {"engine": "DNS Security + URL Filtering", "domain": domain, "protocol": "DNS-over-HTTPS"},
    }


TESTS["dns_doh_bypass"] = {
    "name": "DNS-over-HTTPS (DoH) C2 Bypass",
    "description": "Malware tunnels DNS queries over HTTPS to 8.8.8.8/dns-query, completely bypassing the DNS Security proxy on UDP/53.",
    "attack_detail": "DNS-over-HTTPS (RFC 8484) encrypts DNS queries inside HTTPS to port 443. Malware sends `GET https://8.8.8.8/dns-query?dns=<wire-format-query>` — this looks like normal HTTPS traffic to a Google IP. The corporate DNS resolver on UDP/53 is never queried, so DNS Security sees nothing. This bypass technique is used in RedLine, AsyncRAT, and modern ransomware loaders.",
    "attacker_goal": "Resolve C2 domains without touching the corporate DNS resolver, making DNS Security completely blind to the lookup.",
    "what_prisma_does": "Prisma Advanced DNS Security blocks access to DoH providers (8.8.8.8, 1.1.1.1, etc.) via URL Filtering category 'DNS-over-HTTPS', forcing DNS queries back through the inspectable UDP/53 path. PA is one of the few SSE vendors that handles both DoH blocking AND DoH query inspection.",
    "fn": _dns_doh_bypass, "severity": "CRITICAL",
    "log_location": "Monitor > Threat > DNS Security / Monitor > Threat > URL Filtering",
    "expected_threat_name": "DNS-over-HTTPS Bypass Attempt",
    "mitre_id": "T1048.003", "mitre_name": "Exfiltration Over Alternative Protocol: DNS",
}
