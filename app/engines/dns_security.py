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

PA_SINKHOLE_IPS = {"72.5.65.111", "72.5.65.112", "0.0.0.0", "192.0.2.1"}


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
    """Raw IPv4 UDP DNS query — bypasses ::1 stub resolver."""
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
        dur = int((time.monotonic() - start) * 1000)
        return {"ips": ips, "ns": ns, "dur": dur, "error": None}
    except socket.timeout:
        return {"ips": [], "ns": ns, "dur": int((time.monotonic()-start)*1000), "error": "timeout"}
    except Exception as e:
        return {"ips": [], "ns": ns, "dur": int((time.monotonic()-start)*1000), "error": str(e)}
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


def _verdict(ips: list, error: str) -> str:
    extra = cfg.all_sinkhole_ips(cfg.load())
    all_sink = PA_SINKHOLE_IPS | extra
    if ips and any(ip in all_sink for ip in ips):
        return "BLOCKED"
    if ips:
        return "NOT_BLOCKED"
    if error == "timeout":
        return "LIKELY_BLOCKED"
    return "UNKNOWN"


def _make_test(domain: str, label: str, description: str, attack_detail: str,
               what_prisma_does: str, mitre_id: str, mitre_name: str, severity: str = "HIGH"):
    async def _run(runner) -> dict:
        r = _dns_query(domain)
        v = _verdict(r["ips"], r.get("error") or "")
        ns = r.get("ns", "?")
        if v == "BLOCKED":
            details = f"Domain sinkheled to {r['ips']} via {ns} — DNS Security is active for {label} category."
        elif v == "NOT_BLOCKED":
            details = f"Resolved to {r['ips']} via {ns} — DNS Security is NOT blocking {label}. Check DNS Security profile action is set to Block."
        elif v == "LIKELY_BLOCKED":
            details = f"Timeout via {ns} — likely blocked by DNS Security. Check Monitor > Threat > DNS Security."
        else:
            details = f"NXDOMAIN or no response via {ns}. Check DNS Security is enabled and profile is attached."
        return {"verdict": v, "confidence": "HIGH" if v == "BLOCKED" else "MEDIUM",
                "details": details, "resolved_ips": r["ips"],
                "evidence": {"engine": "Advanced DNS Security", "domain": domain,
                             "nameserver": ns, "category": label},
                "duration_ms": r["dur"]}
    return {
        "name": f"PA Official — {label}",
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
        "test-c2.testpanw.com", "C2 (Command & Control)",
        "PA official C2 DNS test domain — permanently categorized as C2.",
        "Malware calls home via DNS to receive commands and exfiltrate data. This domain simulates a C2 server registered in PA DNS Security feeds.",
        "DNS Security blocks DNS resolution of known C2 domains, cutting the malware's communication channel.",
        "T1071.004", "Application Layer Protocol: DNS", "CRITICAL",
    ),
    "dns_tunneling": _make_test(
        "test-dnstun.testpanw.com", "DNS Tunneling",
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
}
