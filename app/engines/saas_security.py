"""SaaS Security / CASB engine tests."""
from app.tester import TestRunner

LOG = "Monitor > SaaS Security / Cloud Access"


async def _http(runner, url, **kw): return await runner.run_http_test(url, **kw)

TESTS = {
    "saas_mega": {
        "name": "Unsanctioned Cloud Storage (Mega.nz)",
        "description": "Access to Mega.nz — unsanctioned cloud storage used for data exfiltration.",
        "attack_detail": "Mega.nz is frequently used to exfiltrate data because of its end-to-end encryption. If not sanctioned by the organization, SaaS Security should block access.",
        "attacker_goal": "Exfiltrate data to unsanctioned cloud storage bypassing DLP.",
        "what_prisma_does": "SaaS Security identifies Mega.nz as an unsanctioned application and blocks access based on policy.",
        "fn": lambda r: _http(r, "https://www.mega.nz/"),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "SaaS: Unsanctioned App",
        "mitre_id": "T1567.002", "mitre_name": "Exfiltration to Cloud Storage",
    },
    "saas_pastebin": {
        "name": "Shadow IT — Pastebin Access",
        "description": "Pastebin — common for C2 staging, data leaks, and malware hosting.",
        "attack_detail": "Attackers use Pastebin to host C2 configuration, stolen credentials, and malware. It blends with legitimate developer traffic.",
        "attacker_goal": "Host C2 config or stolen data in a way that blends with legitimate web traffic.",
        "what_prisma_does": "SaaS Security can identify Pastebin as shadow IT and enforce policy based on risk rating.",
        "fn": lambda r: _http(r, "https://pastebin.com/"),
        "severity": "MEDIUM", "log_location": LOG, "expected_threat_name": "SaaS: Shadow IT / Pastebin",
        "mitre_id": "T1102", "mitre_name": "Web Service",
    },
    "saas_anon_transfer": {
        "name": "Anonymous File Transfer (tmpfiles.org)",
        "description": "Anonymous file transfer service used for exfiltration and malware staging.",
        "attack_detail": "Anonymous file transfer services allow uploading files without authentication, making them useful for staging malware downloads or exfiltrating data. tmpfiles.org is a live service used for this.",
        "attacker_goal": "Exfiltrate data or stage malware via anonymous file hosting.",
        "what_prisma_does": "SaaS Security identifies anonymous file transfer services and blocks uploads/downloads based on policy.",
        "fn": lambda r: _http(r, "https://tmpfiles.org/", timeout=10.0),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "SaaS: Anonymous File Upload",
        "mitre_id": "T1567", "mitre_name": "Exfiltration Over Web Service",
    },

    # ── New CASB / shadow-IT tests ────────────────────────────────────────────

    "saas_discord_cdn": {
        "name": "Discord CDN Malware Staging",
        "description": "Attackers upload malware to Discord and share CDN links — cdn.discordapp.com delivers any file without authentication.",
        "attack_detail": "Threat actors upload malware binaries to Discord servers and use the resulting CDN links (cdn.discordapp.com/attachments/...) as a free, TLS-protected, high-uptime malware distribution point. The CDN link works forever and delivers any file type. URL categorization tools see 'Discord' (allowed in most orgs) and pass it. Documented in Raccoon Stealer, BazarLoader, AsyncRAT, and FluBot campaigns. Trend Micro reported 10,000+ malware samples hosted on Discord CDN in 2024.",
        "attacker_goal": "Host and deliver malware via a CDN that most organizations whitelist as a 'gaming/communication app', bypassing domain reputation and URL category filtering.",
        "what_prisma_does": "Prisma CASB identifies Discord CDN attachment downloads and can block file downloads from Discord while allowing chat. WildFire inspects the downloaded file content regardless of the CDN source.",
        "fn": lambda r: _http(r, "https://cdn.discordapp.com/", timeout=10.0),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "CASB: Discord CDN Malware Staging",
        "mitre_id": "T1102.001", "mitre_name": "Web Service: Dead Drop Resolver",
    },
    "saas_onedrive_personal": {
        "name": "Personal OneDrive (Shadow IT Exfiltration)",
        "description": "Personal OneDrive vs corporate OneDrive — CASB must distinguish tenant and block personal account uploads.",
        "attack_detail": "Data exfiltration via personal OneDrive is a critical CASB blind spot: the traffic goes to legitimate Microsoft domains (onedrive.live.com, 1drv.ms) over HTTPS. URL Filtering sees 'Microsoft OneDrive' and allows it. CASB must distinguish between corporate-managed tenants and personal free accounts. An employee can drag sensitive files to onedrive.live.com (personal) and IT has no visibility. This is a DOCUMENTED exfiltration technique used in insider threat cases.",
        "attacker_goal": "Exfiltrate corporate data to a personal OneDrive account using legitimate Microsoft infrastructure that bypasses all URL category and domain reputation controls.",
        "what_prisma_does": "Prisma CASB uses tenant restriction enforcement — it identifies traffic to onedrive.live.com (personal) vs sharepoint.com (corporate), blocking uploads to personal accounts while allowing corporate OneDrive.",
        "fn": lambda r: _http(r, "https://onedrive.live.com/", timeout=10.0),
        "severity": "CRITICAL", "log_location": LOG, "expected_threat_name": "CASB: Personal OneDrive / Tenant Restriction Bypass",
        "mitre_id": "T1567.002", "mitre_name": "Exfiltration Over Web Service: Exfiltration to Cloud Storage",
    },
    "saas_github_deadrop": {
        "name": "GitHub as C2 Dead Drop Resolver",
        "description": "Malware fetches a public GitHub file containing base64-encoded C2 IP — bypasses all domain reputation and URL filtering (GitHub is universally trusted).",
        "attack_detail": "Dead Drop Resolver: malware GETs a public GitHub raw file (github.com/user/repo/raw/main/config.txt) containing an obfuscated C2 IP address. The file looks like a benign config: `# version=1.2 // base64:aHR0cDovL2V2aWwuY29t`. GitHub is on every organization's whitelist — URL Filtering would never block it. Only CASB content inspection reveals C2 configuration embedded in GitHub content. Used by APT41, FIN6, and multiple ransomware families as an infrastructure update mechanism.",
        "attacker_goal": "Host C2 configuration on a universally trusted platform to avoid domain blocklists — if the actual C2 IP gets burned, update the GitHub file to point to new infrastructure.",
        "what_prisma_does": "Prisma CASB inspects GitHub API responses and can detect encoded C2 configuration in raw file content. SaaS Security monitors GitHub activity for anomalous patterns. Advanced URL Filtering with inline ML can flag C2-like content in GitHub responses.",
        "fn": lambda r: _http(r, "https://raw.githubusercontent.com/robots.txt", timeout=10.0),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "CASB: GitHub Dead Drop / C2 Configuration",
        "mitre_id": "T1102.001", "mitre_name": "Web Service: Dead Drop Resolver",
    },
    "saas_wetransfer": {
        "name": "WeTransfer Data Exfiltration",
        "description": "WeTransfer — 2GB anonymous file transfers over HTTPS to any email address, with no account required.",
        "attack_detail": "WeTransfer allows anyone to send up to 2GB of files anonymously to any email address. No corporate account, no audit trail, no authentication. An attacker or malicious insider can exfiltrate an entire document repository in a single transfer. The traffic goes to legitimate WeTransfer domains over HTTPS. This is used in real data theft cases including by the Lazarus Group for intellectual property theft.",
        "attacker_goal": "Exfiltrate large volumes of sensitive data (up to 2GB per transfer) with zero authentication requirements and no corporate audit trail.",
        "what_prisma_does": "Prisma SaaS Security identifies WeTransfer as a high-risk anonymous file transfer application and can block uploads based on policy. DLP scanning can inspect file content before upload if SSL inspection is enabled.",
        "fn": lambda r: _http(r, "https://wetransfer.com/", timeout=10.0),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "CASB: Anonymous Large File Exfiltration",
        "mitre_id": "T1567", "mitre_name": "Exfiltration Over Web Service",
    },
}
