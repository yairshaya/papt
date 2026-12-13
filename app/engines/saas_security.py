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
}
