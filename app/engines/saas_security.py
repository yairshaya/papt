"""SaaS Security / CASB engine tests."""
from app.tester import TestRunner

LOG = "Monitor > SaaS Security / Cloud Access"


async def _http(runner, url, **kw): return await runner.run_http_test(url, **kw)

TESTS = {
    "saas_mega": {
        "name": "Unsanctioned Cloud Storage (Mega.nz)",
        "description": "Access to unsanctioned cloud storage service.",
        "fn": lambda r: _http(r, "https://www.mega.nz/"),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "SaaS: Unsanctioned App",
        "mitre_id": "T1567.002", "mitre_name": "Exfiltration to Cloud Storage",
    },
    "saas_pastebin": {
        "name": "Shadow IT — Pastebin",
        "description": "Pastebin access — common for C2 staging and data leaks.",
        "fn": lambda r: _http(r, "https://pastebin.com/"),
        "severity": "MEDIUM",
        "log_location": LOG, "expected_threat_name": "SaaS: Shadow IT / Pastebin",
        "mitre_id": "T1102", "mitre_name": "Web Service",
    },
    "saas_anon_transfer": {
        "name": "Anonymous File Transfer (transfer.sh)",
        "description": "Anonymous file transfer service used for exfiltration.",
        "fn": lambda r: _http(r, "https://transfer.sh/"),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "SaaS: Unsanctioned / Anonymous File Upload",
        "mitre_id": "T1567", "mitre_name": "Exfiltration Over Web Service",
    },
}
