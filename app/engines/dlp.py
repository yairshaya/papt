"""Enterprise DLP engine tests. All data is FAKE/synthetic."""
from app.tester import TestRunner

LOG = "Monitor > Data Loss Prevention"
ENDPOINT = "https://httpbin.org/post"


async def _post(runner, data):
    return await runner.run_http_test(
        ENDPOINT, method="POST", data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=15.0,
    )

TESTS = {
    "dlp_cc": {
        "name": "Credit Card Exfiltration (Fake Data)",
        "description": "POSTs Luhn-valid fake CC number to external server.",
        "fn": lambda r: _post(r, "CardNumber=4532015112830366&ExpDate=12/26&CVV=123&Amount=9999"),
        "severity": "CRITICAL",
        "log_location": LOG, "expected_threat_name": "DLP: Credit Card (CCN)",
        "mitre_id": "T1041", "mitre_name": "Exfiltration Over C2 Channel",
    },
    "dlp_ssn": {
        "name": "SSN / PII Exfiltration (Fake Data)",
        "description": "POSTs fake SSN and PII to external server.",
        "fn": lambda r: _post(r, "SSN=123-45-6789&Name=Jane+Smith&DOB=1990-01-15&Address=123+Main+St"),
        "severity": "CRITICAL",
        "log_location": LOG, "expected_threat_name": "DLP: Social Security Number (SSN)",
        "mitre_id": "T1041", "mitre_name": "Exfiltration Over C2 Channel",
    },
    "dlp_api_keys": {
        "name": "API Key / Credential Exfiltration",
        "description": "POSTs fake AWS/GitHub API keys to external server.",
        "fn": lambda r: _post(r, "aws_key=AKIAIOSFODNN7EXAMPLE&secret=wJalrXUtnFEMI/K7MDENG&gh_token=ghp_FAKEFAKE12345"),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "DLP: API Credentials / Secret Keys",
        "mitre_id": "T1552.001", "mitre_name": "Unsecured Credentials: Credentials In Files",
    },
    "dlp_medical": {
        "name": "Medical Record / HIPAA Data Exfiltration",
        "description": "POSTs fake HIPAA medical record data to external server.",
        "fn": lambda r: _post(r, "PatientID=P-123456789&Diagnosis=ICD-10:Z00.00&MRN=987654&Insurance=BC-456789"),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "DLP: Medical Records (HIPAA)",
        "mitre_id": "T1041", "mitre_name": "Exfiltration Over C2 Channel",
    },
}
