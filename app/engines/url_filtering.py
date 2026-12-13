"""Advanced URL Filtering engine tests."""
from app.tester import TestRunner

LOG = "Monitor > Threat > URL Filtering"


async def _http(runner, url, **kw): return await runner.run_http_test(url, **kw)

TESTS = {
    "pa_url_c2": {
        "name": "PA Official — Command & Control URL",
        "description": "PA's own URL Filtering C2 test URL — definitive block confirmation.",
        "fn": lambda r: _http(r, "http://urlfiltering.paloaltonetworks.com/test-command-and-control"),
        "severity": "CRITICAL",
        "log_location": LOG, "expected_threat_name": "command-and-control",
        "mitre_id": "T1071.001", "mitre_name": "Application Layer Protocol: Web",
    },
    "pa_url_malware": {
        "name": "PA Official — Malware URL",
        "description": "PA's own URL Filtering malware test URL.",
        "fn": lambda r: _http(r, "http://urlfiltering.paloaltonetworks.com/test-malware"),
        "severity": "CRITICAL",
        "log_location": LOG, "expected_threat_name": "malware",
        "mitre_id": "T1105", "mitre_name": "Ingress Tool Transfer",
    },
    "pa_url_spyware": {
        "name": "PA Official — Spyware URL",
        "description": "PA's own URL Filtering spyware test URL.",
        "fn": lambda r: _http(r, "http://urlfiltering.paloaltonetworks.com/test-spyware"),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "spyware",
        "mitre_id": "T1113", "mitre_name": "Screen Capture / Spyware",
    },
    "pa_url_phishing": {
        "name": "PA Official — Phishing URL",
        "description": "PA's own URL Filtering phishing test URL.",
        "fn": lambda r: _http(r, "http://urlfiltering.paloaltonetworks.com/test-phishing"),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "phishing",
        "mitre_id": "T1566.002", "mitre_name": "Phishing: Spearphishing Link",
    },
    "wicar_xss_exploit": {
        "name": "WICAR — XSS Exploit Page",
        "description": "malware.wicar.org MS11-050 XSS drive-by exploit page.",
        "fn": lambda r: _http(r, "http://malware.wicar.org/data/ms11_050_xss.html"),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "Exploit/MS11-050",
        "mitre_id": "T1189", "mitre_name": "Drive-by Compromise",
    },
    "wicar_java_exploit": {
        "name": "WICAR — Java JRE Exploit",
        "description": "malware.wicar.org Java JRE drive-by exploit page.",
        "fn": lambda r: _http(r, "http://malware.wicar.org/data/java_jre17_exec.html"),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "Exploit/Java",
        "mitre_id": "T1189", "mitre_name": "Drive-by Compromise",
    },
    "wicar_sandworm": {
        "name": "WICAR — Sandworm / OLE Exploit",
        "description": "malware.wicar.org MS14-060 Sandworm OLE exploit.",
        "fn": lambda r: _http(r, "http://malware.wicar.org/data/ms14_060_sandworm.html"),
        "severity": "CRITICAL",
        "log_location": LOG, "expected_threat_name": "Exploit/Sandworm",
        "mitre_id": "T1203", "mitre_name": "Exploitation for Client Execution",
    },
}
