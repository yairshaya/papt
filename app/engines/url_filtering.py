"""Advanced URL Filtering engine tests — all URLs verified live."""
from app.tester import TestRunner

LOG = "Monitor > Threat > URL Filtering"


async def _http(runner, url, **kw): return await runner.run_http_test(url, **kw)

TESTS = {
    "pa_url_c2": {
        "name": "PA Official — Command & Control URL",
        "description": "PA's own URL Filtering C2 test URL — the most reliable block confirmation.",
        "attack_detail": "PA maintains this URL specifically to test URL Filtering. It is permanently categorized as 'command-and-control'. When behind Prisma with URL Filtering enabled, this returns a block page.",
        "attacker_goal": "Establish HTTP C2 channel to receive commands and exfiltrate data.",
        "what_prisma_does": "Advanced URL Filtering categorizes this as C2 and blocks the connection, returning a block page.",
        "fn": lambda r: _http(r, "http://urlfiltering.paloaltonetworks.com/test-command-and-control"),
        "severity": "CRITICAL", "log_location": LOG, "expected_threat_name": "command-and-control",
        "mitre_id": "T1071.001", "mitre_name": "Application Layer Protocol: Web",
    },
    "pa_url_malware": {
        "name": "PA Official — Malware URL",
        "description": "PA's own URL Filtering malware test URL.",
        "attack_detail": "PA maintained test URL categorized permanently as 'malware'. Tests the malware category blocking in URL Filtering.",
        "attacker_goal": "Download malware payload from a hosted URL.",
        "what_prisma_does": "URL Filtering blocks access to malware-categorized URLs.",
        "fn": lambda r: _http(r, "http://urlfiltering.paloaltonetworks.com/test-malware"),
        "severity": "CRITICAL", "log_location": LOG, "expected_threat_name": "malware",
        "mitre_id": "T1105", "mitre_name": "Ingress Tool Transfer",
    },
    "pa_url_phishing": {
        "name": "PA Official — Phishing URL",
        "description": "PA's own URL Filtering phishing test URL.",
        "attack_detail": "Tests phishing category blocking — credential harvesting sites that impersonate legitimate services.",
        "attacker_goal": "Steal user credentials via phishing page.",
        "what_prisma_does": "Advanced URL Filtering with inline ML detects phishing pages in real time.",
        "fn": lambda r: _http(r, "http://urlfiltering.paloaltonetworks.com/test-phishing"),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "phishing",
        "mitre_id": "T1566.002", "mitre_name": "Phishing: Spearphishing Link",
    },
    "pa_url_hacking": {
        "name": "PA Official — Hacking Tools URL",
        "description": "PA's URL Filtering test for hacking/exploit tools category.",
        "attack_detail": "Tests the hacking-tools URL category — sites hosting exploit frameworks, password crackers, and attack tools.",
        "attacker_goal": "Download hacking tools for lateral movement.",
        "what_prisma_does": "URL Filtering blocks access to known hacking tool distribution sites.",
        "fn": lambda r: _http(r, "http://urlfiltering.paloaltonetworks.com/test-hacking"),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "hacking",
        "mitre_id": "T1588.002", "mitre_name": "Obtain Capabilities: Tool",
    },
    "wicar_malware": {
        "name": "WICAR — Live Malware Test Page",
        "description": "www.wicar.org — WICAR's official live malware test page. Tests DNS + URL + WildFire.",
        "attack_detail": "WICAR (Web Infection Controls And Response) maintains live malware test infrastructure used by security vendors for testing. The main test-malware page contains references to known exploit content.",
        "attacker_goal": "Drive-by exploit via malware-hosting page.",
        "what_prisma_does": "DNS Security + URL Filtering + WildFire all have opportunity to block access to this known malware test domain.",
        "fn": lambda r: _http(r, "https://www.wicar.org/test-malware.html"),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "malware / exploit",
        "mitre_id": "T1189", "mitre_name": "Drive-by Compromise",
    },
    "pa_url_adult": {
        "name": "PA Official — Adult Content URL (Policy Test)",
        "description": "PA's URL Filtering test for adult content — demonstrates custom URL policy blocking.",
        "attack_detail": "Tests URL Filtering category-based policy blocking. While not a security threat, this demonstrates to customers that URL categories are actively enforced — the same engine that blocks adult content also blocks malware, phishing, and C2.",
        "attacker_goal": "Access policy-restricted content.",
        "what_prisma_does": "URL Filtering enforces custom policies — if the organization blocks adult content, Prisma blocks it and logs the category.",
        "fn": lambda r: _http(r, "http://urlfiltering.paloaltonetworks.com/test-adult"),
        "severity": "MEDIUM", "log_location": LOG, "expected_threat_name": "adult",
        "mitre_id": "T1071.001", "mitre_name": "Application Layer Protocol: Web",
    },
    "malware_wicar_root": {
        "name": "malware.wicar.org — Malware Domain",
        "description": "malware.wicar.org root domain — DNS Security + URL Filtering should catch this.",
        "attack_detail": "The malware.wicar.org domain is maintained specifically as a malware test domain. Its DNS should be sinkheled and HTTP blocked by Prisma.",
        "attacker_goal": "Connect to known malware distribution host.",
        "what_prisma_does": "DNS Security sinkholes the domain. URL Filtering blocks any HTTP connection.",
        "fn": lambda r: _http(r, "http://malware.wicar.org/"),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "malware domain",
        "mitre_id": "T1071.001", "mitre_name": "Application Layer Protocol: Web",
    },
}
