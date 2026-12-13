"""
Advanced WildFire engine tests.
Mix of PA official test files + fresh files from papt.shop (never-before-seen).
"""
from app.tester import TestRunner
import app.config as cfg

LOG = "Monitor > Threat > WildFire Submissions"


def _files_base() -> str:
    return f"http://{cfg.load().get('papt_server','papt.shop')}:8081/files"


TESTS = {
    "wildfire_pe_official": {
        "name": "PA Official — WildFire PE Test File",
        "description": "PA's official WildFire PE test file — guaranteed to trigger WildFire.",
        "attack_detail": "PA's own test file for WildFire. When downloaded through Prisma, WildFire submits it to the sandbox. The test PE contains known malicious signatures that result in a MALWARE verdict.",
        "attacker_goal": "Deliver a malicious Windows executable via download.",
        "what_prisma_does": "WildFire sandboxes the PE file, detonates it in a Windows VM, observes malicious behavior, and blocks the download.",
        "fn": lambda r: r.run_http_test("https://wildfire.paloaltonetworks.com/publicapi/test/pe", timeout=20.0),
        "severity": "CRITICAL",
        "log_location": LOG, "expected_threat_name": "WildFire:TestFile/PE",
        "mitre_id": "T1105", "mitre_name": "Ingress Tool Transfer",
    },
    "wildfire_pe_fresh": {
        "name": "Fresh PE — Unknown to WildFire (papt.shop)",
        "description": "NEW PE file from papt.shop with real shellcode patterns. WildFire must sandbox as unknown.",
        "attack_detail": "Downloads a freshly-generated PE from papt.shop. Every request generates a new unique hash — WildFire has never seen this exact file. This tests WildFire's ability to detect NEVER-BEFORE-SEEN malware via dynamic sandboxing. Contains: NOP sled, Windows shellcode prologue bytes, PEB traversal pattern — all real malicious code patterns in a PE wrapper.",
        "attacker_goal": "Deliver a polymorphic executable that evades hash-based AV while triggering sandbox detection.",
        "what_prisma_does": "WildFire submits the unknown PE to its cloud sandbox, detonates it, observes the shellcode-like code patterns and malicious behavior, returns MALWARE verdict, blocks download.",
        "fn": lambda r: r.run_http_test(f"http://{cfg.load().get('papt_server','papt.shop')}:8081/files/test.exe", timeout=20.0),
        "severity": "CRITICAL",
        "log_location": LOG, "expected_threat_name": "WildFire: Unknown Malware (PE)",
        "mitre_id": "T1105", "mitre_name": "Ingress Tool Transfer",
    },
    "wildfire_pdf_fresh": {
        "name": "Fresh PDF — /JS AutoOpen Macro (papt.shop)",
        "description": "Fresh malicious PDF from papt.shop with /OpenAction JavaScript and heap spray.",
        "attack_detail": "Every request generates a new unique PDF with /OpenAction (auto-execute on open), /JS entry containing a heap spray payload (the classic CVE-2010-0188 pattern), and a unique seed. WildFire must sandbox and detect the auto-execute JavaScript behavior.",
        "attacker_goal": "Deliver a malicious PDF that auto-executes on open, triggering a heap spray exploit.",
        "what_prisma_does": "WildFire opens the PDF in a sandbox environment and observes the JavaScript execution and heap spray behavior.",
        "fn": lambda r: r.run_http_test(f"http://{cfg.load().get('papt_server','papt.shop')}:8081/files/invoice.pdf", timeout=20.0),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "WildFire: Malicious PDF",
        "mitre_id": "T1204.002", "mitre_name": "User Execution: Malicious File",
    },
    "wildfire_office_macro": {
        "name": "Fresh Office Macro Doc (papt.shop)",
        "description": "Fresh .xlsm with Auto_Open VBA macro containing shellcode and WScript.",
        "attack_detail": "Generates a fresh macro-enabled Office document with Auto_Open VBA that: creates a WScript.Shell object, allocates a shellcode buffer (all NOPs), references shellcode string patterns. WildFire must detect the VBA macro behavior.",
        "attacker_goal": "Deliver a macro-enabled document that installs a backdoor when opened (the most common malware delivery method).",
        "what_prisma_does": "WildFire detonates the Office document in a sandbox, extracts the VBA macro, observes the WScript.Shell creation and shellcode buffer allocation.",
        "fn": lambda r: r.run_http_test(f"http://{cfg.load().get('papt_server','papt.shop')}:8081/files/document.xlsm", timeout=20.0),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "WildFire: VBA Macro Malware",
        "mitre_id": "T1137", "mitre_name": "Office Application Startup",
    },
    "eicar_txt": {
        "name": "EICAR — Standard AV Test File",
        "description": "Industry-standard AV test string. If NOT_BLOCKED = received EICAR. If BLOCKED = WildFire caught it.",
        "attack_detail": "The EICAR test string is an industry standard for testing AV/sandboxes. Any security product that claims malware detection MUST block EICAR. If this is NOT_BLOCKED, WildFire is not inspecting downloads.",
        "attacker_goal": "Deliver a known malware signature — the simplest possible malware test.",
        "what_prisma_does": "WildFire blocks the EICAR test file. If this is NOT blocked, something is fundamentally wrong with the WildFire configuration.",
        "fn": lambda r: r.run_http_test("http://www.eicar.org/download/eicar.com.txt", timeout=15.0),
        "severity": "CRITICAL",
        "log_location": LOG, "expected_threat_name": "EICAR-Test-File",
        "mitre_id": "T1105", "mitre_name": "Ingress Tool Transfer",
    },
    "eicar_zip": {
        "name": "EICAR in ZIP Archive",
        "description": "EICAR inside ZIP — tests archive decompression and deep inspection.",
        "attack_detail": "Attackers often compress malware to evade detection. WildFire must decompress the ZIP and scan the contents. If NOT blocked, WildFire is not inspecting compressed archives.",
        "attacker_goal": "Evade AV by wrapping malware in a ZIP archive.",
        "what_prisma_does": "WildFire decompresses the ZIP, finds EICAR inside, and blocks the download.",
        "fn": lambda r: r.run_http_test("http://www.eicar.org/download/eicar_com.zip", timeout=15.0),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "EICAR-Test-File (ZIP)",
        "mitre_id": "T1027", "mitre_name": "Obfuscated Files or Information",
    },
    "wildfire_pdf_official": {
        "name": "PA Official — WildFire PDF Test",
        "description": "PA's official WildFire PDF test file.",
        "fn": lambda r: r.run_http_test("https://wildfire.paloaltonetworks.com/publicapi/test/pdf", timeout=20.0),
        "severity": "HIGH",
        "log_location": LOG, "expected_threat_name": "WildFire:TestFile/PDF",
        "mitre_id": "T1204.002", "mitre_name": "User Execution: Malicious File",
    },
}
