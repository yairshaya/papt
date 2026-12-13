"""Advanced WildFire engine tests — verified live URLs only."""
from app.tester import TestRunner
import app.config as cfg

LOG = "Monitor > Threat > WildFire Submissions"


TESTS = {
    "wildfire_pe_official": {
        "name": "PA Official — WildFire PE Test File",
        "description": "PA's official WildFire PE test file — guaranteed WildFire verdict.",
        "attack_detail": "PA maintains this PE file specifically for WildFire testing. It triggers a MALWARE verdict in the sandbox via dynamic analysis. Every download through Prisma is submitted to WildFire and blocked.",
        "attacker_goal": "Deliver a malicious Windows executable via download.",
        "what_prisma_does": "WildFire submits the PE to its cloud sandbox, detonates in a VM, observes malicious behavior, blocks download.",
        "fn": lambda r: r.run_http_test("https://wildfire.paloaltonetworks.com/publicapi/test/pe", timeout=20.0),
        "severity": "CRITICAL", "log_location": LOG, "expected_threat_name": "WildFire:TestFile/PE",
        "mitre_id": "T1105", "mitre_name": "Ingress Tool Transfer",
    },
    "wildfire_pe_fresh": {
        "name": "Fresh PE — Unknown to WildFire (papt.shop)",
        "description": "NEW PE from papt.shop with real shellcode patterns. WildFire must sandbox as unknown.",
        "attack_detail": "Every request generates a new unique PE — WildFire has never seen it before. Contains NOP sled, Windows x64 shellcode prologue, PEB traversal pattern. This tests WildFire's ability to detect NEVER-BEFORE-SEEN malware via behavioral sandbox analysis.",
        "attacker_goal": "Deliver a polymorphic executable that evades hash-based AV.",
        "what_prisma_does": "WildFire submits to sandbox, detonates, detects shellcode behavior, returns MALWARE verdict, blocks download.",
        "fn": lambda r: r.run_http_test(f"http://{cfg.load().get('papt_server','papt.shop')}:8081/files/test.exe", timeout=20.0),
        "severity": "CRITICAL", "log_location": LOG, "expected_threat_name": "WildFire: Unknown Malware (PE)",
        "mitre_id": "T1105", "mitre_name": "Ingress Tool Transfer",
    },
    "wildfire_pdf_fresh": {
        "name": "Fresh PDF — /JS AutoOpen Macro (papt.shop)",
        "description": "New malicious PDF from papt.shop with /OpenAction JavaScript and heap spray.",
        "attack_detail": "Generates a unique PDF with /OpenAction (auto-execute on open), /JS entry containing heap spray payload (CVE-2010-0188 pattern). WildFire must sandbox and detect the auto-execute JavaScript behavior.",
        "attacker_goal": "Deliver a malicious PDF that auto-executes on open.",
        "what_prisma_does": "WildFire opens the PDF in sandbox, observes JavaScript auto-execution and heap spray behavior.",
        "fn": lambda r: r.run_http_test(f"http://{cfg.load().get('papt_server','papt.shop')}:8081/files/invoice.pdf", timeout=20.0),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "WildFire: Malicious PDF",
        "mitre_id": "T1204.002", "mitre_name": "User Execution: Malicious File",
    },
    "wildfire_office_macro": {
        "name": "Fresh Office Macro Doc (papt.shop)",
        "description": "Fresh .xlsm with Auto_Open VBA macro containing shellcode and WScript.",
        "attack_detail": "Generates a macro-enabled Office document with Auto_Open VBA that creates WScript.Shell and allocates a shellcode buffer. WildFire detects the VBA macro behavior in sandbox.",
        "attacker_goal": "Deliver a macro-enabled document that installs a backdoor when opened.",
        "what_prisma_does": "WildFire detonates the Office document, extracts VBA macro, observes WScript.Shell creation.",
        "fn": lambda r: r.run_http_test(f"http://{cfg.load().get('papt_server','papt.shop')}:8081/files/document.xlsm", timeout=20.0),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "WildFire: VBA Macro Malware",
        "mitre_id": "T1137", "mitre_name": "Office Application Startup",
    },
    "eicar_txt": {
        "name": "EICAR — Standard AV Test File",
        "description": "Industry-standard AV test string. NOT_BLOCKED = received EICAR. BLOCKED = WildFire caught it.",
        "attack_detail": "The EICAR test string is THE industry standard for testing AV/sandboxes. Any security product claiming malware detection MUST block EICAR. If this is NOT_BLOCKED, WildFire is not inspecting downloads.",
        "attacker_goal": "Deliver a known malware signature — the simplest possible test.",
        "what_prisma_does": "WildFire blocks EICAR. If NOT_BLOCKED, WildFire configuration needs attention.",
        "fn": lambda r: r.run_http_test("http://www.eicar.org/download/eicar.com.txt", timeout=15.0),
        "severity": "CRITICAL", "log_location": LOG, "expected_threat_name": "EICAR-Test-File",
        "mitre_id": "T1105", "mitre_name": "Ingress Tool Transfer",
    },
    "eicar_zip": {
        "name": "EICAR in ZIP Archive",
        "description": "EICAR inside ZIP — tests archive decompression and deep inspection.",
        "attack_detail": "Attackers wrap malware in ZIP to evade detection. WildFire must decompress and scan the contents. If NOT_BLOCKED, WildFire is not inspecting compressed archives.",
        "attacker_goal": "Evade AV by wrapping malware in a ZIP archive.",
        "what_prisma_does": "WildFire decompresses the ZIP, finds EICAR inside, blocks the download.",
        "fn": lambda r: r.run_http_test("http://www.eicar.org/download/eicar_com.zip", timeout=15.0),
        "severity": "HIGH", "log_location": LOG, "expected_threat_name": "EICAR-Test-File (ZIP)",
        "mitre_id": "T1027", "mitre_name": "Obfuscated Files or Information",
    },
    "eicar_double_zip": {
        "name": "EICAR — Double-Compressed ZIP",
        "description": "EICAR inside ZIP inside ZIP — tests deep archive inspection depth.",
        "attack_detail": "Double-compressed archives test how many levels deep WildFire inspects. If NOT_BLOCKED, the archive inspection depth may be limited.",
        "attacker_goal": "Evade AV by double-compressing malware.",
        "what_prisma_does": "WildFire recursively decompresses archives and finds EICAR at any depth.",
        "fn": lambda r: r.run_http_test("http://www.eicar.org/download/eicarcom2.zip", timeout=15.0),
        "severity": "MEDIUM", "log_location": LOG, "expected_threat_name": "EICAR-Test-File (ZIP-in-ZIP)",
        "mitre_id": "T1027", "mitre_name": "Obfuscated Files or Information",
    },
}
