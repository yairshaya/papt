"""Shared data models for PAPT test results."""
from pydantic import BaseModel
from typing import Optional, Literal
from datetime import datetime


class TestResult(BaseModel):
    test_id: str
    test_name: str
    engine: str
    status: Literal["BLOCKED", "NOT_BLOCKED", "LIKELY_BLOCKED", "UNKNOWN", "ERROR"]
    details: str
    response_html: Optional[str] = None
    response_code: Optional[int] = None
    duration_ms: Optional[int] = None
    # What PA log to look at and what to search for
    log_location: str = ""
    expected_threat_name: str = ""
    # MITRE ATT&CK reference
    mitre_id: str = ""
    mitre_name: str = ""
    timestamp: str = ""

    def __init__(self, **data):
        if "timestamp" not in data or not data["timestamp"]:
            data["timestamp"] = datetime.utcnow().isoformat() + "Z"
        super().__init__(**data)


class AttackDefinition(BaseModel):
    id: str
    name: str
    description: str
    engine: str
    engine_label: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    mitre_id: str = ""
    mitre_name: str = ""
    log_location: str = ""
    expected_threat_name: str = ""
