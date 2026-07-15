from pydantic import BaseModel
from typing import Literal


class TimelineEvent(BaseModel):
    timestamp: str          # "10:25"
    label: str              # "Same session token appears from a different ASN"
    severity: Literal["info", "warning", "critical"]
    signal_type: str        # "network", "device", "beneficiary", "amount", "composite"

class RiskAnalysis(BaseModel):
    session_id: str
    risk_score: int
    explanation: str        # LLM-generated paragraph
    recommended_action: str
    timeline: list[TimelineEvent]