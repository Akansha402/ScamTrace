from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal, Optional
from pydantic import BaseModel, Field


class InputType(str, Enum):
    URL = "url"
    PHONE = "phone"
    UPI = "upi"
    MESSAGE = "message"
    SCREENSHOT = "screenshot"
    APK = "apk"
    AUTO = "auto"


class RiskLevel(str, Enum):
    LOW = "Low Risk"
    SUSPICIOUS = "Suspicious"
    HIGH = "High Risk"
    CRITICAL = "Critical Risk"


class VerificationStatus(str, Enum):
    VERIFIED = "VERIFIED"
    FLAGGED = "FLAGGED"
    MISMATCH = "MISMATCH"
    UNAVAILABLE = "UNAVAILABLE"


class RedFlag(BaseModel):
    id: str
    engine: str
    title: str
    severity: Literal["low", "medium", "high", "critical"]
    why_suspicious: str
    evidence: str
    verification_status: VerificationStatus
    category: Optional[str] = None


class EngineSummary(BaseModel):
    engine_name: str
    status: Literal["completed", "partial", "unavailable", "skipped"]
    score_contribution: int
    summary: str
    verification_status: VerificationStatus
    details: dict[str, Any] = Field(default_factory=dict)


class CompoundingCheck(BaseModel):
    detected_claim: str
    claimed_rate_description: str
    implied_annual_return_pct: float
    realistic_benchmark: str
    verdict: str


class AnalysisRequest(BaseModel):
    input_type: InputType = InputType.AUTO
    content: str = Field(..., min_length=1, max_length=10000)
    claimed_entity: Optional[str] = Field(default=None, max_length=200)
    language: str = Field(default="en", max_length=10)


class GuardianRecommendation(BaseModel):
    should_trigger: bool
    threshold: int
    guardian_configured: bool
    guardian_name: Optional[str] = None
    reason: str


class AnalysisResult(BaseModel):
    id: str
    timestamp: str
    input_type: InputType
    content_preview: str
    raw_content: str
    risk_score: int = Field(..., ge=0, le=100)
    risk_level: RiskLevel
    scam_categories: list[str] = Field(default_factory=list)
    red_flags: list[RedFlag] = Field(default_factory=list)
    engines: list[EngineSummary] = Field(default_factory=list)
    compounding_check: Optional[CompoundingCheck] = None
    recommended_actions: list[str] = Field(default_factory=list)
    confidence_note: str
    limitations: list[str] = Field(default_factory=list)
    guardian_recommendation: GuardianRecommendation
    cached: bool = False
    analysis_time_ms: int = 0
    extracted_text: Optional[str] = None
    ocr_engine_used: Optional[str] = None


class GuardianSettings(BaseModel):
    guardian_name: str = Field(default="", max_length=100)
    relationship: str = Field(default="Family Member", max_length=50)
    contact_channel: Literal["whatsapp", "sms", "email"] = "whatsapp"
    contact_value: str = Field(default="", max_length=120)
    alert_threshold: int = Field(default=60, ge=30, le=95)
    auto_prompt_enabled: bool = True
    consent_acknowledged: bool = False


class GuardianAlertRequest(BaseModel):
    analysis_id: str
    user_consent_granted: bool
    custom_note: Optional[str] = Field(default=None, max_length=500)


class GuardianAlertRecord(BaseModel):
    alert_id: str
    analysis_id: str
    timestamp: str
    guardian_name: str
    contact_channel: str
    contact_value: str
    risk_score: int
    risk_level: str
    scam_categories: list[str]
    message_preview: str
    delivery_status: str
    consent_granted: bool


class ExampleThreat(BaseModel):
    id: str
    label: str
    input_type: InputType
    content: str
    category: str
    description: str
