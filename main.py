from __future__ import annotations

import os
from contextlib import asynccontextmanager
from typing import Optional

from dotenv import load_dotenv
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from cache import CacheManager
from engines.guardian_engine import dispatch_guardian_alert
from engines.ocr_engine import extract_text_from_image
from engines.scorer import run_scam_analysis
from models import (
    AnalysisRequest,
    AnalysisResult,
    ExampleThreat,
    GuardianAlertRecord,
    GuardianAlertRequest,
    GuardianSettings,
    InputType,
)
from storage import (
    delete_analysis,
    get_analysis_by_id,
    get_guardian_alerts,
    get_guardian_settings,
    get_history,
    save_guardian_settings,
)

load_dotenv()

cache = CacheManager(ttl_seconds=int(os.getenv("CACHE_TTL_SECONDS", "600")))

EXAMPLE_THREATS: list[ExampleThreat] = [
    ExampleThreat(
        id="ex-fake-ipo",
        label="fake-ipo.in",
        input_type=InputType.URL,
        content="https://zerodha-vip-ipo.top/allotment?ref=vip88 — Guaranteed IPO allotment & 3% daily profit! Pay Rs 5,000 processing fee to vip.ipo@okaxis.",
        category="Fake Investment / IPO Scam",
        description="Lookalike broker domain with .top TLD, guaranteed daily returns, and personal UPI handle.",
    ),
    ExampleThreat(
        id="ex-phone",
        label="+91 98765 43210",
        input_type=InputType.PHONE,
        content="+91 98765 43210 calling from CBI Cyber Cell: Your Aadhaar is linked to a FedEx parcel. Stay on Skype video call for Digital Arrest or pay Rs 35,000 fine.",
        category="Digital Arrest / Govt Impersonation",
        description="Classic digital arrest intimidation script impersonating law enforcement.",
    ),
    ExampleThreat(
        id="ex-upi",
        label="paytm@okaxis",
        input_type=InputType.UPI,
        content="paytm@okaxis — Transfer Rs 2,000 activation fee for VIP Institutional Trading account. Pakka munafa, zero risk, double money in 7 days.",
        category="Unverified UPI & Guaranteed Returns",
        description="Personal consumer UPI handle impersonating a brand + Hinglish guaranteed profit claim.",
    ),
    ExampleThreat(
        id="ex-telegram",
        label="Join Telegram Group",
        input_type=InputType.MESSAGE,
        content="Join our VIP Institutional Block-Trade Telegram Group https://t.me/vip_upper_circuit_india (Admin +44 7700 900123). 2.5% daily guaranteed return, limited 5 seats left!",
        category="Suspicious WhatsApp/Telegram Group",
        description="International admin number, Telegram invite, FOMO urgency, and unrealistic compounding claim.",
    ),
    ExampleThreat(
        id="ex-echallan-apk",
        label="eChallan-RTO.apk",
        input_type=InputType.APK,
        content="https://parivahan-echallan-update.xyz/eChallan_RTO_v4.apk — Pay pending traffic challan Rs 1,500 immediately by installing this APK.",
        category="Fake e-Challan / KYC APK",
        description="Impersonates Parivahan e-Challan with a direct Android APK malware download.",
    ),
    ExampleThreat(
        id="ex-task-scam",
        label="Prepaid Task Job",
        input_type=InputType.MESSAGE,
        content="Part-time job from home! Like YouTube videos & Google Map reviews to earn Rs 3,500 daily. Complete Rs 2,000 prepaid task to unlock withdrawal.",
        category="Prepaid Task / Fake Internship Scam",
        description="Task-based advance-fee trap targeting students and job seekers.",
    ),
]


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await cache.connect()
    yield
    await cache.close()


app = FastAPI(
    title="ScamTrace API",
    description="Pre-transaction multi-signal scam screening & Family Guardian Circuit-Breaker API",
    version="1.0.0",
    lifespan=lifespan,
)

cors_origins = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in cors_origins if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
async def health():
    return {
        "status": "ok",
        "service": "ScamTrace API",
        "cache_backend": cache.backend_name,
        "engines": [
            "Domain Intelligence",
            "Indian Financial Verification",
            "Scam Language Intelligence",
            "Family Guardian Circuit-Breaker",
        ],
    }


@app.get("/api/examples", response_model=list[ExampleThreat])
async def list_examples():
    return EXAMPLE_THREATS


@app.post("/api/analyze", response_model=AnalysisResult)
async def analyze_content(req: AnalysisRequest):
    cleaned = req.content.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Please enter a URL, phone number, UPI ID, or message to analyze.")
    return await run_scam_analysis(
        content=cleaned,
        input_type=req.input_type,
        cache=cache,
        claimed_entity=req.claimed_entity,
    )


@app.post("/api/analyze/screenshot", response_model=AnalysisResult)
async def analyze_screenshot(
    file: UploadFile = File(...),
    claimed_entity: Optional[str] = Form(default=None),
):
    allowed_types = {"image/png", "image/jpeg", "image/jpg", "image/webp"}
    if file.content_type not in allowed_types:
        raise HTTPException(status_code=400, detail="Only PNG, JPG, or WEBP screenshots are supported.")

    raw_bytes = await file.read()
    if len(raw_bytes) > 6 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Screenshot file size must be under 6 MB.")

    try:
        extracted_text, ocr_engine = extract_text_from_image(raw_bytes, file.filename or "screenshot.png")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not process image file: {exc}") from exc

    return await run_scam_analysis(
        content=extracted_text,
        input_type=InputType.SCREENSHOT,
        cache=cache,
        claimed_entity=claimed_entity,
        extracted_text=extracted_text,
        ocr_engine_used=ocr_engine,
        skip_cache=True,
    )


@app.get("/api/history")
async def history(limit: int = 40):
    return get_history(limit=min(limit, 100))


@app.delete("/api/history/{analysis_id}")
async def remove_history_item(analysis_id: str):
    deleted = delete_analysis(analysis_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Analysis record not found.")
    return {"deleted": True, "id": analysis_id}


@app.get("/api/guardian", response_model=GuardianSettings)
async def read_guardian_settings():
    return get_guardian_settings()


@app.put("/api/guardian", response_model=GuardianSettings)
async def update_guardian_settings(settings: GuardianSettings):
    return save_guardian_settings(settings)


@app.get("/api/guardian/alerts", response_model=list[GuardianAlertRecord])
async def list_guardian_alerts():
    return get_guardian_alerts()


@app.post("/api/guardian/alert", response_model=GuardianAlertRecord)
async def trigger_guardian_alert(req: GuardianAlertRequest):
    analysis = get_analysis_by_id(req.analysis_id)
    if not analysis:
        raise HTTPException(status_code=404, detail="Analysis record not found for guardian alert.")
    try:
        return dispatch_guardian_alert(
            analysis=analysis,
            user_consent_granted=req.user_consent_granted,
            custom_note=req.custom_note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
