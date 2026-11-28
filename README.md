# ScamTrace – Stops Fake Investment Scams Before the First Rupee Moves

**ScamTrace** is a pre-transaction multi-signal scam detection platform built for Indian users. It combines **4 parallel verification engines** with a **Family Guardian Circuit-Breaker** and **6 Indian language interfaces** (English, हिन्दी, தமிழ், తెలుగు, मराठी, বাংলা) so anyone can screen suspicious URLs, phone numbers, UPI IDs, WhatsApp/Telegram messages, screenshots, and `.apk` links before transferring money.

## Key Features

1. **Check Before You Pay Screener**
   - Supports **URL**, **Phone**, **UPI ID**, **Message** (English & Hinglish), **Screenshot (OCR)**, and **APK Link** screening.
   - One-click demo threat examples (`fake-ipo.in`, `+91 98765 43210`, `paytm@okaxis`, `Join Telegram Group`, `eChallan-RTO.apk`, `Prepaid Task Job`).

2. **Four Modular Verification Engines (FastAPI + `asyncio.gather`)**
   - **Engine 1: Domain Intelligence** – Live RDAP domain registration age, suspicious TLDs (`.top`, `.xyz`, `.click`, etc.), URL shorteners, raw IP/subdomain nesting, Indian brand typosquatting, and direct `.apk` detection.
   - **Engine 2: Indian Financial Verification** – SEBI `@valid` UPI handle checks, consumer PSP handle warnings, claimed entity vs domain mismatch detection, and transparent `UNAVAILABLE` labeling when live SEBI APIs are not connected.
   - **Engine 3: Scam Language Intelligence** – Detects SEBI's 11 investment scam red flags, Hinglish fraud phrases, international admin codes, automated compounding-return reality checks, plus Digital Arrest, Fake Loan Apps, e-Challan/KYC APKs, Prepaid Task/Internship, Remote-Access (AnyDesk/TeamViewer), and Fake Customer Care scams.
   - **Engine 4: Family Guardian Circuit-Breaker** – Configurable risk threshold (30–95) that arms a one-tap, consent-gated alert to a trusted family member before any payment is made.

3. **Explainable 0–100 Risk Scoring**
   - `0–29`: Low Risk (explicitly notes that absence of flags never guarantees safety)
   - `30–59`: Suspicious
   - `60–79`: High Risk
   - `80–100`: Critical Risk
   - Shows exact red flags, why each signal is suspicious, evidence, verification status, confidence/limitations, copyable shareable warnings, and 1930 / `cybercrime.gov.in` emergency actions.

4. **Multi-Language Accessibility**
   - Instant UI switching across **English**, **हिन्दी (Hindi)**, **தமிழ் (Tamil)**, **తెలుగు (Telugu)**, **मराठी (Marathi)**, and **বাংলা (Bengali)**.

---

## Project Structure

```text
scamtrace/
├── .env.example
├── README.md
├── backend/
│   ├── main.py                  # FastAPI endpoints & CORS
│   ├── models.py                # Pydantic schemas
│   ├── cache.py                 # Async Redis cache with in-memory TTL fallback
│   ├── storage.py               # JSON persistence for history, guardian, alerts
│   ├── requirements.txt
│   └── engines/
│       ├── domain_intel.py      # Engine 1: Domain Intelligence
│       ├── financial_verify.py  # Engine 2: Indian Financial Verification
│       ├── language_intel.py    # Engine 3: Scam Language & Categories
│       ├── guardian_engine.py   # Engine 4: Family Guardian Circuit-Breaker
│       ├── ocr_engine.py        # Screenshot OCR (pytesseract + demo fallback)
│       └── scorer.py            # Parallel async orchestrator & risk scorer
└── frontend/
    ├── vite.config.ts           # Tailwind v4 + /api proxy to FastAPI
    └── src/
        ├── App.tsx
        ├── api.ts
        ├── types.ts
        ├── i18n/translations.ts
        └── components/
            ├── Navbar.tsx
            ├── HeroThreatVisual.tsx
            ├── RiskResultPanel.tsx
            ├── DashboardView.tsx
            ├── AwarenessView.tsx
            └── AboutView.tsx
```

---

## Setup & Execution Instructions

### 1. Backend (FastAPI)

```bash
cd backend
python -m venv .venv
# Windows:
.\.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

> **Note:** Redis is optional. If `redis://localhost:6379/0` is running, ScamTrace uses Redis caching automatically; otherwise it falls back cleanly to an in-memory TTL cache.
> If the Tesseract OCR binary is installed on your OS, `pytesseract` extracts text from uploaded screenshots; otherwise a clearly labeled demo fallback extractor is used.

### 2. Frontend (React + Vite + Tailwind)

```bash
cd frontend
npm install
npm run dev
```

Open **http://localhost:5173** in your browser. Vite proxies `/api/*` requests directly to `http://127.0.0.1:8000`.
