import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import joblib
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "phishing_model.pkl"
DB_PATH = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "phishguard.db")))

if not MODEL_PATH.exists():
    raise RuntimeError(f"ML model not found at {MODEL_PATH}")

model = joblib.load(MODEL_PATH)
if not hasattr(model, "predict_proba") or not hasattr(model, "classes_"):
    raise RuntimeError("The saved model must support predict_proba and expose classes_.")

def get_phishing_class():
    for label in model.classes_:
        if str(label).lower() in {"1", "phishing", "malicious", "unsafe", "bad"}:
            return label
    raise RuntimeError(f"Cannot identify phishing class from model classes: {model.classes_}")

PHISHING_CLASS = get_phishing_class()

app = FastAPI(
    title="PhishGuard AI",
    version="2.1.0",
    description="Machine-learning-assisted phishing URL risk analysis."
)

def get_allowed_origins():
    configured = os.getenv("FRONTEND_ORIGINS", "")
    defaults = ["http://localhost:5173", "https://phishguard-ai-roan.vercel.app"]
    return [item.strip().rstrip("/") for item in configured.split(",") if item.strip()] or defaults

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type"],
)

class URLRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)

    @field_validator("url")
    @classmethod
    def clean_url(cls, value):
        value = value.strip()
        if not value:
            raise ValueError("Please enter a URL.")
        return value

def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                result TEXT NOT NULL,
                risk_score REAL NOT NULL,
                confidence REAL NOT NULL,
                scanned_at TEXT NOT NULL
            )
        """)
        conn.commit()

init_db()

def normalize_url(raw_url: str) -> str:
    value = raw_url.strip()
    if not value.startswith(("http://", "https://")):
        value = "https://" + value
    parsed = urlparse(value)
    try:
        _ = parsed.port
    except ValueError:
        raise HTTPException(status_code=400, detail="The URL contains an invalid port.")
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(status_code=400, detail="Please enter a valid HTTP or HTTPS URL.")
    if any(ch.isspace() for ch in value):
        raise HTTPException(status_code=400, detail="The URL cannot contain spaces.")
    return value

def collect_indicators(url: str):
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    reasons = []
    if parsed.scheme != "https":
        reasons.append("The URL does not use HTTPS.")
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", hostname):
        reasons.append("The hostname is an IPv4 address.")
    if "@" in parsed.netloc:
        reasons.append("The URL contains an @ symbol.")
    if len(url) > 75:
        reasons.append("The URL is unusually long.")
    if hostname.count(".") >= 3:
        reasons.append("The hostname contains multiple subdomains.")
    for word in ("login", "verify", "update", "secure", "account", "password", "bank", "free", "confirm", "signin"):
        if word in hostname:
            reasons.append(f"The hostname contains the keyword '{word}'.")
    return reasons

@app.get("/")
def home():
    return {"message": "PhishGuard AI API is running", "status": "success", "model_loaded": True}

@app.get("/health")
def health():
    return {"status": "healthy", "model_loaded": model is not None, "model_classes": [str(c) for c in model.classes_]}

@app.post("/analyze")
def analyze_url(request: URLRequest):
    url = normalize_url(request.url)
    try:
        probabilities = model.predict_proba([url])[0]
        classes = list(model.classes_)
        phishing_probability = float(probabilities[classes.index(PHISHING_CLASS)])
        prediction = model.predict([url])[0]
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Model prediction failed: {type(exc).__name__}")

    risk_score = round(phishing_probability * 100, 2)
    result = "Phishing" if risk_score >= 70 else "Suspicious" if risk_score >= 40 else "Likely Safe"
    confidence = round(float(max(probabilities)) * 100, 2)
    reasons = collect_indicators(url)

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.execute(
            """INSERT INTO scans (url, result, risk_score, confidence, scanned_at)
               VALUES (?, ?, ?, ?, ?)""",
            (url, result, risk_score, confidence, datetime.now(timezone.utc).isoformat(timespec="seconds"))
        )
        scan_id = cursor.lastrowid
        conn.commit()

    return {
        "id": scan_id,
        "url": url,
        "result": result,
        "risk_score": risk_score,
        "confidence": confidence,
        "ml_prediction": str(prediction),
        "detection_method": "Character TF-IDF + Logistic Regression",
        "reasons": reasons,
        "status": "success",
    }

@app.get("/history")
def get_history():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, url, result, risk_score, confidence, scanned_at FROM scans ORDER BY id DESC LIMIT 50"
        ).fetchall()
    return [dict(row) for row in rows]

@app.delete("/history")
def clear_history():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM scans")
        conn.commit()
    return {"message": "Scan history cleared", "status": "success"}
