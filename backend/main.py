import os, re, sqlite3, ipaddress
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, unquote

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv('DATABASE_PATH', str(BASE_DIR / 'phishguard.db')))

app = FastAPI(title='PhishGuard AI', version='3.0.0', description='Explainable URL risk screening. Results are indicators, not a guarantee.')
origins = [x.strip().rstrip('/') for x in os.getenv('FRONTEND_ORIGINS', 'https://phishguard-ai-roan.vercel.app,http://localhost:5173').split(',') if x.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=False, allow_methods=['GET','POST','DELETE','OPTIONS'], allow_headers=['Content-Type'])

class URLRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)
    @field_validator('url')
    @classmethod
    def trim(cls, value):
        value = value.strip()
        if not value: raise ValueError('Please enter a URL.')
        return value

def init_db():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as db:
        db.execute('''CREATE TABLE IF NOT EXISTS scans (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL, result TEXT NOT NULL, risk_score REAL NOT NULL, confidence REAL NOT NULL DEFAULT 0, scanned_at TEXT NOT NULL)''')
        db.commit()
init_db()

def normalize_url(raw):
    value = raw.strip()
    if any(ord(c) < 32 or c.isspace() for c in value):
        raise HTTPException(400, 'URL must not contain spaces or control characters.')
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+.-]*://', value): value = 'https://' + value
    p = urlparse(value)
    try: _ = p.port
    except ValueError: raise HTTPException(400, 'The URL contains an invalid port.')
    if p.scheme.lower() not in ('http','https') or not p.hostname:
        raise HTTPException(400, 'Enter a valid HTTP or HTTPS URL, such as https://example.com.')
    if p.username or p.password:
        raise HTTPException(400, 'URLs containing embedded usernames or passwords are not accepted.')
    if len(p.hostname) > 253: raise HTTPException(400, 'Hostname is too long.')
    return value

SUSPICIOUS_TLDS = {'zip','mov','top','click','country','gq','tk','work','support','rest','fit','party','review','country'}
KEYWORDS = {'login','log-in','signin','sign-in','verify','verification','update','secure','account','password','wallet','banking','payment','confirm','recover','webscr','authenticate'}
SHORTENERS = {'bit.ly','tinyurl.com','t.co','is.gd','cutt.ly','rebrand.ly','shorturl.at','rb.gy'}

def assess(url):
    p = urlparse(url); host = (p.hostname or '').lower().rstrip('.')
    decoded = unquote(url).lower(); reasons=[]; score=0
    def add(points, reason):
        nonlocal score
        score += points; reasons.append(reason)
    is_ip = False
    try:
        ipaddress.ip_address(host); is_ip = True; add(24, 'The hostname is an IP address rather than a conventional domain.')
    except ValueError: pass
    if p.scheme.lower() != 'https': add(12, 'The URL uses HTTP instead of encrypted HTTPS.')
    if '@' in p.netloc: add(25, 'The URL contains an @ symbol that can obscure the actual destination.')
    if host.startswith('xn--') or '.xn--' in host: add(18, 'The hostname uses internationalized/punycode encoding; verify the spelling carefully.')
    if len(url) > 120: add(10, 'The URL is unusually long.')
    if len(url) > 200: add(8, 'The URL is exceptionally long and may hide destination details.')
    if not is_ip and host.count('.') >= 3: add(8, 'The hostname has several subdomain levels.')
    if '-' in host: add(5, 'The hostname contains hyphens.')
    if any(k in host for k in KEYWORDS): add(14, 'The hostname contains a credential or account-related keyword.')
    if any(t in host.split('.')[-1:] for t in SUSPICIOUS_TLDS): add(12, 'The top-level domain is sometimes associated with higher-abuse registrations; this alone is not proof.')
    if host in SHORTENERS: add(12, 'This is a URL-shortening domain, so the final destination is not visible here.')
    if re.search(r'%[0-9a-fA-F]{2}', url): add(5, 'The URL contains percent-encoded characters.')
    if re.search(r'(?:https?%3a|https?://)', decoded[decoded.find('://')+3:] if '://' in decoded else decoded): add(12, 'The URL appears to contain another embedded URL.')
    if p.port and p.port not in (80,443): add(8, 'The URL uses a non-standard web port.')
    if p.query.count('=') >= 8: add(5, 'The query string contains many parameters.')
    score = min(100, score)
    if score >= 55: label='Likely Phishing'
    elif score >= 25: label='Suspicious'
    else: label='No obvious risk signals'
    if not reasons: reasons=['No common structural warning signs were detected. This does not establish that the site is trustworthy.']
    return score, label, reasons

@app.get('/')
def home(): return {'message':'PhishGuard AI API is running','status':'success','version':'3.0.0'}

@app.get('/health')
def health():
    try:
        with sqlite3.connect(DB_PATH, timeout=2) as db:
            db.execute("SELECT 1 FROM scans LIMIT 1")

    except sqlite3.Error:
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "service": "PhishGuard AI",
                "database": "unavailable"
            }
        )

    return {
        "status": "healthy",
        "service": "PhishGuard AI",
        "database": "available"
    }

@app.post('/analyze')
def analyze(request: URLRequest):
    url=normalize_url(request.url); score,label,reasons=assess(url)
    now=datetime.now(timezone.utc).isoformat(timespec='seconds')
    with sqlite3.connect(DB_PATH) as db:
        cur=db.execute('INSERT INTO scans (url,result,risk_score,confidence,scanned_at) VALUES (?,?,?,?,?)',(url,label,score,0,now)); scan_id=cur.lastrowid; db.commit()
    return {'id':scan_id,'url':url,'result':label,'risk_score':score,'confidence':None,'assessment_type':'Heuristic URL screening','detection_method':'Explainable URL structure and reputation-pattern indicators','reasons':reasons,'status':'success','notice':'This is a preliminary screening, not a verdict. A low score does not prove a website is safe.'}
@app.get('/history')
def history():
    with sqlite3.connect(DB_PATH) as db:
        db.row_factory=sqlite3.Row
        rows=db.execute('SELECT id,url,result,risk_score,scanned_at FROM scans ORDER BY id DESC LIMIT 50').fetchall()
    return [dict(r) for r in rows]
@app.delete('/history')
def clear_history():
    with sqlite3.connect(DB_PATH) as db: db.execute('DELETE FROM scans'); db.commit()
    return {'message':'Scan history cleared','status':'success'}
