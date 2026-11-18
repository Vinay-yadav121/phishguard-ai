# PhishGuard AI

PhishGuard AI is a web application for preliminary phishing-risk screening of HTTP/HTTPS URLs. It combines an accessible React interface, a FastAPI API, explainable URL-structure indicators, and local scan history.

> **Important limitation:** This project does not guarantee that a URL is safe or malicious. It does not visit the submitted website, inspect page content, follow redirects, or query a live threat-intelligence provider. A low score means only that this ruleset found few common structural warning signs. Never enter passwords or personal information, and do not use this as the sole security control.

## Features
- URL input and validation (HTTP/HTTPS; scheme is added when omitted)
- Explainable indicators: HTTP, IP-literal host, misleading `@`, punycode, long URL, deep subdomains, risky-looking keywords/TLDs, URL shorteners, encoded characters, non-standard ports, and large query strings
- Three screening outcomes: `No obvious risk signals`, `Suspicious`, `Likely Phishing`
- 0–100 **heuristic risk score**, not a probability or model confidence
- SQLite scan history and clear-history action
- FastAPI OpenAPI docs at `/docs`
- Optional model-training script that refuses to train on tiny datasets and reports held-out evaluation

## Stack
- Frontend: React + Vite
- Backend: Python + FastAPI
- Storage: SQLite
- Experimental ML training: scikit-learn (not used as ground truth by the live heuristic scorer)

## Local setup

### Backend
```bash
cd backend
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```
Open `http://127.0.0.1:8000/docs`.

### Frontend
```bash
cd frontend
npm install
```
Set `VITE_API_URL=http://127.0.0.1:8000` in `frontend/.env.local` (or copy `.env.example` to `.env.local`), then run:
```bash
npm run dev
```

## Deployment
- Deploy `backend/` as a Python web service on Render. Start command: `uvicorn main:app --host 0.0.0.0 --port $PORT`.
- Set `FRONTEND_ORIGINS` on Render to the exact Vercel frontend origin, e.g. `https://your-project.vercel.app`.
- Deploy `frontend/` on Vercel with build command `npm run build`, output directory `dist`, and `VITE_API_URL` set to the Render API base URL (no trailing slash).
- Redeploy the frontend after changing `VITE_API_URL` because Vite embeds it at build time.

## Model training
`backend/train_model.py` is an experimental offline training utility. It requires at least 500 unique labelled URLs with both classes and prints a held-out classification report. The included eight-row sample CSV is intentionally insufficient, so training will stop rather than create a misleading model. Obtain a larger dataset from a reputable source, review its licence/terms, deduplicate it, preserve time-aware splits where appropriate, and evaluate precision, recall, F1, false-positive rate and calibration before using a model in production.

## API
- `GET /` service status
- `GET /health` health check
- `POST /analyze` JSON body: `{"url":"https://example.com"}`
- `GET /history` last 50 scans
- `DELETE /history` clear scan history

## Security and privacy notes
The backend does not fetch or open submitted URLs, reducing SSRF exposure. URLs are stored in the local SQLite database for scan history; do not submit private URLs containing tokens or personal data. For a public production service, add rate limiting, retention controls, persistent database storage, monitoring, and a reviewed threat-intelligence integration.
