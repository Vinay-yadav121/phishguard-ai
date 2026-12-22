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


## Model training and evaluation

PhishGuard AI includes an experimental machine-learning pipeline using character-level TF-IDF features and Logistic Regression.

The pipeline includes:
- `backend/prepare_dataset.py` – cleans, validates, and prepares the dataset.
- `backend/train_model.py` – trains and evaluates the experimental model using a random stratified split.
- `backend/evaluate_by_domain.py` – evaluates performance using a domain-separated holdout to reduce hostname leakage.

### Dataset statistics

The prepared dataset contains 100,856 labelled URLs:
- Benign: 37,380
- Phishing: 63,476

### Experimental evaluation results

| Evaluation method | Accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Random holdout | 99.73% | 99.93% | 99.64% | 99.78% |
| Domain-separated holdout | 99.04% | 99.02% | 99.37% | 99.20% |

The random holdout may produce optimistic results because URLs from the same domains can appear in both training and testing data.

The domain-separated evaluation keeps registrable domains separate. In this evaluation, 82,261 URLs were used for training and 18,595 for testing, with zero shared registrable domains.

These results are experimental and dataset-specific. They do not guarantee real-world phishing detection performance. The domain-separated evaluation uses one holdout split and does not eliminate all possible dataset biases.

**Important:** The live `/analyze` API currently uses heuristic URL screening. The experimental trained ML model is not yet integrated into live URL analysis.


### Dataset statistics

The prepared dataset contains 100,872 labelled URLs:
- Benign: 37,380
- Phishing: 63,492

### Experimental evaluation results

| Evaluation method | Accuracy | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Random holdout | 99.86% | 99.94% | 99.83% | 99.89% |
| Domain-separated holdout | 99.36% | 99.14% | 99.84% | 99.49% |

The random holdout may produce optimistic results because URLs from the same hostnames can appear in both training and testing data. Domain-separated evaluation keeps registrable domains separate.

These results are experimental and dataset-specific. They do not guarantee real-world phishing detection performance.

**Important:** The live `/analyze` API currently uses heuristic URL screening. The experimental trained ML model is not yet integrated into live URL analysis.

## Dataset and attribution

This project uses the LegitPhish dataset.

- **Dataset:** LegitPhish
- **Authors:** Rachana Potpelwar, Uday Kulkarni, Jaishri Waghmare
- **Source:** https://data.mendeley.com/datasets/hx4m73v2sf/2
- **DOI:** https://doi.org/10.17632/hx4m73v2sf.2
- **Licence:** Creative Commons Attribution 4.0 International (CC BY 4.0)

The original `ClassLabel` values were mapped to the project's convention:
- `0`: Benign
- `1`: Phishing

The preparation process removes missing labels, invalid records, and duplicate URLs. The cleaned dataset is stored in `dataset/urls.csv`. The original downloaded dataset is retained locally and excluded from Git tracking.

Refer to the original dataset page and licence for attribution and usage conditions.
## API
- `GET /` service status
- `GET /health` health check
- `POST /analyze` JSON body: `{"url":"https://example.com"}`
- `GET /history` last 50 scans
- `DELETE /history` clear scan history

## Security and privacy notes
The backend does not fetch or open submitted URLs, reducing SSRF exposure. URLs are stored in the local SQLite database for scan history; do not submit private URLs containing tokens or personal data. For a public production service, add rate limiting, retention controls, persistent database storage, monitoring, and a reviewed threat-intelligence integration.
