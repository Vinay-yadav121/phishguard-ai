# PhishGuard AI

A React + FastAPI application that demonstrates machine-learning-assisted phishing URL risk analysis.

> **Research/demo disclaimer:** The included training dataset has only 8 examples (4 benign and 4 phishing). The model is suitable for demonstrating a training and inference workflow, not for production security decisions. A low score does not prove a URL is safe.

## Features

- URL analysis through a FastAPI endpoint
- Character-level TF-IDF features and Logistic Regression classifier
- Risk score and model confidence
- Explainable URL indicators (HTTPS, IP host, URL length, subdomains and suspicious hostname keywords)
- SQLite scan history with clear-history action
- React responsive interface
- Health endpoint for deployment checks

## Architecture

```text
Browser (React + Vite on Vercel)
             |
             | POST /analyze, GET /history
             v
       FastAPI API (Render)
             |
       TF-IDF + Logistic Regression
             |
        SQLite scan history
```

## Repository structure

```text
backend/
  main.py
  train_model.py
  requirements.txt
  phishing_model.pkl
dataset/
  urls.csv
frontend/
  src/
  package.json
render.yaml
```

## Run locally

### 1. Backend

From the repository root:

```bash
cd backend
python -m venv venv
# Windows PowerShell:
.\venv\Scripts\Activate.ps1
# macOS/Linux:
# source venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```

API: `http://127.0.0.1:8000`  
Health: `http://127.0.0.1:8000/health`  
Interactive API docs: `http://127.0.0.1:8000/docs`

### 2. Frontend

Open a second terminal:

```bash
cd frontend
npm install
```

Create `frontend/.env.local`:

```env
VITE_API_URL=http://127.0.0.1:8000
```

Then run:

```bash
npm run dev
```

Open the Vite URL shown in the terminal (usually `http://localhost:5173`).

## Deployment

### Render (backend)

The included `render.yaml` describes the API service. You can also create a Web Service manually:

- Root Directory: `backend`
- Build Command: `pip install -r requirements.txt`
- Start Command: `uvicorn main:app --host 0.0.0.0 --port $PORT`
- Health Check Path: `/health`

Set `FRONTEND_ORIGINS` to the exact deployed frontend origin, for example:

```text
https://phishguard-ai-roan.vercel.app
```

For durable SQLite history on Render, attach a persistent disk and set `DATABASE_PATH` to a path on that disk (for example `/var/data/phishguard.db`). Without a persistent disk, local filesystem data may be lost on redeploy/restart.

### Vercel (frontend)

- Import the GitHub repository.
- Root Directory: `frontend`
- Framework Preset: Vite
- Build Command: `npm run build`
- Output Directory: `dist`
- Add Environment Variable `VITE_API_URL` with the Render API base URL (no trailing slash), e.g. `https://YOUR-API.onrender.com`.
- Redeploy after changing environment variables.

## API

- `GET /` — basic API status
- `GET /health` — health and model status
- `POST /analyze` — JSON body: `{"url":"https://example.com"}`
- `GET /history` — latest 50 scans
- `DELETE /history` — clear scan history

## Retrain the model

From the repository root:

```bash
cd backend
python train_model.py
```

The script reads `dataset/urls.csv` and writes `backend/phishing_model.pkl`. The dataset must contain `url` and `label` columns with at least two classes.

## Important limitations and next steps

- The bundled dataset is tiny and synthetic/example-oriented. Collect a larger, licensed, representative dataset before making accuracy claims.
- Evaluate with a stratified train/test split and report precision, recall, F1 and a confusion matrix. Avoid data leakage and duplicates across splits.
- URL lexical signals and a text classifier cannot reliably establish whether a site is safe. Use reputable threat-intelligence feeds and safe sandboxing for a stronger system.
- SQLite is suitable for a small demo. Consider managed PostgreSQL for a multi-user production deployment.
- Never submit credentials or sensitive personal data to this demo.
