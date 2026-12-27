# 🔒 ArgoLock — Evidence-Driven VAPT Platform

[![Live Demo](https://img.shields.io/badge/Live%20Demo-argolock.vercel.app-6366f1?style=for-the-badge&logo=vercel)](https://argolock.vercel.app)
[![GitHub](https://img.shields.io/badge/GitHub-Kxthetix%2Fargolock-24292e?style=for-the-badge&logo=github)](https://github.com/Kxthetix/argolock)

ArgoLock is an automated **Vulnerability Assessment & Penetration Testing (VAPT)** platform. It orchestrates security tools, validates findings with supporting evidence, and produces PDF/JSON reports. Native classifier inference is optional and remains unavailable until a local artifact is configured.

---

## 🚀 Live Demo

The hosted frontend requires a configured backend for scans and findings. When the backend is unavailable, scan actions report an error instead of showing synthetic scan results.
Live Backend API Docs: **https://argolock.onrender.com/api/docs**

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔍 **Automated Scanning** | Nmap, Nuclei, Nikto, Subfinder, SQLmap orchestration |
| 🧠 **Native Intelligence** | Local finding classifier with digest-verified artifacts and shadow-only rollout |
| 📊 **Real-time Dashboard** | Live scan progress, severity charts, active scan monitoring |
| 📋 **Findings Management** | CVSS scores, OWASP mapping, PoC details, CVE references |
| 📄 **Professional Reports** | Executive summaries, PDF/JSON export, risk scoring |
| 🔒 **Authorization Controls** | Built-in scope validation to prevent unauthorized scanning |

---

## 🏗️ Architecture

```
argolock/
├── frontend/          # React + TypeScript + Vite (deployed on Vercel)
│   ├── src/
│   │   ├── pages/     # Dashboard, Scans, Findings, Reports, V1.7 Hub
│   │   ├── components/# Sidebar, ScanForm, FindingsTable, etc.
│   │   └── lib/       # API client and typed runtime status
│   └── vercel.json    # Vercel deployment config
│
├── backend/           # FastAPI + Python
│   ├── app/           # API routers, models, services (Control plane, scope gate)
│   ├── agents/        # Agent adapters and deterministic fallback flows
│   ├── ai_providers/  # Fail-closed compatibility adapter
│   ├── native_intelligence/ # Local preparation, training, and inference
│   ├── prompts/       # Legacy agent prompt templates
│   ├── reports/       # Report generation engine & HTML templates
│   ├── tools/         # Tool wrappers & resilient Python fallbacks (nmap, naabu, etc.)
│   ├── workers/       # Distributed Celery task workers (recon, scanner, exploit, ai)
│   ├── tests/         # Unit, integration, and E2E test suite
│   └── requirements.txt
│
└── docker-compose.yml # Full stack: MongoDB, Redis, Backend, Celery Workers, ZAP
```

---

## 🖥️ Running Locally (Full Stack)

### Prerequisites
- Python 3.11+
- Node.js 18+
- MongoDB (running on localhost:27017)
- Redis (running on localhost:6379)

### 1. Backend

```powershell
cd backend

# Create virtual environment
python -m venv venv
venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy and configure environment
copy .env.example .env
# Edit .env: configure MongoDB and Redis URLs if needed

# Start the backend API
uvicorn app.main:app --reload --port 8000
```

### 2. Celery Workers (new terminals)

```powershell
# Terminal 2 - Recon worker
cd backend; venv\Scripts\activate
celery -A workers.celery_app worker -Q recon,default -n recon@%h --loglevel=info -P solo

# Terminal 3 - Scanner worker  
cd backend; venv\Scripts\activate
celery -A workers.celery_app worker -Q scanner -n scanner@%h --loglevel=info -P solo

# Terminal 4 - Exploit worker
cd backend; venv\Scripts\activate
celery -A workers.celery_app worker -Q exploit -n exploit@%h --loglevel=info -P solo

# Terminal 5 - local intelligence and reporting worker
cd backend; venv\Scripts\activate
celery -A workers.celery_app worker -Q ai -n ai@%h --loglevel=info -P solo
```

> **Tip:** You can combine the Exploit and AI queues into a single worker:
> `celery -A workers.celery_app worker -Q ai,exploit -n ai_exploit@%h --loglevel=info -P solo`

### 3. Frontend

```powershell
cd frontend
npm install
npm run dev
# Opens at http://localhost:5173
```

The frontend auto-proxies `/api` requests to `http://localhost:8000`.

---

## 🐳 Running with Docker Compose

```bash
# Copy environment config
cp .env.example .env
# Edit .env with your API keys

# Start everything
docker-compose up -d

# View logs
docker-compose logs -f backend
```

Services:
- Frontend: http://localhost:3000
- Backend API: http://localhost:8000
- API Docs: http://localhost:8000/api/docs
- Flower (Celery monitor): http://localhost:5555

---

## ☁️ Deploying to Vercel (Frontend Only)

The frontend requires a backend to run scans, retrieve findings, approve stages, or review results. It does not create local scan or finding substitutes when the backend is unavailable.

1. Fork this repository
2. Connect to Vercel → Import the `argolock` repository
3. Set **Root Directory** to `frontend`
4. Click **Deploy** — done!

To connect a real backend, set the `VITE_API_URL` environment variable in Vercel:
```
VITE_API_URL=https://your-backend.railway.app/api
```

---

## 🔧 Environment Variables

### Backend (`.env`)
```env
# Optional native classifier shadow configuration. No provider keys are used.
NATIVE_CLASSIFIER_ARTIFACT_PATH=
NATIVE_CLASSIFIER_ARTIFACT_SHA256=
NATIVE_CLASSIFIER_MODEL_VERSION=

# Database
MONGODB_URL=mongodb://localhost:27017
MONGODB_DB=argolock

# Redis
REDIS_URL=redis://localhost:6379/0

# Security
SECRET_KEY=your-secret-key-here
CORS_ORIGINS=["http://localhost:5173","https://argolock.vercel.app"]
```

### Frontend (`.env.local`)
```env
# Backend API URL:
VITE_API_URL=http://localhost:8000/api
```

---

## 🛠️ Tech Stack

**Frontend**: React 19, TypeScript, Vite, React Router, Recharts, Lucide Icons

**Backend**: FastAPI, Pydantic, Motor (async MongoDB), Celery

**Native intelligence**: Local classifier training and digest-verified shadow inference; no provider key required

**Security Tools**: Nmap, Nuclei, Nikto, Subfinder, SQLmap, OWASP ZAP

**Infrastructure**: MongoDB, Redis, Docker, Vercel

---

## 📸 Screenshots

Visit the **[Live Demo](https://argolock.vercel.app)** to see all features in action.

---

*Built with ❤️ by ArgoLock — Evidence-Driven Security*
