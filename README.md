# APT Shield — GNN-based Malware Behaviour Analysis (academic demo)

React + Tailwind + Chart.js + Cytoscape.js frontend; FastAPI + SQLAlchemy (SQLite) + PyTorch Geometric backend.

## Honest scope
* **Never executes uploaded files.** `.json/.txt/.log/.csv` API-call logs are parsed statically; `.exe/.dll` get hash/metadata only.
* **Demo model:** a GCN trained at first start on a *synthetic* dataset (`ml/malware_classifier.py`). Not real detection.
* **APT matching** = behavioural similarity vs. simplified illustrative profiles. Not attribution.
* **Threat intel** is sample data. Sample logs in `datasets/` are synthetic, no real malware.
* Dynamic analysis would require an isolated sandbox (e.g. CAPE) — not included; upload its API trace instead.

## Run (Python 3.10+, Node 18+)
```bash
# Backend
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000               # first start trains the demo GNN (~1 min); docs: /docs

# Frontend (new terminal)
cd frontend && npm install && npm run dev               # http://localhost:5173
```
Register → Malware Analysis → "load a synthetic sample" → Upload & Analyze. Tests: `cd backend && pip install pytest && pytest`.

PostgreSQL: `pip install psycopg2-binary` and set `DATABASE_URL=postgresql+psycopg2://user:pass@host/db`.

## Layout
`frontend/src/{components,pages,services,charts,graphs}` · `backend/app/{routes,models,services,ml,database}` · `datasets/` · `reports/`
