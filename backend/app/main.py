import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.database.db import Base, engine, SessionLocal
from app.models.models import AptCampaign, ThreatIntelligence
from app.routes import auth, analysis, intel


@asynccontextmanager
async def lifespan(app):
    Base.metadata.create_all(engine)
    from app.ml.apt_attribution import PROFILES
    from app.ml.threat_intelligence import load_intel
    from app.ml.malware_classifier import get_model
    with SessionLocal() as db:
        if not db.query(AptCampaign).count():
            db.add_all([AptCampaign(name=k, description=v["d"], techniques=v["t"]) for k, v in PROFILES.items()])
        if not db.query(ThreatIntelligence).count():
            d = load_intel()
            db.add_all([ThreatIntelligence(kind="threat", data=t) for t in d["threats"]] +
                       [ThreatIntelligence(kind="ioc", data=i) for i in d["iocs"]])
        db.commit()
    get_model()  # trains the demo GNN on first start (~10-60 s)
    yield


app = FastAPI(title="APT Shield API", version="1.0", lifespan=lifespan,
              description="Demo platform: API-call graph GNN malware behaviour analysis. Never executes uploaded files.")
_origins = [o.strip() for o in os.environ.get("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=_origins, allow_methods=["*"], allow_headers=["*"])
for r in (auth, analysis, intel):
    app.include_router(r.router)
