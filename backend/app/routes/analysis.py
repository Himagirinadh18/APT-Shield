import hashlib, math, os, uuid
from collections import Counter
from pathlib import Path
from typing import List, Optional, Union
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel
from sqlalchemy.orm import Session
from app.database.db import get_db
from app.models.models import *
from app.services.security import current_user
from app.ml import api_preprocessing as pre
from app.ml.graph_builder import build_graph
from app.ml.malware_classifier import classify, NOTE
from app.ml.apt_attribution import attribute, DISCLAIMER

router = APIRouter(prefix="/api", tags=["analysis"])
ROOT = Path(__file__).resolve().parents[3]
UPLOAD_DIR = Path(os.environ.get("APT_UPLOAD_DIR", ROOT / "backend" / "storage" / "uploads"))
TEXT_EXT = {".json", ".txt", ".log", ".csv"}
ALLOWED = TEXT_EXT | {".exe", ".dll"}
MAX_BYTES = 5 * 1024 * 1024
SEV = {"high": 15, "medium": 8, "low": 4}


def file_dict(f):
    return {"id": f.id, "name": f.original_name, "ext": f.ext, "size": f.size, "sha256": f.sha256, "uploaded": f.created_at.isoformat()}


@router.post("/malware/upload", status_code=201)
async def upload(file: UploadFile = File(...), user=Depends(current_user), db: Session = Depends(get_db)):
    name = Path(file.filename or "").name[:120]
    ext = Path(name).suffix.lower()
    if ext not in ALLOWED:
        raise HTTPException(415, f"Unsupported type. Allowed: {', '.join(sorted(ALLOWED))}")
    data = await file.read(MAX_BYTES + 1)
    if not data:
        raise HTTPException(400, "Empty file")
    if len(data) > MAX_BYTES:
        raise HTTPException(413, "File exceeds 5 MB limit")
    stored = uuid.uuid4().hex
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    (UPLOAD_DIR / stored).write_bytes(data)  # random name, no extension, never executed
    f = UploadedFile(user_id=user.id, original_name=name, stored_name=stored, ext=ext, size=len(data),
                     sha256=hashlib.sha256(data).hexdigest(), mime=(file.content_type or "")[:80])
    db.add(f); db.commit()
    return file_dict(f)


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(b).values()), 3)


def recommendations(combos, label):
    r = []
    techs = {c["technique"] for c in combos}
    if label == "benign" and not combos:
        return ["No suspicious behaviour detected in this log. Keep standard monitoring in place."]
    r.append("Isolate the affected endpoint from the network pending investigation.")
    if "T1055" in techs: r.append("Enable EDR process-injection detections and review handles opened to lsass.exe/browsers.")
    if techs & {"T1547.001", "T1543.003"}: r.append("Audit Run keys, scheduled tasks and new services for persistence.")
    if techs & {"T1071.001", "T1105"}: r.append("Block/inspect the related outbound HTTP(S) traffic; review proxy and DNS logs.")
    if "T1486" in techs: r.append("Verify offline backups and restrict write access on file shares.")
    if "T1056.001" in techs: r.append("Reset credentials potentially exposed to keylogging.")
    r.append("Re-run the sample in an isolated, snapshot-based sandbox to confirm dynamic behaviour.")
    return r


def pipeline(calls):
    graph = build_graph(calls)
    pred = classify(calls, graph)
    combos = pre.detect_combos(calls)
    pts = min(40, sum(SEV[c["severity"]] for c in combos))
    score = int(min(100, round(60 * pred["malicious_probability"] + pts)))
    return {"api": pre.summarize(calls), "graph": graph, "gnn": pred, "combos": combos, "risk_score": score,
            "apt": attribute(calls, pred["embedding"]), "apt_disclaimer": DISCLAIMER,
            "recommendations": recommendations(combos, pred["label"])}


def serialize(a, f):
    r = a.result or {}
    return {"id": a.id, "file": file_dict(f), "status": a.status, "mode": a.mode, "created_at": a.created_at.isoformat(),
            "classification": a.classification, "confidence": a.confidence, "malicious_probability": a.malicious_probability,
            "risk_score": a.risk_score, "notice": r.get("notice", NOTE), **{k: v for k, v in r.items() if k != "notice"}}


def get_owned(db, user, aid):
    a = db.get(MalwareAnalysis, aid)
    if not a or a.user_id != user.id:
        raise HTTPException(404, "Analysis not found")
    return a, db.get(UploadedFile, a.file_id)


class AnalyzeIn(BaseModel):
    file_id: int


@router.post("/analyze")
def analyze(b: AnalyzeIn, user=Depends(current_user), db: Session = Depends(get_db)):
    f = db.get(UploadedFile, b.file_id)
    if not f or f.user_id != user.id:
        raise HTTPException(404, "File not found")
    raw = (UPLOAD_DIR / f.stored_name).read_bytes()  # bytes only; never executed
    if f.ext in TEXT_EXT:
        calls = pre.parse_log(raw.decode("utf-8", errors="replace"))
        if not calls:
            raise HTTPException(422, "No API call names found in file")
        res = pipeline(calls)
        a = MalwareAnalysis(user_id=user.id, file_id=f.id, status="completed",
                            mode="Static analysis of API-call log (SIMULATED sandbox output; demo GNN)",
                            classification=res["gnn"]["label"], confidence=res["gnn"]["confidence"],
                            malicious_probability=res["gnn"]["malicious_probability"], risk_score=res["risk_score"],
                            result={**res, "notice": NOTE})
        db.add(a); db.commit()
        db.add_all([ApiCall(analysis_id=a.id, position=i, name=n, category=pre.info(n)["category"]) for i, n in enumerate(calls)])
        db.add(BehaviorGraph(analysis_id=a.id, graph=res["graph"]))
        db.add(GnnPrediction(analysis_id=a.id, label=res["gnn"]["label"], confidence=res["gnn"]["confidence"],
                             embedding=res["gnn"]["embedding"], model_note=NOTE))
    else:
        a = MalwareAnalysis(user_id=user.id, file_id=f.id, status="static_only", mode="Static metadata only (binary NOT executed)",
                            classification="not_analyzed", confidence=0, malicious_probability=0, risk_score=0,
                            result={"static": {"pe_header_mz": raw[:2] == b"MZ", "entropy": entropy(raw)},
                                    "notice": "Executables are never run by this application. Extract API calls in an isolated sandbox "
                                              "(e.g. CAPE/Cuckoo) and upload the log as .json/.txt for GNN analysis.",
                                    "api": {"total": 0, "unique": 0, "sequence": [], "counts": {}, "categories": {}},
                                    "graph": {"nodes": [], "edges": []}, "combos": [], "apt": [], "gnn": None,
                                    "recommendations": ["Submit the binary to an isolated sandbox to obtain an API-call trace."]})
        db.add(a); db.commit()
    return serialize(a, f)


@router.get("/analysis/{aid}")
def get_analysis(aid: int, user=Depends(current_user), db: Session = Depends(get_db)):
    return serialize(*get_owned(db, user, aid))


@router.get("/analyses")
def list_analyses(user=Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(MalwareAnalysis).filter_by(user_id=user.id).order_by(MalwareAnalysis.id.desc()).limit(100).all()
    return [{"id": a.id, "name": db.get(UploadedFile, a.file_id).original_name, "classification": a.classification,
             "risk_score": a.risk_score, "created_at": a.created_at.isoformat()} for a in rows]


class PredictIn(BaseModel):
    api_calls: Union[str, List[str]]


@router.post("/gnn/predict")
def gnn_predict(b: PredictIn, user=Depends(current_user)):
    text = b.api_calls if isinstance(b.api_calls, str) else "\n".join(b.api_calls)
    if len(text) > 200_000:
        raise HTTPException(413, "Input too large")
    calls = pre.parse_log(text)
    if len(calls) < 2:
        raise HTTPException(422, "Provide at least 2 API calls")
    res = pipeline(calls)
    return {"calls": calls, "preprocessing": {"normalized_total": len(calls), "unique": res["api"]["unique"]},
            "graph": res["graph"], "prediction": res["gnn"], "combos": res["combos"], "risk_score": res["risk_score"]}


class AttrIn(BaseModel):
    analysis_id: Optional[int] = None
    api_calls: Optional[str] = None


@router.post("/apt/attribute")
def apt_attribute(b: AttrIn, user=Depends(current_user), db: Session = Depends(get_db)):
    if b.analysis_id:
        a, _ = get_owned(db, user, b.analysis_id)
        calls = [s["api"] for s in (a.result or {}).get("api", {}).get("sequence", [])]
    elif b.api_calls:
        calls = pre.parse_log(b.api_calls)
    else:
        raise HTTPException(422, "Provide analysis_id or api_calls")
    if not calls:
        raise HTTPException(422, "No API calls available for attribution")
    return {"matches": attribute(calls), "disclaimer": DISCLAIMER}


@router.get("/samples")
def samples():
    d = ROOT / "datasets" / "sample_api_calls"
    return {p.name: p.read_text() for p in sorted(d.iterdir()) if p.is_file()}
