import io
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy.orm import Session
from app.database.db import get_db
from app.models.models import MalwareAnalysis, UploadedFile, Report
from app.services.security import current_user
from app.ml.threat_intelligence import load_intel
from app.routes.analysis import get_owned, serialize, ROOT

router = APIRouter(prefix="/api", tags=["intel"])


@router.get("/threat-intelligence")
def intel(_=Depends(current_user)):
    return load_intel()


@router.get("/dashboard")
def dashboard(user=Depends(current_user), db: Session = Depends(get_db)):
    rows = db.query(MalwareAnalysis).filter_by(user_id=user.id).order_by(MalwareAnalysis.id.desc()).all()
    done = [r for r in rows if r.classification != "not_analyzed"]
    cls = Counter(r.classification for r in done)
    buckets = Counter("low" if r.risk_score < 35 else "medium" if r.risk_score < 70 else "high" for r in done)
    today = datetime.utcnow().date()
    days = [today - timedelta(days=i) for i in range(6, -1, -1)]
    tl = Counter(r.created_at.date() for r in rows)
    return {"total": len(rows), "malicious": cls["malicious"], "suspicious": cls["suspicious"], "benign": cls["benign"],
            "high_risk": buckets["high"], "classification": dict(cls), "risk_buckets": dict(buckets),
            "timeline": {"labels": [d.strftime("%d %b") for d in days], "values": [tl[d] for d in days]},
            "recent": [{"id": r.id, "name": db.get(UploadedFile, r.file_id).original_name, "classification": r.classification,
                        "risk_score": r.risk_score, "created_at": r.created_at.isoformat()} for r in rows[:8]]}


def make_pdf(a: dict) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    from reportlab.graphics.shapes import Drawing, Circle, Line, String
    import math
    ss = getSampleStyleSheet()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title=f"APT Shield report #{a['id']}")
    S = []
    P = lambda t, s="BodyText": S.append(Paragraph(t, ss[s]))
    T = lambda rows, w=None: (S.append(Table(rows, colWidths=w, style=TableStyle([("GRID", (0, 0), (-1, -1), .4, colors.grey), ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]))), S.append(Spacer(1, 8)))
    P("APT Shield — Analysis Report", "Title")
    P(f"<b>Notice:</b> {a['notice']}")
    P("1. File information", "Heading2")
    f = a["file"]
    T([["Name", f["name"]], ["SHA-256", f["sha256"]], ["Size", f"{f['size']} bytes"], ["Mode", a["mode"]], ["Created", a["created_at"]]], [80, 400])
    P("2. Classification", "Heading2")
    T([["Label", a["classification"]], ["Confidence", f"{round((a['confidence'] or 0) * 100, 1)}%"], ["Risk score", f"{a['risk_score']}/100"]], [80, 400])
    P("3. API call analysis", "Heading2")
    api = a["api"]
    P(f"Total calls: {api['total']} — unique APIs: {api['unique']}")
    if api["counts"]:
        T([["API", "Count"]] + [[k, v] for k, v in list(api["counts"].items())[:15]], [200, 60])
    P("4. Suspicious behaviour", "Heading2")
    if a["combos"]:
        T([["Pattern", "Severity", "ATT&CK", "Description"]] + [[Paragraph(c["name"], ss["BodyText"]), c["severity"], c["technique"], Paragraph(c["description"], ss["BodyText"])] for c in a["combos"]], [120, 50, 60, 240])
    else:
        P("None detected.")
    P("5. Behaviour graph", "Heading2")
    nodes = a["graph"]["nodes"][:30]
    if nodes:
        d = Drawing(400, 300); cx, cy, r = 200, 150, 115; pos = {}
        for i, n in enumerate(nodes):
            ang = 2 * math.pi * i / len(nodes); pos[n["id"]] = (cx + r * math.cos(ang), cy + r * math.sin(ang))
        for e in a["graph"]["edges"]:
            if e["source"] in pos and e["target"] in pos:
                d.add(Line(*pos[e["source"]], *pos[e["target"]], strokeColor=colors.lightgrey, strokeWidth=.5))
        for n in nodes:
            x, y = pos[n["id"]]
            d.add(Circle(x, y, 4, fillColor=colors.red if n["suspicious"] else colors.HexColor("#2563eb"), strokeColor=None))
            d.add(String(x + 5, y + 3, n["label"][:16], fontSize=5))
        S.append(d)
    P("6. Possible APT associations (behavioural similarity only)", "Heading2")
    P(a.get("apt_disclaimer", ""))
    if a["apt"]:
        T([["Profile", "Similarity", "Shared ATT&CK techniques"]] + [[x["campaign"], f"{x['similarity']}%", Paragraph(", ".join(t["id"] for t in x["shared_techniques"]) or "-", ss["BodyText"])] for x in a["apt"]], [150, 60, 270])
    P("7. Recommended defensive actions", "Heading2")
    for r in a["recommendations"]:
        P("• " + r)
    doc.build(S)
    return buf.getvalue()


@router.get("/reports/{aid}")
def report(aid: int, format: str = "json", user=Depends(current_user), db: Session = Depends(get_db)):
    a, f = get_owned(db, user, aid)
    data = serialize(a, f)
    if format != "pdf":
        return data
    pdf = make_pdf(data)
    out = ROOT / "reports"; out.mkdir(exist_ok=True)
    path = out / f"report_{aid}_{user.id}.pdf"
    path.write_bytes(pdf)
    db.add(Report(analysis_id=aid, user_id=user.id, path=str(path))); db.commit()
    return Response(pdf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="aptshield_report_{aid}.pdf"'})
