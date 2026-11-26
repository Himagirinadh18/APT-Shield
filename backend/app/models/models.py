from datetime import datetime
from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, JSON, Text
from app.database.db import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(40), unique=True, index=True, nullable=False)
    email = Column(String(120), unique=True, nullable=False)
    password_hash = Column(String(200), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class UploadedFile(Base):
    __tablename__ = "uploaded_files"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True)
    original_name = Column(String(120))
    stored_name = Column(String(64))
    ext = Column(String(10))
    size = Column(Integer)
    sha256 = Column(String(64), index=True)
    mime = Column(String(80))
    created_at = Column(DateTime, default=datetime.utcnow)


class MalwareAnalysis(Base):
    __tablename__ = "malware_analysis"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), index=True)
    file_id = Column(Integer, ForeignKey("uploaded_files.id"))
    status = Column(String(30))
    mode = Column(String(80))
    classification = Column(String(20))
    confidence = Column(Float)
    malicious_probability = Column(Float)
    risk_score = Column(Integer)
    result = Column(JSON)
    created_at = Column(DateTime, default=datetime.utcnow)


class ApiCall(Base):
    __tablename__ = "api_calls"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("malware_analysis.id"), index=True)
    position = Column(Integer)
    name = Column(String(80))
    category = Column(String(20))


class BehaviorGraph(Base):
    __tablename__ = "behavior_graphs"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("malware_analysis.id"), index=True)
    graph = Column(JSON)


class GnnPrediction(Base):
    __tablename__ = "gnn_predictions"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("malware_analysis.id"), index=True)
    label = Column(String(20))
    confidence = Column(Float)
    embedding = Column(JSON)
    model_note = Column(Text)


class AptCampaign(Base):
    __tablename__ = "apt_campaigns"
    id = Column(Integer, primary_key=True)
    name = Column(String(80), unique=True)
    description = Column(Text)
    techniques = Column(JSON)


class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"
    id = Column(Integer, primary_key=True)
    kind = Column(String(20))  # threat | ioc
    data = Column(JSON)


class Report(Base):
    __tablename__ = "reports"
    id = Column(Integer, primary_key=True)
    analysis_id = Column(Integer, ForeignKey("malware_analysis.id"), index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    path = Column(String(255))
    created_at = Column(DateTime, default=datetime.utcnow)
