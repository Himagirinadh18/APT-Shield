import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, declarative_base

# SQLite by default. For PostgreSQL set e.g.
# DATABASE_URL=postgresql+psycopg2://user:pass@localhost/aptshield  (pip install psycopg2-binary)
URL = os.environ.get("DATABASE_URL", "sqlite:///./aptshield.db")
engine = create_engine(URL, connect_args={"check_same_thread": False} if URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, autoflush=False)
Base = declarative_base()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
