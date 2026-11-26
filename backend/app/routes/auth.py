import re
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from app.database.db import get_db
from app.models.models import User
from app.services.security import hash_password, verify_password, make_token, bearer, current_user, REVOKED

router = APIRouter(prefix="/api/auth", tags=["auth"])


class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_.-]+$")
    email: str = Field(max_length=120, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    password: str = Field(min_length=8, max_length=128)


class LoginIn(BaseModel):
    username: str = Field(max_length=40)
    password: str = Field(max_length=128)


@router.post("/register", status_code=201)
def register(b: RegisterIn, db: Session = Depends(get_db)):
    if db.query(User).filter((User.username == b.username) | (User.email == b.email.lower())).first():
        raise HTTPException(409, "Username or email already registered")
    u = User(username=b.username, email=b.email.lower(), password_hash=hash_password(b.password))
    db.add(u); db.commit()
    return {"token": make_token(u.id), "user": {"id": u.id, "username": u.username}}


@router.post("/login")
def login(b: LoginIn, db: Session = Depends(get_db)):
    u = db.query(User).filter(User.username == b.username).first()
    if not u or not verify_password(b.password, u.password_hash):
        raise HTTPException(401, "Invalid username or password")
    return {"token": make_token(u.id), "user": {"id": u.id, "username": u.username}}


@router.post("/logout")
def logout(tok: str = Depends(bearer), _=Depends(current_user)):
    REVOKED.add(tok)
    return {"ok": True}
