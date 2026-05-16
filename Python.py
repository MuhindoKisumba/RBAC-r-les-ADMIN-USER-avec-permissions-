import os
from datetime import datetime, timedelta
from enum import Enum
from typing import Set

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from sqlalchemy import create_engine, Column, Integer, String, Boolean
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from dotenv import load_dotenv
from passlib.hash import bcrypt
from jose import jwt, JWTError
from pydantic import BaseModel, EmailStr

# ============================================
# CONFIG
# ============================================

load_dotenv()

DATABASE_URL = os.getenv("DATABASE_URL")
SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = os.getenv("ALGORITHM")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES"))

# ============================================
# DATABASE
# ============================================

engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(bind=engine, autocommit=False, autoflush=False)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except:
        db.rollback()
        raise
    finally:
        db.close()

# ============================================
# ROLE ENUM
# ============================================

class RoleEnum(str, Enum):
    ADMIN = "ADMIN"
    USER = "USER"

# ============================================
# MODEL
# ============================================

class Utilisateur(Base):
    __tablename__ = "utilisateur"

    id_utilisateur = Column(Integer, primary_key=True, index=True)
    nom = Column(String, nullable=False)
    email = Column(String, unique=True, nullable=False)
    mot_de_passe = Column(String, nullable=False)
    role = Column(String, default="USER")
    actif = Column(Boolean, default=True)

Base.metadata.create_all(bind=engine)

# ============================================
# SCHEMAS
# ============================================

class UserCreate(BaseModel):
    nom: str
    email: EmailStr
    mot_de_passe: str
    role: RoleEnum = RoleEnum.USER

class Token(BaseModel):
    access_token: str
    token_type: str

# ============================================
# JWT
# ============================================

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")
token_blacklist: Set[str] = set()

def create_access_token(data: dict):
    expire = datetime.utcnow() + timedelta(
        minutes=ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = data.copy()
    payload.update({"exp": expire})

    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(token: str):
    if token in token_blacklist:
        raise HTTPException(status_code=401, detail="Token invalidé")

    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="Token invalide")

# ============================================
# AUTH HELPERS
# ============================================

def authenticate_user(db: Session, email: str, password: str):
    user = db.query(Utilisateur).filter(
        Utilisateur.email == email
    ).first()

    if not user:
        return None

    if not bcrypt.verify(password, user.mot_de_passe):
        return None

    return user

def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
):
    payload = verify_token(token)

    user = db.query(Utilisateur).filter(
        Utilisateur.email == payload["sub"]
    ).first()

    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur introuvable")

    return user

def require_admin(user=Depends(get_current_user)):
    if user.role != "ADMIN":
        raise HTTPException(
            status_code=403,
            detail="Accès réservé ADMIN"
        )
    return user

# ============================================
# APP
# ============================================

app = FastAPI(title="RBAC API")

# ============================================
# REGISTER
# ============================================

@app.post("/register")
def register(user: UserCreate, db: Session = Depends(get_db)):
    if db.query(Utilisateur).filter(
        Utilisateur.email == user.email
    ).first():
        raise HTTPException(400, "Email déjà utilisé")

    new_user = Utilisateur(
        nom=user.nom,
        email=user.email,
        mot_de_passe=bcrypt.hash(user.mot_de_passe),
        role=user.role
    )

    db.add(new_user)
    db.flush()

    return {"message": "Utilisateur créé"}

# ============================================
# LOGIN
# ============================================

@app.post("/login", response_model=Token)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    user = authenticate_user(
        db,
        form_data.username,
        form_data.password
    )

    if not user:
        raise HTTPException(401, "Identifiants invalides")

    token = create_access_token({
        "sub": user.email,
        "role": user.role
    })

    return {
        "access_token": token,
        "token_type": "bearer"
    }

# ============================================
# USER ROUTES
# ============================================

@app.get("/me")
def me(user=Depends(get_current_user)):
    return {
        "nom": user.nom,
        "email": user.email,
        "role": user.role
    }

# ============================================
# ADMIN ROUTES
# ============================================

@app.get("/admin/users")
def list_users(
    db: Session = Depends(get_db),
    admin=Depends(require_admin)
):
    users = db.query(Utilisateur).all()

    return [
        {
            "id": u.id_utilisateur,
            "nom": u.nom,
            "email": u.email,
            "role": u.role
        }
        for u in users
    ]

@app.delete("/admin/users/{user_id}")
def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin=Depends(require_admin)
):
    user = db.query(Utilisateur).filter(
        Utilisateur.id_utilisateur == user_id
    ).first()

    if not user:
        raise HTTPException(404, "Utilisateur introuvable")

    user.actif = False

    return {"message": "Utilisateur désactivé"}

# ============================================
# LOGOUT
# ============================================

@app.post("/logout")
def logout(token: str = Depends(oauth2_scheme)):
    token_blacklist.add(token)
    return {"message": "Déconnexion réussie"}