from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import create_engine, Column, Integer, String
from sqlalchemy.orm import sessionmaker, declarative_base, Session
from passlib.context import CryptContext
from jose import jwt
from pydantic import BaseModel
from datetime import datetime, timedelta

# -------------------- SETTINGS --------------------
SECRET_KEY = "mysecret"
ALGORITHM = "HS256"

# -------------------- DATABASE --------------------
engine = create_engine("sqlite:///./abc.db", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(bind=engine)
Base = declarative_base()

def get_db():
    db = SessionLocal()
    yield db
    db.close()

# -------------------- TABLES --------------------
class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    name = Column(String)
    email = Column(String, unique=True)
    password = Column(String)
    role = Column(String)

class Course(Base):
    __tablename__ = "courses"
    id = Column(Integer, primary_key=True)
    title = Column(String)
    teacher_id = Column(Integer)

Base.metadata.create_all(bind=engine)

# -------------------- PASSWORD (FIXED) --------------------
pwd = CryptContext(schemes=["argon2"])   # ✅ no 72 byte issue

def hash_password(password):
    return pwd.hash(password)

def verify_password(password, hashed):
    return pwd.verify(password, hashed)

# -------------------- JWT --------------------
def create_token(user_id, role):
    data = {
        "id": user_id,
        "role": role,
        "exp": datetime.utcnow() + timedelta(hours=1)
    }
    return jwt.encode(data, SECRET_KEY, algorithm=ALGORITHM)

def get_token_data(token):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except:
        return None

oauth2 = OAuth2PasswordBearer(tokenUrl="login")

# -------------------- CURRENT USER --------------------
def get_current_user(token: str = Depends(oauth2), db: Session = Depends(get_db)):
    data = get_token_data(token)
    if not data:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    user = db.query(User).filter(User.id == data["id"]).first()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")

    return user

def teacher_only(user: User = Depends(get_current_user)):
    if user.role != "teacher":
        raise HTTPException(status_code=403, detail="Only teacher allowed")
    return user

# -------------------- MODELS --------------------
class Register(BaseModel):
    name: str
    email: str
    password: str
    role: str

class Login(BaseModel):
    email: str
    password: str

class CourseData(BaseModel):
    title: str

# -------------------- APP --------------------
app = FastAPI()

# -------------------- REGISTER --------------------
@app.post("/register")
def register(data: Register, db: Session = Depends(get_db)):

    if db.query(User).filter(User.email == data.email).first():
        raise HTTPException(status_code=400, detail="Email already exists")

    if data.role not in ["teacher", "student"]:
        raise HTTPException(status_code=400, detail="Role must be teacher or student")

    user = User(
        name=data.name,
        email=data.email,
        password=hash_password(data.password),
        role=data.role
    )

    db.add(user)
    db.commit()

    return {"msg": "User created"}

# -------------------- LOGIN --------------------
@app.post("/login")
def login(data: Login, db: Session = Depends(get_db)):

    user = db.query(User).filter(User.email == data.email).first()

    if not user or not verify_password(data.password, user.password):
        raise HTTPException(status_code=401, detail="Wrong email or password")

    token = create_token(user.id, user.role)

    return {"token": token, "role": user.role}

# -------------------- CREATE COURSE --------------------
@app.post("/create-course")
def create_course(data: CourseData,
                  db: Session = Depends(get_db),
                  user: User = Depends(teacher_only)):

    course = Course(title=data.title, teacher_id=user.id)
    db.add(course)
    db.commit()

    return {"msg": "Course created"}

# -------------------- VIEW COURSES --------------------
@app.get("/courses")
def view_courses(db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):

    courses = db.query(Course).all()

    return [
        {"id": c.id, "title": c.title, "teacher_id": c.teacher_id}
        for c in courses
    ]

# run: uvicorn main:app --reload