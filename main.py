"""
Yedurani API: user login (JWT) + AI chatbot (Claude) + chat history (SQLite)

Setup:
    pip install fastapi uvicorn anthropic bcrypt pyjwt python-multipart
    export ANTHROPIC_API_KEY="your-key"
    export JWT_SECRET="kahi-lamb-random-string"
Run:
    uvicorn main:app --reload   ->  http://127.0.0.1:8000/docs
"""
import os
import sqlite3
import datetime

import bcrypt
import jwt
from anthropic import Anthropic
from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field

SECRET = os.environ.get("JWT_SECRET", "change-me-in-production")
MODEL = "claude-sonnet-5-5"
SYSTEM_PROMPT = "Tu Yedurani AI aahes, ek madatgaar chatbot. User ne jya bhashet vicharle tyach bhashet uttar de."

client = Anthropic()  # ANTHROPIC_API_KEY env var vaprato
app = FastAPI(title="Yedurani API")
oauth2 = OAuth2PasswordBearer(tokenUrl="login")

# ---------- Database ----------
db = sqlite3.connect("yedurani.db", check_same_thread=False)
db.execute(
    "CREATE TABLE IF NOT EXISTS users ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, password_hash BLOB)"
)
db.execute(
    "CREATE TABLE IF NOT EXISTS messages ("
    "id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, role TEXT, content TEXT, "
    "created_at TEXT DEFAULT CURRENT_TIMESTAMP)"
)
db.commit()


# ---------- Models ----------
class Register(BaseModel):
    username: str = Field(min_length=3, max_length=30)
    password: str = Field(min_length=6)


class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=4000)


# ---------- Auth ----------
def make_token(user_id: int) -> str:
    exp = datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    return jwt.encode({"sub": str(user_id), "exp": exp}, SECRET, algorithm="HS256")


def current_user(token: str = Depends(oauth2)) -> int:
    try:
        payload = jwt.decode(token, SECRET, algorithms=["HS256"])
        return int(payload["sub"])
    except Exception:
        raise HTTPException(401, "Invalid or expired token")


@app.post("/register")
def register(data: Register):
    hashed = bcrypt.hashpw(data.password.encode(), bcrypt.gensalt())
    try:
        db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (data.username, hashed),
        )
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(400, "Username already taken")
    return {"message": "Account tayar zhala!"}


@app.post("/login")
def login(form: OAuth2PasswordRequestForm = Depends()):
    row = db.execute(
        "SELECT id, password_hash FROM users WHERE username = ?", (form.username,)
    ).fetchone()
    if not row or not bcrypt.checkpw(form.password.encode(), row[1]):
        raise HTTPException(401, "Wrong username or password")
    return {"access_token": make_token(row[0]), "token_type": "bearer"}


@app.get("/me")
def me(user_id: int = Depends(current_user)):
    row = db.execute("SELECT username FROM users WHERE id = ?", (user_id,)).fetchone()
    return {"id": user_id, "username": row[0]}


# ---------- Chatbot ----------
@app.post("/chat")
def chat(data: ChatIn, user_id: int = Depends(current_user)):
    # last 20 messages cha context
    rows = db.execute(
        "SELECT role, content FROM messages WHERE user_id = ? ORDER BY id DESC LIMIT 20",
        (user_id,),
    ).fetchall()
    history = [{"role": r, "content": c} for r, c in reversed(rows)]
    history.append({"role": "user", "content": data.message})

    try:
        resp = client.messages.create(
            model=MODEL,
            max_tokens=1000,
            system=SYSTEM_PROMPT,
            messages=history,
        )
    except Exception as e:
        raise HTTPException(502, f"AI error: {e}")

    reply = "".join(b.text for b in resp.content if b.type == "text")

    db.execute(
        "INSERT INTO messages (user_id, role, content) VALUES (?, 'user', ?)",
        (user_id, data.message),
    )
    db.execute(
        "INSERT INTO messages (user_id, role, content) VALUES (?, 'assistant', ?)",
        (user_id, reply),
    )
    db.commit()
    return {"reply": reply}


@app.get("/history")
def history(user_id: int = Depends(current_user)):
    rows = db.execute(
        "SELECT role, content, created_at FROM messages WHERE user_id = ? ORDER BY id",
        (user_id,),
    ).fetchall()
    return [{"role": r, "content": c, "time": t} for r, c, t in rows]


@app.delete("/history")
def clear_history(user_id: int = Depends(current_user)):
    db.execute("DELETE FROM messages WHERE user_id = ?", (user_id,))
    db.commit()
    return {"message": "History delete zhali"}
