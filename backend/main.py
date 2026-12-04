from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from hashlib import pbkdf2_hmac
from pathlib import Path
import hmac, os, secrets, sqlite3

import joblib
from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field


BASE_DIR = Path(__file__).parent

email_artifact = joblib.load(BASE_DIR / "models" / "spamshield_model.joblib")
model = email_artifact["model"]
vectorizer = email_artifact["vectorizer"]
label_mapping = email_artifact["label_mapping"]

url_model = joblib.load(BASE_DIR / "models" / "FinalUrlDataset.joblib")
url_label_mapping = {0: "Legitimate", 1: "Phishing"}

DATABASE_PATH = BASE_DIR / "spamshield.db"

app = FastAPI(title="SpamShield Email Detection API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


# =========================
# REQUEST MODELS
# =========================

class EmailRequest(BaseModel):
    email: str = Field(min_length=1, max_length=100000)


class URLRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class RegisterRequest(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    email: str
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class FeedbackRequest(BaseModel):
    feedback: str


# =========================
# DATABASE
# =========================

def db():
    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    return connection


@app.on_event("startup")
def startup():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY,
            user_id INTEGER NOT NULL,
            scan_type TEXT NOT NULL DEFAULT 'email',
            content_preview TEXT NOT NULL,
            prediction TEXT NOT NULL,
            legitimate_probability REAL NOT NULL,
            phishing_probability REAL NOT NULL,
            risk_level TEXT NOT NULL,
            reasons TEXT NOT NULL,
            feedback TEXT,
            created_at TEXT NOT NULL
        );
        """)
        columns = {row[1] for row in c.execute("PRAGMA table_info(scans)")}
        if "scan_type" not in columns:
            c.execute("ALTER TABLE scans ADD COLUMN scan_type TEXT NOT NULL DEFAULT 'email'")


# =========================
# AUTHENTICATION HELPERS
# =========================

def hash_password(password, salt):
    return pbkdf2_hmac(
        "sha256",
        password.encode(),
        bytes.fromhex(salt),
        310000
    ).hex()


def now():
    return datetime.now(timezone.utc).isoformat()


def current_user(request: Request):
    token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()

    if not token:
        return None

    with db() as c:
        row = c.execute(
            """
            SELECT users.id, users.name, users.email
            FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.token = ?
            """,
            (token,)
        ).fetchone()

    return dict(row) if row else None


def require_user(user=Depends(current_user)):
    if not user:
        raise HTTPException(401, "Please log in to use this feature.")

    return user


# =========================
# EMAIL ANALYSIS
# =========================

def reasons_for(email, probability):
    content = email.lower()

    checks = [
        (
            "urgent language",
            ["urgent", "immediately", "act now", "expires"]
        ),
        (
            "credential or account request",
            ["password", "login", "verify your account", "sign in"]
        ),
        (
            "financial request",
            ["payment", "invoice", "bank", "gift card", "bitcoin"]
        ),
        (
            "suspicious link",
            ["http://", "https://", "bit.ly", "tinyurl"]
        )
    ]

    reasons = [
        f"Contains {label}"
        for label, words in checks
        if any(word in content for word in words)
    ]

    if probability >= 75:
        reasons.insert(
            0,
            "The AI model found a strong phishing pattern"
        )
    elif probability >= 40:
        reasons.insert(
            0,
            "The AI model found mixed or unusual signals"
        )

    return reasons[:4] or [
        "No common phishing signals were detected in the submitted content"
    ]


def analyze(email, user_id=None):
    features = vectorizer.transform([email])
    probabilities = model.predict_proba(features)[0]

    prediction = label_mapping[int(model.predict(features)[0])]

    legitimate = round(float(probabilities[0]) * 100, 2)
    phishing = round(float(probabilities[1]) * 100, 2)

    risk = (
        "High" if phishing >= 75
        else "Medium" if phishing >= 40
        else "Low"
    )

    result = {
        "prediction": prediction,
        "legitimate_probability": legitimate,
        "phishing_probability": phishing,
        "risk_level": risk,
        "reasons": reasons_for(email, phishing)
    }

    if user_id:
        with db() as c:
            cursor = c.execute(
                """
                INSERT INTO scans (
                    user_id,
                    content_preview,
                    prediction,
                    legitimate_probability,
                    phishing_probability,
                    risk_level,
                    reasons,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    email.replace("\n", " ")[:180],
                    prediction,
                    legitimate,
                    phishing,
                    risk,
                    "|".join(result["reasons"]),
                    now()
                )
            )

            result["scan_id"] = cursor.lastrowid

    return result


# =========================
# HOME
# =========================

@app.get("/")
def home():
    return {"message": "SpamShield API is running"}


# =========================
# REGISTER
# =========================

@app.post("/auth/register")
def register(data: RegisterRequest):
    email = data.email.strip().lower()
    salt = os.urandom(16).hex()

    try:
        with db() as c:
            cursor = c.execute(
                """
                INSERT INTO users (
                    name,
                    email,
                    password_hash,
                    salt,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    data.name.strip(),
                    email,
                    hash_password(data.password, salt),
                    salt,
                    now()
                )
            )

            token = secrets.token_urlsafe(32)

            c.execute(
                """
                INSERT INTO sessions (token, user_id, created_at)
                VALUES (?, ?, ?)
                """,
                (token, cursor.lastrowid, now())
            )

    except sqlite3.IntegrityError:
        raise HTTPException(
            409,
            "An account with this email already exists."
        )

    return {
        "token": token,
        "user": {
            "id": cursor.lastrowid,
            "name": data.name.strip(),
            "email": email
        }
    }


# =========================
# LOGIN
# =========================

@app.post("/auth/login")
def login(data: LoginRequest):
    with db() as c:
        user = c.execute(
            "SELECT * FROM users WHERE email = ?",
            (data.email.strip().lower(),)
        ).fetchone()

        if not user:
            raise HTTPException(401, "This email is not registered. Please register first.")

        if not hmac.compare_digest(
            hash_password(data.password, user["salt"]),
            user["password_hash"]
        ):
            raise HTTPException(401, "Wrong password. Please try again.")

        token = secrets.token_urlsafe(32)

        c.execute(
            """
            INSERT INTO sessions (token, user_id, created_at)
            VALUES (?, ?, ?)
            """,
            (token, user["id"], now())
        )

    return {
        "token": token,
        "user": {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"]
        }
    }


# =========================
# LOGOUT
# =========================

@app.post("/auth/logout")
def logout(request: Request):
    token = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()

    with db() as c:
        c.execute(
            "DELETE FROM sessions WHERE token = ?",
            (token,)
        )

    return {"ok": True}


# =========================
# CURRENT USER
# =========================

@app.get("/auth/me")
def me(user=Depends(require_user)):
    return user


# =========================
# EMAIL PREDICTION
# =========================


@app.post("/predict-url")
def predict_url(data: URLRequest, user=Depends(current_user)):
    url = data.url.strip()

    if not url:
        raise HTTPException(400, "Please provide a URL.")

    predicted_class = int(url_model.predict([url])[0])
    probabilities = url_model.predict_proba([url])[0]

    class_probs = {
        int(cls): float(prob) for cls, prob in zip(url_model.classes_, probabilities)
    }

    legitimate = round(class_probs[0] * 100, 2)
    phishing = round(class_probs[1] * 100, 2)

    prediction = url_label_mapping[predicted_class]

    risk_level = "High" if phishing >= 75 else "Medium" if phishing >= 40 else "Low"

    scan_id = None
    if user:
        with db() as c:
            cursor = c.execute(
                """
                INSERT INTO scans (
                    user_id, scan_type, content_preview, prediction,
                    legitimate_probability, phishing_probability,
                    risk_level, reasons, created_at
                ) VALUES (?, 'url', ?, ?, ?, ?, ?, '', ?)
                """,
                (
                    user["id"], url[:180], prediction, legitimate,
                    phishing, risk_level, now()
                )
            )
            scan_id = cursor.lastrowid

    return {
        "scan_id": scan_id,
        "prediction": prediction,
        "legitimate_probability": legitimate,
        "phishing_probability": phishing,
        "risk_level": risk_level,
    }


@app.post("/predict")
def predict(data: EmailRequest, user=Depends(current_user)):
    return analyze(data.email, user["id"] if user else None)

# =========================
# SCAN HISTORY
# =========================

@app.get("/scans")
def scans(user=Depends(require_user)):
    with db() as c:
        rows = c.execute(
            """
            SELECT *
            FROM scans
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 30
            """,
            (user["id"],)
        ).fetchall()

    return [
        {
            **dict(row),
            "reasons": row["reasons"].split("|")
        }
        for row in rows
    ]


# =========================
# FEEDBACK
# =========================

@app.post("/scans/{scan_id}/feedback")
def feedback(
    scan_id: int,
    data: FeedbackRequest,
    user=Depends(require_user)
):
    if data.feedback not in {"correct", "incorrect"}:
        raise HTTPException(
            400,
            "Feedback must be correct or incorrect."
        )

    with db() as c:
        changed = c.execute(
            """
            UPDATE scans
            SET feedback = ?
            WHERE id = ? AND user_id = ?
            """,
            (data.feedback, scan_id, user["id"])
        ).rowcount

    if not changed:
        raise HTTPException(404, "Scan not found.")

    return {"ok": True}


# =========================
# EML FILE PREDICTION
# =========================

@app.post("/predict-eml")
async def predict_eml(
    file: UploadFile = File(...),
    user=Depends(current_user)
):
    if not file.filename or not file.filename.lower().endswith(".eml"):
        raise HTTPException(400, "Please upload an .eml file.")

    raw = await file.read()

    if len(raw) > 1024 * 1024:
        raise HTTPException(400, "File size must be less than 1 MB.")

    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)

        subject = message.get("subject", "")
        sender = message.get("from", "")

        if message.is_multipart():
            body = "\n".join(
                part.get_content()
                for part in message.walk()
                if part.get_content_type() == "text/plain"
                and part.get_content_disposition() != "attachment"
            )
        else:
            body = message.get_content()

        email_content = (
            f"Subject: {subject}\n"
            f"From: {sender}\n\n"
            f"{body}"
        )

        return {
            **analyze(
                email_content,
                user["id"] if user else None
            ),
            "subject": subject,
            "sender": sender
        }

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(
            400,
            "Unable to read this email file."
        )
