import os, hmac, hashlib
from datetime import datetime
import psycopg2
import psycopg2.extras
from flask import Flask, request, jsonify

app = Flask(__name__)

# Render will provide DATABASE_URL automatically for Postgres
DATABASE_URL = os.environ.get("DATABASE_URL", "")
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN", "")  # you set this

def db_conn():
    if not DATABASE_URL:
        raise RuntimeError("DATABASE_URL is not set")
    return psycopg2.connect(DATABASE_URL, sslmode="require")

def init_db():
    conn = db_conn()
    cur = conn.cursor()
    cur.execute("""
    CREATE TABLE IF NOT EXISTS schools(
        school_id TEXT PRIMARY KEY,
        school_name TEXT NOT NULL,
        secret_key TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    """)
    cur.execute("""
    CREATE TABLE IF NOT EXISTS certificates(
        cert_id TEXT PRIMARY KEY,
        school_id TEXT NOT NULL REFERENCES schools(school_id),
        school_name TEXT NOT NULL,
        name TEXT NOT NULL,
        station TEXT,
        date TEXT NOT NULL,
        purpose TEXT NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        signature TEXT NOT NULL
    );
    """)
    conn.commit()
    cur.close()
    conn.close()

def hmac_signature(secret_key: str, payload: str) -> str:
    return hmac.new(secret_key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()

def build_payload(cert: dict) -> str:
    # Must match exactly what your generator app signs
    return "|".join([
        cert.get("cert_id","").strip(),
        cert.get("school_id","").strip(),
        cert.get("school_name","").strip(),
        cert.get("name","").strip(),
        cert.get("station","").strip(),
        cert.get("date","").strip(),
        cert.get("purpose","").strip(),
    ])

@app.get("/")
def home():
    return "Central Verifier is running."

@app.get("/verify/<cert_id>")
def verify(cert_id):
    conn = db_conn()
    cur = conn.cursor(cursor_factory=psycopg2.extras.DictCursor)
    cur.execute("SELECT * FROM certificates WHERE cert_id=%s", (cert_id,))
    row = cur.fetchone()
    cur.close()
    conn.close()

    if not row:
        return f"""
        <h2 style="color:#b00020;">❌ NOT FOUND</h2>
        <p>Certificate ID: <b>{cert_id}</b></p>
        """, 404

    return f"""
    <h2 style="color:#116611;">✅ VALID CERTIFICATE</h2>
    <p><b>Certificate ID:</b> {row['cert_id']}</p>
    <p><b>School:</b> {row['school_name']}</p>
    <p><b>Name:</b> {row['name']}</p>
    <p><b>Station:</b> {row['station']}</p>
    <p><b>Date:</b> {row['date']}</p>
    <p><b>Purpose:</b> {row['purpose']}</p>
    <p><b>Registered at:</b> {row['created_at']}</p>
    """

@app.post("/api/register")
def register():
    cert = request.get_json(force=True)

    required = ["cert_id","school_id","school_name","name","date","purpose","signature"]
    for k in required:
        if not cert.get(k):
            return jsonify({"ok": False, "error": f"Missing field: {k}"}), 400

    conn = db_conn()
    cur = conn.cursor(cursor_factory=psycopg2.extras.DictCursor)

    # find school secret
    cur.execute("SELECT secret_key, school_name FROM schools WHERE school_id=%s", (cert["school_id"],))
    school = cur.fetchone()
    if not school:
        cur.close(); conn.close()
        return jsonify({"ok": False, "error": "Unknown school_id"}), 403

    payload = build_payload(cert)
    expected = hmac_signature(school["secret_key"], payload)

    if not hmac.compare_digest(expected, cert["signature"]):
        cur.close(); conn.close()
        return jsonify({"ok": False, "error": "Invalid signature"}), 403

    # enforce official school name from DB (prevents spoofing name)
    cert["school_name"] = school["school_name"]

    try:
        cur.execute("""
        INSERT INTO certificates(cert_id, school_id, school_name, name, station, date, purpose, signature)
        VALUES(%s,%s,%s,%s,%s,%s,%s,%s)
        """, (
            cert["cert_id"],
            cert["school_id"],
            cert["school_name"],
            cert["name"],
            cert.get("station",""),
            cert["date"],
            cert["purpose"],
            cert["signature"]
        ))
        conn.commit()
    except psycopg2.errors.UniqueViolation:
        conn.rollback()
        cur.close(); conn.close()
        return jsonify({"ok": False, "error": "cert_id already exists"}), 409

    cur.close()
    conn.close()

    return jsonify({"ok": True, "verify_url": f"/verify/{cert['cert_id']}"}), 200

@app.post("/api/add_school")
def add_school():
    token = request.headers.get("X-ADMIN-TOKEN", "")
    if not ADMIN_TOKEN or token != ADMIN_TOKEN:
        return jsonify({"ok": False, "error": "Unauthorized"}), 401

    data = request.get_json(force=True)
    school_id = (data.get("school_id") or "").strip()
    school_name = (data.get("school_name") or "").strip()
    secret_key = (data.get("secret_key") or "").strip()

    if not school_id or not school_name or not secret_key:
        return jsonify({"ok": False, "error": "school_id, school_name, secret_key required"}), 400

    conn = db_conn()
    cur = conn.cursor()
    try:
        cur.execute("""
        INSERT INTO schools(school_id, school_name, secret_key)
        VALUES(%s,%s,%s)
        """, (school_id, school_name, secret_key))
        conn.commit()
    except psycopg2.errors.UniqueViolation:
        conn.rollback()
        cur.close(); conn.close()
        return jsonify({"ok": False, "error": "school_id already exists"}), 409

    cur.close()
    conn.close()
    return jsonify({"ok": True}), 200

# Run init_db once at startup (Render will restart sometimes)
@app.before_first_request
def _startup():
    init_db()
