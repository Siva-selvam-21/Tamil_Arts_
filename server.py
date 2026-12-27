#!/usr/bin/env python3
"""
Tamil Arts (தமிழ் ஆர்ட்ஸ்) — Dynamic Web Application Server with RBAC
Zero-dependency Python 3 + SQLite3 server providing:
  - Role-Based Access Control (Developer & Owner tiers)
  - PBKDF2-HMAC-SHA256 password hashing & HMAC-signed persistent HttpOnly sessions
  - Portfolio & Media management (Owner + Developer)
  - Site Text CMS management (Owner + Developer)
  - User Role Assignment, Code-Level Config, DB Schema Management & Audit Logs (Developer only)
"""

import argparse
import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("TA_DB_PATH", os.path.join(BASE_DIR, "tamil_arts.db"))
MANIFEST_PATH = os.path.join(BASE_DIR, "artwork_manifest.json")
UPLOADS_DIR = os.path.join(BASE_DIR, "uploads")
SESSION_COOKIE_NAME = "ta_session"
PBKDF2_ITERATIONS = 260_000
MAX_UPLOAD_BYTES = 8 * 1024 * 1024  # 8 MB

# Session signing secret: persisted in .ta_secret if not provided via env
SECRET_FILE = os.path.join(BASE_DIR, ".ta_secret")


def get_session_secret() -> bytes:
    env_sec = os.environ.get("TA_SESSION_SECRET")
    if env_sec:
        return env_sec.encode("utf-8")
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "rb") as f:
            data = f.read().strip()
            if data:
                return data
    new_sec = secrets.token_hex(32).encode("utf-8")
    with open(SECRET_FILE, "wb") as f:
        f.write(new_sec)
    try:
        os.chmod(SECRET_FILE, 0o600)
    except OSError:
        pass
    return new_sec


SESSION_SECRET = get_session_secret()


def utc_now_iso(offset_hours: int = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(hours=offset_hours)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def hash_password(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    if salt_hex is None:
        salt_hex = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt_hex),
        PBKDF2_ITERATIONS,
    )
    return dk.hex(), salt_hex


def verify_password(password: str, expected_hash: str, salt_hex: str) -> bool:
    computed, _ = hash_password(password, salt_hex)
    return hmac.compare_digest(computed, expected_hash)


def sign_token(raw_token: str) -> str:
    sig = hmac.new(SESSION_SECRET, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{raw_token}.{sig}"


def verify_signed_token(cookie_val: str) -> str | None:
    if not cookie_val or "." not in cookie_val:
        return None
    raw_token, sig = cookie_val.rsplit(".", 1)
    expected_sig = hmac.new(SESSION_SECRET, raw_token.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return None
    return raw_token


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


DEFAULT_SITE_CONTENT = [
    ("hero_eyebrow", "Hero Eyebrow", "Hero", "Since 2017 · Srivilliputhur"),
    ("hero_tamil_title", "Hero Tamil Title", "Hero", "தமிழ் ஆர்ட்ஸ்"),
    ("hero_headline", "Hero Headline", "Hero", "Where Tamil pride meets precision craft."),
    ("hero_subtitle", "Hero Description", "Hero", "Custom number plates, granite கல்வெட்டு, glowing LED name boards and windshield lettering — designed and made by hand in our Srivilliputhur studio."),
    ("quote_tamil", "Quote Band (Tamil)", "Quote", "உங்கள் கனவு, எங்கள் கைவண்ணம்"),
    ("quote_english", "Quote Band (English)", "Quote", "Your idea, our handiwork. Every plate, plaque and board is made to order — so it carries your name, your language and your story."),
    ("quote_author", "Quote Attribution", "Quote", "Thamilarasan · Founder & Master Artist"),
    ("lab_title", "Design Lab Teaser Title", "Design Lab", "See your words in gold & neon before we make them"),
    ("lab_subtitle", "Design Lab Teaser Subtitle", "Design Lab", "Type any Tamil or English text and watch it appear on a live preview — then save it and send it to us."),
    ("shop_address", "Studio Address", "Contact", "Srivilliputhur – Rajapalayam Road, Opposite Bommis, Srivilliputhur, Tamil Nadu – 626125"),
    ("shop_hours", "Opening Hours", "Contact", "Monday – Sunday · 9:00 AM – 9:30 PM"),
    ("cta_title", "Final CTA Heading", "Footer CTA", "Ready to make yours?"),
    ("cta_subtitle", "Final CTA Subtitle", "Footer CTA", "Message Thamilarasan directly, or drop by the studio — we'd love to see what you have in mind."),
]

DEFAULT_SYSTEM_CONFIG = [
    ("whatsapp_number", "917305001910", "Owner WhatsApp number (with country code, no +) for direct enquiry dispatch", 0),
    ("default_theme", "light", "Default color theme on first visit ('light' for Solar Bright or 'dark' for Cobalt Night)", 0),
    ("enable_3d_bg", "true", "Enable interactive Three.js 3D workshop background by default", 0),
    ("items_per_page", "12", "Number of portfolio items rendered per gallery page", 0),
    ("session_ttl_hours", "24", "Authenticated session lifetime in hours", 0),
    ("maintenance_mode", "false", "Display maintenance notice banner to public visitors ('true' / 'false')", 0),
    ("app_version", "2.4.0-rbac", "Current deployed application build version", 0),
]

CATEGORY_LABELS = {
    "plates": ("Number Plates", "Custom Number Plates"),
    "stones": ("Stone Inscriptions", "Stone Inscriptions / கல்வெட்டு"),
    "windshield": ("Windshield Quotes", "Windshield Name Boards & Quotes"),
    "led": ("LED Glow Boards", "LED Acrylic & Neon Glow Boards"),
    "wraps": ("Tank Pads & Rim Stripes", "Tank Pads, Rim Stripes & Wraps"),
    "nameplates": ("Brass & Steel Plaques", "Brass, Steel & House Name Plates"),
    "racing": ("Racing & Biker Art", "Racing & Street Biker Graphics"),
    "dragon": ("Night Fury & Dragons", "Night Fury (Toothless) & Dragon Art"),
    "cultural": ("Tamil Culture & Vel", "Tamil Culture, Vel & Devotional"),
    "brands": ("Famous Brand Logos", "Famous Brand & Luxury Logos"),
}


def init_db(force_seed_users: bool = False) -> None:
    os.makedirs(UPLOADS_DIR, exist_ok=True)
    conn = get_db()
    with conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('developer', 'owner')),
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                last_login_at TEXT
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('developer', 'owner')),
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS portfolio_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sku TEXT NOT NULL UNIQUE,
                category TEXT NOT NULL,
                category_name TEXT NOT NULL,
                category_label TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                badge_text TEXT NOT NULL,
                finish TEXT NOT NULL,
                size TEXT NOT NULL,
                media_path TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT 'system'
            );

            CREATE TABLE IF NOT EXISTS site_content (
                key TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                section TEXT NOT NULL,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT 'system'
            );

            CREATE TABLE IF NOT EXISTS system_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                description TEXT NOT NULL,
                is_secret INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT 'system'
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL
            );
            """
        )

        now = utc_now_iso()

        # Seed default Developer & Owner credentials if missing (or forced)
        dev_pass = os.environ.get("TA_DEV_PASS", "Dev@TamilArts2026!")
        owner_pass = os.environ.get("TA_OWNER_PASS", "Owner@TamilArts2026!")

        existing_users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if existing_users == 0 or force_seed_users:
            for uname, dname, role, pwd in [
                ("developer", "Lead Developer (System Admin)", "developer", dev_pass),
                ("owner", "Thamilarasan (Studio Owner)", "owner", owner_pass),
            ]:
                p_hash, salt = hash_password(pwd)
                conn.execute(
                    """
                    INSERT INTO users (username, display_name, role, password_hash, salt, is_active, created_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?)
                    ON CONFLICT(username) DO UPDATE SET
                        display_name=excluded.display_name,
                        role=excluded.role,
                        password_hash=excluded.password_hash,
                        salt=excluded.salt,
                        is_active=1
                    """,
                    (uname, dname, role, p_hash, salt, now),
                )

        # Seed site_content
        for key, label, section, val in DEFAULT_SITE_CONTENT:
            conn.execute(
                """
                INSERT OR IGNORE INTO site_content (key, label, section, value, updated_at, updated_by)
                VALUES (?, ?, ?, ?, ?, 'system')
                """,
                (key, label, section, val, now),
            )

        # Seed system_config
        for key, val, desc, is_sec in DEFAULT_SYSTEM_CONFIG:
            conn.execute(
                """
                INSERT OR IGNORE INTO system_config (key, value, description, is_secret, updated_at, updated_by)
                VALUES (?, ?, ?, ?, ?, 'system')
                """,
                (key, val, desc, is_sec, now),
            )

        # Seed portfolio_items from artwork_manifest.json if empty
        item_count = conn.execute("SELECT COUNT(*) FROM portfolio_items").fetchone()[0]
        if item_count == 0 and os.path.exists(MANIFEST_PATH):
            with open(MANIFEST_PATH, "r", encoding="utf-8") as mf:
                manifest = json.load(mf)
            for idx, entry in enumerate(manifest, start=1):
                cat = entry.get("category", "plates")
                cat_name, cat_label = CATEGORY_LABELS.get(cat, (cat.title(), cat.title()))
                sku = entry.get("sku", f"TA-{idx:04d}")
                media_path = entry.get("filename", f"artwork/{cat}/{sku}.jpg")
                conn.execute(
                    """
                    INSERT OR IGNORE INTO portfolio_items
                    (sku, category, category_name, category_label, title, description, badge_text, finish, size, media_path, updated_at, updated_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'system')
                    """,
                    (
                        sku,
                        cat,
                        entry.get("categoryName", cat_name),
                        entry.get("categoryLabel", cat_label),
                        entry.get("title", sku),
                        entry.get("description", ""),
                        entry.get("badgeText", cat_name.upper()),
                        entry.get("finish", "Custom Vinyl"),
                        entry.get("size", "Custom"),
                        media_path,
                        now,
                    ),
                )
    conn.close()


def log_audit(conn: sqlite3.Connection, user: dict | None, action: str, target: str, details: str = "") -> None:
    uid = user["id"] if user else None
    uname = user["username"] if user else "anonymous"
    role = user["role"] if user else "public"
    conn.execute(
        """
        INSERT INTO audit_logs (user_id, username, role, action, target, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (uid, uname, role, action, target, details[:500], utc_now_iso()),
    )


class TamilArtsHandler(BaseHTTPRequestHandler):
    server_version = "TamilArtsRBAC/2.4"

    def log_message(self, fmt: str, *args) -> None:
        # Concise structured server log
        sys.stderr.write(f"[{datetime.now().strftime('%H:%M:%S')}] {self.address_string()} - {fmt % args}\n")

    def send_json(self, status: int, payload: dict | list, extra_headers: dict | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_json_body(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0 or length > MAX_UPLOAD_BYTES + 2_000_000:
            return None
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def get_current_user(self, conn: sqlite3.Connection) -> dict | None:
        cookie_header = self.headers.get("Cookie", "")
        if not cookie_header:
            return None
        c = cookies.SimpleCookie()
        try:
            c.load(cookie_header)
        except Exception:
            return None
        if SESSION_COOKIE_NAME not in c:
            return None
        raw_token = verify_signed_token(c[SESSION_COOKIE_NAME].value)
        if not raw_token:
            return None
        t_hash = hash_token(raw_token)
        row = conn.execute(
            """
            SELECT s.token_hash, s.expires_at, u.id, u.username, u.display_name, u.role, u.is_active
            FROM sessions s
            JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ?
            """,
            (t_hash,),
        ).fetchone()
        if not row or not row["is_active"]:
            return None
        if row["expires_at"] <= utc_now_iso():
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (t_hash,))
            conn.commit()
            return None
        return {
            "id": row["id"],
            "username": row["username"],
            "display_name": row["display_name"],
            "role": row["role"],
            "token_hash": row["token_hash"],
            "expires_at": row["expires_at"],
        }

    def require_auth(self, conn: sqlite3.Connection, allowed_roles: tuple[str, ...]) -> dict | None:
        user = self.get_current_user(conn)
        if not user:
            self.send_json(401, {"error": "Authentication required. Please sign in."})
            return None
        if user["role"] not in allowed_roles:
            with conn:
                log_audit(conn, user, "RBAC_DENIED", self.path, f"Required {allowed_roles}, had {user['role']}")
            self.send_json(
                403,
                {
                    "error": f"Access denied. '{user['role']}' role does not have permission for this resource.",
                    "required_roles": list(allowed_roles),
                },
            )
            return None
        return user

    # ------------------------- GET ROUTES -------------------------
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path.startswith("/api/"):
            self.handle_api_get(path, parse_qs(parsed.query))
            return

        # Static file serving
        if path == "/" or path == "":
            rel = "index.html"
        else:
            rel = path.lstrip("/")

        safe_path = os.path.normpath(os.path.join(BASE_DIR, rel))
        if not safe_path.startswith(BASE_DIR) or not os.path.isfile(safe_path):
            self.send_error(404, "File not found")
            return

        # Block direct download of sensitive server/DB/secret files
        basename = os.path.basename(safe_path)
        if basename in {"tamil_arts.db", ".ta_secret", "server.py"} or basename.endswith(".db"):
            self.send_error(403, "Forbidden")
            return

        ctype, _ = mimetypes.guess_type(safe_path)
        if not ctype:
            ctype = "application/octet-stream"
        with open(safe_path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def handle_api_get(self, path: str, query: dict) -> None:
        conn = get_db()
        try:
            if path == "/api/bootstrap":
                content_rows = conn.execute("SELECT key, label, section, value FROM site_content ORDER BY section, key").fetchall()
                items = conn.execute(
                    """
                    SELECT id, sku, category, category_name AS categoryName, category_label AS categoryLabel,
                           title, description, badge_text AS badgeText, finish, size, media_path AS filename,
                           updated_at AS updatedAt, updated_by AS updatedBy
                    FROM portfolio_items
                    ORDER BY id ASC
                    """
                ).fetchall()
                cfg_rows = conn.execute("SELECT key, value FROM system_config WHERE is_secret = 0").fetchall()
                user = self.get_current_user(conn)
                self.send_json(
                    200,
                    {
                        "content": {r["key"]: r["value"] for r in content_rows},
                        "content_meta": [dict(r) for r in content_rows],
                        "portfolio": [dict(r) for r in items],
                        "config": {r["key"]: r["value"] for r in cfg_rows},
                        "session": {
                            "authenticated": bool(user),
                            "user": {
                                "id": user["id"],
                                "username": user["username"],
                                "display_name": user["display_name"],
                                "role": user["role"],
                                "expires_at": user["expires_at"],
                            } if user else None,
                        },
                    },
                )
                return

            if path == "/api/auth/me":
                user = self.get_current_user(conn)
                if not user:
                    self.send_json(200, {"authenticated": False, "user": None})
                    return
                self.send_json(
                    200,
                    {
                        "authenticated": True,
                        "user": {
                            "id": user["id"],
                            "username": user["username"],
                            "display_name": user["display_name"],
                            "role": user["role"],
                            "expires_at": user["expires_at"],
                        },
                    },
                )
                return

            if path == "/api/content":
                user = self.require_auth(conn, ("developer", "owner"))
                if not user:
                    return
                rows = conn.execute("SELECT key, label, section, value, updated_at, updated_by FROM site_content ORDER BY section, key").fetchall()
                self.send_json(200, {"items": [dict(r) for r in rows]})
                return

            if path == "/api/portfolio":
                rows = conn.execute(
                    """
                    SELECT id, sku, category, category_name AS categoryName, category_label AS categoryLabel,
                           title, description, badge_text AS badgeText, finish, size, media_path AS filename,
                           updated_at AS updatedAt, updated_by AS updatedBy
                    FROM portfolio_items ORDER BY id ASC
                    """
                ).fetchall()
                self.send_json(200, {"items": [dict(r) for r in rows]})
                return

            # ---------- DEVELOPER-ONLY ADMIN ROUTES ----------
            if path == "/api/admin/users":
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                rows = conn.execute(
                    "SELECT id, username, display_name, role, is_active, created_at, last_login_at FROM users ORDER BY id ASC"
                ).fetchall()
                self.send_json(200, {"users": [dict(r) for r in rows]})
                return

            if path == "/api/admin/sessions":
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                rows = conn.execute(
                    """
                    SELECT substr(s.token_hash, 1, 12) AS session_prefix, u.username, u.role,
                           s.created_at, s.expires_at, s.ip_address
                    FROM sessions s JOIN users u ON u.id = s.user_id
                    ORDER BY s.created_at DESC
                    """
                ).fetchall()
                self.send_json(200, {"sessions": [dict(r) for r in rows]})
                return

            if path == "/api/admin/config":
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                rows = conn.execute("SELECT key, value, description, is_secret, updated_at, updated_by FROM system_config ORDER BY key ASC").fetchall()
                self.send_json(200, {"config": [dict(r) for r in rows]})
                return

            if path == "/api/admin/db/schema":
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                tables = conn.execute(
                    "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
                schema_info = []
                for t in tables:
                    tname = t["name"]
                    cols = [dict(c) for c in conn.execute(f"PRAGMA table_info({tname})").fetchall()]
                    cnt = conn.execute(f"SELECT COUNT(*) FROM {tname}").fetchone()[0]
                    schema_info.append({"table": tname, "row_count": cnt, "columns": cols, "ddl": t["sql"]})
                self.send_json(200, {"db_path": os.path.basename(DB_PATH), "tables": schema_info})
                return

            if path == "/api/admin/audit":
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                rows = conn.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100").fetchall()
                self.send_json(200, {"logs": [dict(r) for r in rows]})
                return

            self.send_json(404, {"error": "API endpoint not found"})
        finally:
            conn.close()

    # ------------------------- POST ROUTES -------------------------
    def do_POST(self) -> None:
        path = urlparse(self.path).path
        conn = get_db()
        try:
            if path == "/api/auth/login":
                body = self.read_json_body()
                if not body:
                    self.send_json(400, {"error": "Invalid JSON body"})
                    return
                username = str(body.get("username", "")).strip()
                password = str(body.get("password", ""))
                if not username or not password:
                    self.send_json(400, {"error": "Username and password are required."})
                    return

                row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
                if not row or not row["is_active"] or not verify_password(password, row["password_hash"], row["salt"]):
                    with conn:
                        log_audit(conn, None, "LOGIN_FAILED", username, "Invalid credentials or inactive user")
                    self.send_json(401, {"error": "Invalid username or password."})
                    return

                ttl_row = conn.execute("SELECT value FROM system_config WHERE key = 'session_ttl_hours'").fetchone()
                try:
                    ttl_hours = max(1, min(720, int(ttl_row["value"]))) if ttl_row else 24
                except ValueError:
                    ttl_hours = 24

                raw_token = secrets.token_urlsafe(32)
                t_hash = hash_token(raw_token)
                now = utc_now_iso()
                expires = utc_now_iso(ttl_hours)
                with conn:
                    conn.execute(
                        """
                        INSERT INTO sessions (token_hash, user_id, role, created_at, expires_at, ip_address, user_agent)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (t_hash, row["id"], row["role"], now, expires, self.client_address[0], self.headers.get("User-Agent", "")[:200]),
                    )
                    conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, row["id"]))
                    user_obj = {"id": row["id"], "username": row["username"], "display_name": row["display_name"], "role": row["role"]}
                    log_audit(conn, user_obj, "LOGIN_SUCCESS", row["username"], f"Role={row['role']}")

                signed = sign_token(raw_token)
                cookie_str = f"{SESSION_COOKIE_NAME}={signed}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl_hours * 3600}"
                self.send_json(
                    200,
                    {
                        "authenticated": True,
                        "user": {
                            "id": row["id"],
                            "username": row["username"],
                            "display_name": row["display_name"],
                            "role": row["role"],
                            "expires_at": expires,
                        },
                    },
                    extra_headers={"Set-Cookie": cookie_str},
                )
                return

            if path == "/api/auth/logout":
                user = self.get_current_user(conn)
                if user:
                    with conn:
                        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (user["token_hash"],))
                        log_audit(conn, user, "LOGOUT", user["username"], "Session terminated")
                cookie_str = f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
                self.send_json(200, {"authenticated": False}, extra_headers={"Set-Cookie": cookie_str})
                return

            if path == "/api/media/upload":
                user = self.require_auth(conn, ("developer", "owner"))
                if not user:
                    return
                body = self.read_json_body()
                if not body:
                    self.send_json(400, {"error": "Invalid JSON body"})
                    return
                filename = os.path.basename(str(body.get("filename", "upload.jpg")))
                data_uri = str(body.get("dataUri", ""))
                m = re.match(r"^data:image/(jpeg|jpg|png|webp);base64,(.+)$", data_uri, flags=re.IGNORECASE | re.DOTALL)
                if not m:
                    self.send_json(400, {"error": "Only base64 JPEG, PNG, or WEBP images are allowed."})
                    return
                ext = m.group(1).lower()
                if ext == "jpeg":
                    ext = "jpg"
                try:
                    raw_bytes = base64.b64decode(m.group(2), validate=True)
                except Exception:
                    self.send_json(400, {"error": "Corrupt base64 image payload."})
                    return
                if len(raw_bytes) > MAX_UPLOAD_BYTES:
                    self.send_json(413, {"error": "Image exceeds 8 MB limit."})
                    return

                stem = re.sub(r"[^A-Za-z0-9_-]", "_", os.path.splitext(filename)[0])[:40] or "media"
                out_name = f"{stem}_{secrets.token_hex(4)}.{ext}"
                out_path = os.path.join(UPLOADS_DIR, out_name)
                with open(out_path, "wb") as imgf:
                    imgf.write(raw_bytes)

                rel_path = f"uploads/{out_name}"
                with conn:
                    log_audit(conn, user, "MEDIA_UPLOAD", rel_path, f"Size={len(raw_bytes)} bytes")
                self.send_json(201, {"media_path": rel_path, "bytes": len(raw_bytes)})
                return

            if path == "/api/portfolio":
                user = self.require_auth(conn, ("developer", "owner"))
                if not user:
                    return
                body = self.read_json_body()
                if not body:
                    self.send_json(400, {"error": "Invalid JSON body"})
                    return
                cat = str(body.get("category", "plates")).strip()
                if cat not in CATEGORY_LABELS:
                    self.send_json(400, {"error": "Invalid category"})
                    return
                cat_name, cat_label = CATEGORY_LABELS[cat]
                title = str(body.get("title", "")).strip()
                if not title:
                    self.send_json(400, {"error": "Title is required"})
                    return
                sku = str(body.get("sku", "")).strip().upper()
                if not sku:
                    max_id = conn.execute("SELECT COALESCE(MAX(id), 0) + 1 FROM portfolio_items").fetchone()[0]
                    sku = f"TA-{max_id:04d}"
                now = utc_now_iso()
                try:
                    with conn:
                        cur = conn.execute(
                            """
                            INSERT INTO portfolio_items
                            (sku, category, category_name, category_label, title, description, badge_text, finish, size, media_path, updated_at, updated_by)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                sku,
                                cat,
                                cat_name,
                                cat_label,
                                title,
                                str(body.get("description", "")).strip(),
                                cat_name.upper(),
                                str(body.get("finish", "Custom Finish")).strip(),
                                str(body.get("size", "Custom")).strip(),
                                str(body.get("filename", f"artwork/{cat}/TA-0001.jpg")).strip(),
                                now,
                                user["username"],
                            ),
                        )
                        new_id = cur.lastrowid
                        log_audit(conn, user, "PORTFOLIO_CREATE", sku, title)
                except sqlite3.IntegrityError as e:
                    self.send_json(409, {"error": f"SKU already exists or constraint failed: {e}"})
                    return
                self.send_json(201, {"id": new_id, "sku": sku})
                return

            # ---------- DEVELOPER-ONLY POST ROUTES ----------
            if path == "/api/admin/users":
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                body = self.read_json_body()
                if not body:
                    self.send_json(400, {"error": "Invalid JSON body"})
                    return
                uname = re.sub(r"[^a-zA-Z0-9_.-]", "", str(body.get("username", "")).strip())
                dname = str(body.get("display_name", "")).strip() or uname
                role = str(body.get("role", "owner")).strip()
                pwd = str(body.get("password", ""))
                if not uname or len(pwd) < 8 or role not in ("developer", "owner"):
                    self.send_json(400, {"error": "Valid username, role ('developer'|'owner'), and password (min 8 chars) are required."})
                    return
                p_hash, salt = hash_password(pwd)
                try:
                    with conn:
                        cur = conn.execute(
                            """
                            INSERT INTO users (username, display_name, role, password_hash, salt, is_active, created_at)
                            VALUES (?, ?, ?, ?, ?, 1, ?)
                            """,
                            (uname, dname, role, p_hash, salt, utc_now_iso()),
                        )
                        log_audit(conn, user, "USER_CREATE", uname, f"Assigned role={role}")
                    self.send_json(201, {"id": cur.lastrowid, "username": uname, "role": role})
                except sqlite3.IntegrityError:
                    self.send_json(409, {"error": "Username already exists."})
                return

            if path == "/api/admin/db/query":
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                body = self.read_json_body()
                if not body or not str(body.get("sql", "")).strip():
                    self.send_json(400, {"error": "SQL statement is required."})
                    return
                sql_text = str(body["sql"]).strip()
                try:
                    with conn:
                        cur = conn.execute(sql_text)
                        if cur.description:
                            cols = [d[0] for d in cur.description]
                            rows = [dict(zip(cols, r)) for r in cur.fetchmany(200)]
                            log_audit(conn, user, "DB_QUERY_SELECT", "sqlite", sql_text[:180])
                            self.send_json(200, {"columns": cols, "rows": rows, "rowcount": len(rows)})
                        else:
                            log_audit(conn, user, "DB_SCHEMA_OR_WRITE", "sqlite", sql_text[:180])
                            self.send_json(200, {"columns": [], "rows": [], "rowcount": cur.rowcount, "message": "Statement executed successfully."})
                except sqlite3.Error as e:
                    self.send_json(400, {"error": f"SQLite error: {e}"})
                return

            self.send_json(404, {"error": "API endpoint not found"})
        finally:
            conn.close()

    # ------------------------- PUT ROUTES -------------------------
    def do_PUT(self) -> None:
        path = urlparse(self.path).path
        conn = get_db()
        try:
            if path == "/api/content":
                user = self.require_auth(conn, ("developer", "owner"))
                if not user:
                    return
                body = self.read_json_body()
                if not body or not isinstance(body.get("updates"), dict):
                    self.send_json(400, {"error": "Expected {'updates': {key: value}}"})
                    return
                now = utc_now_iso()
                updated_keys = []
                with conn:
                    for k, v in body["updates"].items():
                        res = conn.execute(
                            "UPDATE site_content SET value = ?, updated_at = ?, updated_by = ? WHERE key = ?",
                            (str(v), now, user["username"], str(k)),
                        )
                        if res.rowcount > 0:
                            updated_keys.append(k)
                    log_audit(conn, user, "CONTENT_UPDATE", ",".join(updated_keys), f"{len(updated_keys)} keys updated")
                self.send_json(200, {"updated": updated_keys})
                return

            m_port = re.match(r"^/api/portfolio/(\d+)$", path)
            if m_port:
                user = self.require_auth(conn, ("developer", "owner"))
                if not user:
                    return
                item_id = int(m_port.group(1))
                body = self.read_json_body()
                if not body:
                    self.send_json(400, {"error": "Invalid JSON body"})
                    return
                cat = str(body.get("category", "")).strip()
                cat_name, cat_label = CATEGORY_LABELS.get(cat, (None, None))
                now = utc_now_iso()
                with conn:
                    existing = conn.execute("SELECT * FROM portfolio_items WHERE id = ?", (item_id,)).fetchone()
                    if not existing:
                        self.send_json(404, {"error": "Portfolio item not found"})
                        return
                    new_cat = cat if cat_name else existing["category"]
                    new_cname = cat_name or existing["category_name"]
                    new_clabel = cat_label or existing["category_label"]
                    conn.execute(
                        """
                        UPDATE portfolio_items
                        SET category = ?, category_name = ?, category_label = ?, badge_text = ?,
                            title = ?, description = ?, finish = ?, size = ?, media_path = ?,
                            updated_at = ?, updated_by = ?
                        WHERE id = ?
                        """,
                        (
                            new_cat,
                            new_cname,
                            new_clabel,
                            new_cname.upper(),
                            str(body.get("title", existing["title"])).strip(),
                            str(body.get("description", existing["description"])).strip(),
                            str(body.get("finish", existing["finish"])).strip(),
                            str(body.get("size", existing["size"])).strip(),
                            str(body.get("filename", existing["media_path"])).strip(),
                            now,
                            user["username"],
                            item_id,
                        ),
                    )
                    log_audit(conn, user, "PORTFOLIO_UPDATE", existing["sku"], str(body.get("title", existing["title"]))[:120])
                self.send_json(200, {"id": item_id, "sku": existing["sku"], "status": "updated"})
                return

            # ---------- DEVELOPER-ONLY PUT ROUTES ----------
            m_user = re.match(r"^/api/admin/users/(\d+)$", path)
            if m_user:
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                target_id = int(m_user.group(1))
                body = self.read_json_body()
                if not body:
                    self.send_json(400, {"error": "Invalid JSON body"})
                    return
                target = conn.execute("SELECT * FROM users WHERE id = ?", (target_id,)).fetchone()
                if not target:
                    self.send_json(404, {"error": "User not found"})
                    return
                new_role = str(body.get("role", target["role"])).strip()
                if new_role not in ("developer", "owner"):
                    self.send_json(400, {"error": "Role must be 'developer' or 'owner'"})
                    return
                new_active = 1 if body.get("is_active", target["is_active"]) else 0
                new_dname = str(body.get("display_name", target["display_name"])).strip() or target["display_name"]
                if target["id"] == user["id"] and (new_role != "developer" or not new_active):
                    self.send_json(400, {"error": "You cannot demote or deactivate your own active Developer account."})
                    return

                with conn:
                    conn.execute(
                        "UPDATE users SET display_name = ?, role = ?, is_active = ? WHERE id = ?",
                        (new_dname, new_role, new_active, target_id),
                    )
                    new_pwd = str(body.get("new_password", "")).strip()
                    if new_pwd:
                        if len(new_pwd) < 8:
                            self.send_json(400, {"error": "New password must be at least 8 characters."})
                            return
                        p_hash, salt = hash_password(new_pwd)
                        conn.execute("UPDATE users SET password_hash = ?, salt = ? WHERE id = ?", (p_hash, salt, target_id))
                    if not new_active:
                        conn.execute("DELETE FROM sessions WHERE user_id = ?", (target_id,))
                    else:
                        conn.execute("UPDATE sessions SET role = ? WHERE user_id = ?", (new_role, target_id))
                    log_audit(conn, user, "USER_ROLE_UPDATE", target["username"], f"role={new_role}, active={new_active}")
                self.send_json(200, {"status": "updated"})
                return

            if path == "/api/admin/config":
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                body = self.read_json_body()
                if not body or not isinstance(body.get("updates"), dict):
                    self.send_json(400, {"error": "Expected {'updates': {key: value}}"})
                    return
                now = utc_now_iso()
                with conn:
                    for k, v in body["updates"].items():
                        conn.execute(
                            "UPDATE system_config SET value = ?, updated_at = ?, updated_by = ? WHERE key = ?",
                            (str(v).strip(), now, user["username"], str(k)),
                        )
                    log_audit(conn, user, "CONFIG_UPDATE", ",".join(body["updates"].keys()), json.dumps(body["updates"])[:250])
                self.send_json(200, {"status": "updated"})
                return

            self.send_json(404, {"error": "API endpoint not found"})
        finally:
            conn.close()

    # ------------------------- DELETE ROUTES -------------------------
    def do_DELETE(self) -> None:
        path = urlparse(self.path).path
        conn = get_db()
        try:
            m_port = re.match(r"^/api/portfolio/(\d+)$", path)
            if m_port:
                user = self.require_auth(conn, ("developer", "owner"))
                if not user:
                    return
                item_id = int(m_port.group(1))
                with conn:
                    row = conn.execute("SELECT sku FROM portfolio_items WHERE id = ?", (item_id,)).fetchone()
                    if not row:
                        self.send_json(404, {"error": "Item not found"})
                        return
                    conn.execute("DELETE FROM portfolio_items WHERE id = ?", (item_id,))
                    log_audit(conn, user, "PORTFOLIO_DELETE", row["sku"], f"Deleted ID={item_id}")
                self.send_json(200, {"status": "deleted"})
                return

            m_sess = re.match(r"^/api/admin/sessions/([a-f0-9]+)$", path)
            if m_sess:
                user = self.require_auth(conn, ("developer",))
                if not user:
                    return
                prefix = m_sess.group(1)
                with conn:
                    conn.execute("DELETE FROM sessions WHERE token_hash LIKE ?", (prefix + "%",))
                    log_audit(conn, user, "SESSION_REVOKE", prefix, "Revoked session")
                self.send_json(200, {"status": "revoked"})
                return

            self.send_json(404, {"error": "API endpoint not found"})
        finally:
            conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Tamil Arts Dynamic RBAC Web Server")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")), help="Port to listen on (default: 8000)")
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"), help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--init-db", action="store_true", help="Initialize/reset default RBAC roles and exit")
    args = parser.parse_args()

    init_db(force_seed_users=args.init_db)
    if args.init_db:
        print(f"Database initialized at {DB_PATH} with Developer and Owner roles.")
        return

    httpd = ThreadingHTTPServer((args.host, args.port), TamilArtsHandler)
    print(f"Tamil Arts RBAC Server running at http://localhost:{args.port}")
    print("Roles initialized: 'developer' (Full Admin) & 'owner' (Content Manager)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server...")
        httpd.server_close()


if __name__ == "__main__":
    main()
