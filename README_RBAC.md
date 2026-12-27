# Tamil Arts (தமிழ் ஆர்ட்ஸ்) — Dynamic Web Application & RBAC Guide

This application extends the Tamil Arts portfolio and studio platform with a zero-dependency **Python 3 + SQLite3** backend (`server.py`) providing **Role-Based Access Control (RBAC)**, persistent server-side sessions, live media uploads, a site text CMS, code-level configuration, and database schema management.

---

## 1. Role Specifications & Permissions

| Capability | Owner (`owner`) | Developer (`developer`) |
| --- | :---: | :---: |
| View public site, gallery, Design Lab & WhatsApp enquiry | Yes | Yes |
| Update, add, or delete portfolio items | Yes | Yes |
| Upload & replace portfolio media (JPG, PNG, WEBP) | Yes | Yes |
| Edit website text & studio details (Site Text CMS) | Yes | Yes |
| Create staff accounts & assign/change roles (`developer` / `owner`) | **No (403)** | Yes |
| View & revoke active server sessions | **No (403)** | Yes |
| Edit code-level system configuration (`whatsapp_number`, `items_per_page`, `session_ttl_hours`, `maintenance_mode`, etc.) | **No (403)** | Yes |
| Inspect SQLite schema, run SQL migrations/queries & view RBAC audit logs | **No (403)** | Yes |

The Admin Dashboard (`#page-admin`) automatically adapts its UI based on the authenticated user's role, and every `/api/admin/*` route is strictly enforced server-side (returning `403 Forbidden` and recording an `RBAC_DENIED` audit entry if an Owner attempts to access Developer endpoints).

---

## 2. Deployment & Initialization

### Prerequisites
- **Python 3.10+** (uses only standard library modules: `sqlite3`, `http.server`, `hashlib`, `hmac`, `secrets`). No `pip install` or `npm install` required.

### Step 1: Initialize the Database & Roles
To initialize `tamil_arts.db` with custom production passwords before starting the server:

```bash
export TA_DEV_PASS="YourStrongDevPassword!"
export TA_OWNER_PASS="YourStrongOwnerPassword!"
export TA_SESSION_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

python3 server.py --init-db
```

If you run `python3 server.py` directly without setting environment variables, the database auto-initializes on first launch with the default credentials below (change them immediately after signing in via **Users & Roles**).

### Default Initial Credentials
- **Developer Role** (`developer`):
  - Username: `developer`
  - Default Password: `Dev@TamilArts2026!` (or `$TA_DEV_PASS`)
- **Owner Role** (`owner`):
  - Username: `owner`
  - Default Password: `Owner@TamilArts2026!` (or `$TA_OWNER_PASS`)

### Step 2: Start the Application Server
```bash
python3 server.py --port 8000
```
Open **`http://localhost:8000`** in your browser and click **🔐 Staff** in the top-right header to sign in.

---

## 3. Authentication & Session Security
- **Password Hashing**: `PBKDF2-HMAC-SHA256` with `260,000` iterations and a unique 16-byte random salt per user, verified with constant-time `hmac.compare_digest`.
- **Persistent Sessions**: Login issues a cryptographically random 32-byte token, stores its SHA-256 hash in the SQLite `sessions` table (`tamil_arts.db`), and sets an **HMAC-SHA256 signed `HttpOnly; SameSite=Lax`** cookie (`ta_session`). Sessions survive page reloads and server restarts until expiration (`session_ttl_hours`) or explicit sign-out / revocation.
- **Media Upload Validation**: `/api/media/upload` accepts only base64-encoded `JPEG`, `PNG`, or `WEBP` images up to `8 MB`, sanitizes filenames, and stores them in `uploads/`.
- **Sensitive File Protection**: Direct HTTP requests to `tamil_arts.db`, `.ta_secret`, or `server.py` are blocked with `403 Forbidden`.

---

## 4. Managing Roles Upon Deployment
1. Sign in as **`developer`**.
2. Open the **👥 Users & Roles** tab in the Admin Dashboard.
3. **Create a new user**: Enter username, display name, select `Owner` or `Developer`, set a strong password (minimum 8 characters), and click **Create User & Assign Role**.
4. **Update an existing user's role or status**: Change their role dropdown (`Owner` ↔ `Developer`), toggle `Active` / `Disabled`, and click **Save**. Disabling a user immediately invalidates all of their active sessions.
5. **Audit & Schema Management**: Use the **🗄️ Database & Audit** tab to inspect table schemas, run SQL migrations (e.g., `ALTER TABLE`), and review all login, content, config, and denied-access events.
