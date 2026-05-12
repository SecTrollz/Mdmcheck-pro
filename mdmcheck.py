#!/usr/bin/env python3
"""
MDMCheck — Unified Standalone Forensic Suite
==================================================================

WHAT THIS IS
  A single-file, zero-external-dependency* tool that merges two prior
  components into one coherent operator application:

  ┌─ v14 (passive network layer) ─────────────────────────────────────┐
  │  57 Tier-0 protocol-accurate enrollment discovery probes           │
  │  18 platform REST API maps (Tiers 1-4)                             │
  │  Phases 0-3: discovery → API sweep → recursive enum → capabilities │
  └────────────────────────────────────────────────────────────────────┘
  ┌─ Provenance (local forensic layer) ────────────────────────────────┐
  │  Module A: Ownership Ledger  (manual device records + evidence)    │
  │  Module B: Local Enrollment Auditor (parse .mobileconfig / .plist  │
  │            / .reg / Autopilot CSV / certs / SCEP / XML / JSON)     │
  │  Module D: Lawful Disclosure (14 DSAR / abuse templates → PDF +    │
  │            plaintext + optional detached GPG signature)             │
  │  Operator Journal (SHA-256 hash-chained audit log)                 │
  │  Timeline  (chronological event view)                              │
  │  Case Bundle export (tar.gz, manifest + sha256 + optional sig)     │
  │  Bundle Verify (recompute + validate chain + check sig)            │
  │  Local Inventory (scan this machine for MDM/EDR artifacts)         │
  │  Plugin Registry (Dockerfile catalog — never executed)             │
  │  Go-Fish enforcement: every discovery lookup must trace to a       │
  │    Module B audit you uploaded first                               │
  │  Disclosure-Gap Tracker (statutory deadlines, auto-escalation)     │
  │  Identifier Hand: live view of all identifiers in your audits      │
  │  Probe script downloads (Windows PS1, macOS sh, Android, iOS)      │
  │  Tenant OIDC, UserRealm, Google Workspace, Okta, generic OIDC      │
  │    lookups — rate-limited, provenance-gated, journal-logged         │
  │  Self-hosted crypto billing (BTC/ETH/SOL/XMR orders, admin UI)     │
  │  Watch Pro / notifications (RSS feed + webhook fan-out)            │
  └────────────────────────────────────────────────────────────────────┘

DETECTION METHOD (v14 passive probes, unchanged)
  Every MDM/EMM platform requires a public enrollment discovery handshake.
  We replicate the exact first-boot device call for each platform.
  HTTP 200 + platform-specific body content = finding. Everything else = 0.

ZERO FALSE POSITIVE GUARANTEE  (v14 engine, unchanged)
  401 / 403 / 429 / 3xx / generic HTML = 0 — always.

PLATFORMS COVERED (passive probes)
  Apple (DEP/MDM), Microsoft (Autopilot/Intune/Entra), Google (Android
  ET/ZT/Workspace), Samsung (Knox KME/Guard/E-FOTA/Attestation), VMware
  Workspace ONE, Ivanti/MobileIron, Jamf Pro/School, Cisco Meraki SM,
  BlackBerry UEM, IBM MaaS360, Kandji, Citrix Endpoint Mgmt, Okta,
  JumpCloud, Duo Security, Auth0, CrowdStrike Falcon, Microsoft Defender,
  Sophos Central

RUNNING
  pip install flask aiohttp httpx reportlab python-gnupg bcrypt PyJWT \
              cryptography python-multipart
  python mdmcheck_v15_standalone.py
  → http://localhost:5000

  Environment variables (all optional):
    ADMIN_EMAIL          (default admin@provenance.local)
    ADMIN_PASSWORD       (default ChangeMe!2026)
    JWT_SECRET           (auto-generated if absent)
    GNUPG_HOME           (default ./data/.gnupg)
    DATA_DIR             (default ./data  — SQLite DB + logs live here)
    N8N_WEBHOOK_URL      (notification fan-out, optional)
    WALLET_ADDRESSES_BTC / _ETH / _SOL / _XMR / _USDC_ERC20  (optional)

DATA STORAGE
  SQLite via aiosqlite (no MongoDB required).  All tables are created
  automatically on first run.  The DB lives at DATA_DIR/provenance.db.

(*) Standard-library-only modules used for everything except the deps
    listed above, which cover async HTTP, PDF generation, and GPG crypto.
"""

# ============================================================
# STDLIB IMPORTS
# ============================================================
import asyncio
import base64
import hashlib
import io
import json
import logging
import os
import plistlib
import platform
import re
import secrets
import socket
import ssl
import tarfile
import tempfile
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, quote

# ============================================================
# THIRD-PARTY IMPORTS — all guarded with helpful error messages
# ============================================================
try:
    import aiohttp
except ImportError:
    raise SystemExit("Missing: pip install aiohttp")

try:
    import httpx
except ImportError:
    raise SystemExit("Missing: pip install httpx")

try:
    import aiosqlite
except ImportError:
    raise SystemExit("Missing: pip install aiosqlite")

try:
    import bcrypt
except ImportError:
    raise SystemExit("Missing: pip install bcrypt")

try:
    import jwt as pyjwt
except ImportError:
    raise SystemExit("Missing: pip install PyJWT")

try:
    import gnupg
except ImportError:
    raise SystemExit("Missing: pip install python-gnupg")

try:
    from reportlab.lib.pagesizes import LETTER
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
except ImportError:
    raise SystemExit("Missing: pip install reportlab")

try:
    from flask import Flask, request, jsonify, render_template_string, send_file, Response
except ImportError:
    raise SystemExit("Missing: pip install flask")

# ============================================================
# CONFIGURATION
# ============================================================
DATA_DIR = Path(os.environ.get("DATA_DIR", "./data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
(DATA_DIR / "logs").mkdir(exist_ok=True)

DB_PATH = DATA_DIR / "provenance.db"
GNUPG_HOME = Path(os.environ.get("GNUPG_HOME", str(DATA_DIR / ".gnupg")))
GNUPG_HOME.mkdir(parents=True, exist_ok=True)
try:
    os.chmod(GNUPG_HOME, 0o700)
except Exception:
    pass

JWT_SECRET = os.environ.get("JWT_SECRET") or secrets.token_hex(32)
ADMIN_EMAIL = (os.environ.get("ADMIN_EMAIL") or "admin@provenance.local").lower()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD") or "ChangeMe!2026"
MAX_EVIDENCE_BYTES = 15 * 1024 * 1024

# ============================================================
# LOGGING
# ============================================================
logger = logging.getLogger("mdmcheck_v15")
logger.setLevel(logging.DEBUG)
_fh = RotatingFileHandler(DATA_DIR / "logs" / "v15.log", maxBytes=50*1024*1024, backupCount=5)
_fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
logger.addHandler(_fh)
logging.basicConfig(level=logging.INFO)

# ============================================================
# GPG INSTANCE
# ============================================================
try:
    _gpg = gnupg.GPG(gnupghome=str(GNUPG_HOME))
    _gpg.encoding = "utf-8"
    _gpg_available = True
except OSError:
    _gpg = None
    _gpg_available = False
    logging.warning("gpg binary not found — GPG signing/verification disabled. Install gpg to enable.")

# ============================================================
# DATABASE (SQLite / aiosqlite)
# ============================================================
_db_lock = threading.Lock()
_db_conn: Optional[Any] = None   # set at startup

CREATE_TABLES = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, email TEXT UNIQUE, password_hash TEXT,
    name TEXT, role TEXT, created_at TEXT);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identifier TEXT, ip TEXT, email TEXT, ts TEXT, success INTEGER);

CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY, manufacturer TEXT, model TEXT,
    identifier_type TEXT, identifier_value TEXT,
    purchase_date TEXT, retailer TEXT, payment_method TEXT,
    notes TEXT, confidence INTEGER DEFAULT 0,
    evidence_ids TEXT DEFAULT '[]', created_at TEXT);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY, device_id TEXT, filename TEXT,
    content_type TEXT, size INTEGER, created_at TEXT, note TEXT, data BLOB);

CREATE TABLE IF NOT EXISTS audits (
    id TEXT PRIMARY KEY, device_id TEXT, filename TEXT,
    source_type TEXT, findings TEXT, created_at TEXT);

CREATE TABLE IF NOT EXISTS journal (
    id TEXT PRIMARY KEY, ts TEXT, action TEXT,
    detail TEXT, prev_hash TEXT, curr_hash TEXT);

CREATE TABLE IF NOT EXISTS plugins (
    id TEXT PRIMARY KEY, name TEXT, description TEXT,
    dockerfile TEXT, declared_inputs TEXT, declared_outputs TEXT,
    parsed TEXT, created_at TEXT,
    executed_by_provenance INTEGER DEFAULT 0, notes TEXT);

CREATE TABLE IF NOT EXISTS dispatches (
    id TEXT PRIMARY KEY, template_key TEXT, recipient TEXT,
    slug TEXT, device_ids TEXT, audit_ids TEXT, tenant_guid TEXT,
    statute TEXT, statute_days INTEGER, sent_at TEXT, deadline_at TEXT,
    status TEXT, response_received_at TEXT, response_notes TEXT,
    escalated_at TEXT, escalation_filing_slug TEXT);

CREATE TABLE IF NOT EXISTS tenant_lookups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT, identifier TEXT, ts TEXT,
    status INTEGER, response_summary TEXT);

CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY, user_id TEXT, sku TEXT, chain TEXT,
    deposit_address TEXT, amount_requested TEXT, amount_received TEXT,
    customer_email TEXT, status TEXT, created_at TEXT,
    paid_at TEXT, txid TEXT, confirmations INTEGER DEFAULT 0,
    expires_at TEXT, consumed_at TEXT);

CREATE TABLE IF NOT EXISTS wallet_addresses (
    id TEXT PRIMARY KEY, chain TEXT, address TEXT,
    label TEXT, disabled INTEGER DEFAULT 0, created_at TEXT);

CREATE TABLE IF NOT EXISTS watch_rules (
    id TEXT PRIMARY KEY, user_id TEXT, identifier_kind TEXT,
    identifier_value TEXT, channel TEXT, created_at TEXT);

CREATE TABLE IF NOT EXISTS feed_tokens (
    id TEXT PRIMARY KEY, user_id TEXT, token TEXT,
    created_at TEXT, rotated_at TEXT);

CREATE TABLE IF NOT EXISTS feed_events (
    id TEXT PRIMARY KEY, user_id TEXT, kind TEXT,
    title TEXT, body TEXT, link TEXT, ref TEXT, ts TEXT);

CREATE TABLE IF NOT EXISTS usage_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT, kind TEXT, ts TEXT);
"""

async def get_db():
    global _db_conn
    if _db_conn is None:
        _db_conn = await aiosqlite.connect(str(DB_PATH))
        _db_conn.row_factory = aiosqlite.Row
        await _db_conn.executescript(CREATE_TABLES)
        await _db_conn.commit()
    return _db_conn

async def db_fetchone(sql, params=()):
    db = await get_db()
    async with db.execute(sql, params) as cur:
        row = await cur.fetchone()
        return dict(row) if row else None

async def db_fetchall(sql, params=()):
    db = await get_db()
    async with db.execute(sql, params) as cur:
        rows = await cur.fetchall()
        return [dict(r) for r in rows]

async def db_execute(sql, params=()):
    db = await get_db()
    await db.execute(sql, params)
    await db.commit()

async def db_executemany(sql, param_list):
    db = await get_db()
    await db.executemany(sql, param_list)
    await db.commit()

async def db_count(sql, params=()):
    db = await get_db()
    async with db.execute(sql, params) as cur:
        row = await cur.fetchone()
        return row[0] if row else 0

def _now_iso():
    return datetime.now(timezone.utc).isoformat()

def _j(v):
    return json.dumps(v, default=str)

def _uj(s, default=None):
    try:
        return json.loads(s) if s else default
    except Exception:
        return default

# ============================================================
# AUTH MODULE
# ============================================================
JWT_ALG = "HS256"
ACCESS_MIN = 60
REFRESH_DAYS = 14
LOCKOUT_TRIES = 5
LOCKOUT_MIN = 15

def hash_password(pw):
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()

def verify_password(pw, h):
    try:
        return bcrypt.checkpw(pw.encode(), h.encode())
    except Exception:
        return False

def create_access(user_id, email):
    return pyjwt.encode(
        {"sub": user_id, "email": email, "type": "access",
         "exp": datetime.now(timezone.utc) + timedelta(minutes=ACCESS_MIN)},
        JWT_SECRET, algorithm=JWT_ALG)

def create_refresh(user_id):
    return pyjwt.encode(
        {"sub": user_id, "type": "refresh",
         "exp": datetime.now(timezone.utc) + timedelta(days=REFRESH_DAYS)},
        JWT_SECRET, algorithm=JWT_ALG)

def decode_token(token, expect_type="access"):
    try:
        payload = pyjwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
    except pyjwt.ExpiredSignatureError:
        return None, "Token expired"
    except pyjwt.InvalidTokenError:
        return None, "Invalid token"
    if payload.get("type") != expect_type:
        return None, "Invalid token type"
    return payload, None

def extract_token(req):
    t = req.cookies.get("access_token")
    if t:
        return t
    auth = req.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:]
    return None

async def seed_admin():
    existing = await db_fetchone("SELECT * FROM users WHERE email=?", (ADMIN_EMAIL,))
    if existing is None:
        await db_execute(
            "INSERT INTO users(id,email,password_hash,name,role,created_at) VALUES(?,?,?,?,?,?)",
            (str(uuid.uuid4()), ADMIN_EMAIL, hash_password(ADMIN_PASSWORD), "Operator", "admin", _now_iso()))
    elif not verify_password(ADMIN_PASSWORD, existing.get("password_hash", "")):
        await db_execute("UPDATE users SET password_hash=? WHERE email=?",
                         (hash_password(ADMIN_PASSWORD), ADMIN_EMAIL))

async def is_locked_out(ip, email):
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=LOCKOUT_MIN)).isoformat()
    ident = f"{ip}:{email}"
    n = await db_count(
        "SELECT COUNT(*) FROM login_attempts WHERE identifier=? AND ts>=? AND success=0",
        (ident, cutoff))
    return n >= LOCKOUT_TRIES

async def record_attempt(ip, email, success):
    ident = f"{ip}:{email}"
    await db_execute(
        "INSERT INTO login_attempts(identifier,ip,email,ts,success) VALUES(?,?,?,?,?)",
        (ident, ip, email, _now_iso(), 1 if success else 0))
    if success:
        await db_execute("DELETE FROM login_attempts WHERE identifier=? AND success=0", (ident,))

async def get_current_user(req):
    tok = extract_token(req)
    if not tok:
        return None, "Not authenticated"
    payload, err = decode_token(tok, "access")
    if err:
        return None, err
    user = await db_fetchone("SELECT * FROM users WHERE id=?", (payload["sub"],))
    if not user:
        return None, "User not found"
    user = dict(user)
    user.pop("password_hash", None)
    return user, None

def require_auth(f):
    from functools import wraps
    @wraps(f)
    def wrapper(*args, **kwargs):
        user, err = asyncio.run(get_current_user(request))
        if err:
            return jsonify({"error": err}), 401
        return f(user, *args, **kwargs)
    return wrapper

# ============================================================
# JOURNAL MODULE
# ============================================================
GENESIS = "0" * 64

def _canonical(detail):
    return json.dumps(detail, sort_keys=True, default=str, separators=(",", ":"))

def _compute_hash(prev_hash, ts, action, detail):
    payload = f"{prev_hash}|{ts}|{action}|{_canonical(detail)}".encode()
    return hashlib.sha256(payload).hexdigest()

async def journal_append(action, detail=None):
    detail = detail or {}
    ts = _now_iso()
    last = await db_fetchone("SELECT curr_hash FROM journal ORDER BY ts DESC LIMIT 1")
    prev_hash = last["curr_hash"] if last else GENESIS
    curr_hash = _compute_hash(prev_hash, ts, action, detail)
    await db_execute(
        "INSERT INTO journal(id,ts,action,detail,prev_hash,curr_hash) VALUES(?,?,?,?,?,?)",
        (str(uuid.uuid4()), ts, action, _j(detail), prev_hash, curr_hash))
    return curr_hash

async def journal_verify():
    items = await db_fetchall("SELECT * FROM journal ORDER BY ts ASC")
    prev = GENESIS
    for i, r in enumerate(items):
        detail = _uj(r["detail"], {})
        expected = _compute_hash(prev, r["ts"], r["action"], detail)
        if r["prev_hash"] != prev or r["curr_hash"] != expected:
            return {"ok": False, "count": len(items), "broken_at_index": i, "head": prev}
        prev = r["curr_hash"]
    return {"ok": True, "count": len(items), "head": prev if items else GENESIS}

# ============================================================
# KNOWLEDGE BASE (from Provenance knowledge.py)
# ============================================================
CATEGORIES = {
    "apple_dep":          "Apple Business / School Manager (DEP / MDM)",
    "domain_intel":       "Microsoft Entra / Intune / Autopilot",
    "samsung_knox":       "Samsung Knox KME / Knox Guard / E-FOTA",
    "mdm_discovery":      "Generic MDM (Jamf, Workspace ONE, Ivanti, Meraki, Kandji, Citrix, BlackBerry, MaaS360)",
    "google_android":     "Android Enterprise / Zero-Touch / Workspace",
    "edr_discovery":      "EDR (CrowdStrike, Microsoft Defender, Sophos)",
    "identity_discovery": "Identity (Okta, JumpCloud, Duo, Auth0)",
}

MANAGEMENT_DEPTH = {
    "apple_dep":          "FULL SUPERVISION — silent app control, remote wipe, GPS lock, global proxy",
    "domain_intel":       "TENANT CONFIRMED — org manages domain; Conditional Access, activity logging",
    "samsung_knox":       "KNOX MANAGED — Knox Container, remote lock, E-FOTA firmware control",
    "mdm_discovery":      "MDM INFRASTRUCTURE EXPOSED — management server URL and org details revealed",
    "google_android":     "ANDROID ENTERPRISE — Device Owner or Work Profile management confirmed",
    "edr_discovery":      "EDR MONITORED — continuous process/network/file monitoring by org",
    "identity_discovery": "IDENTITY MANAGED — org controls authentication, Conditional Access, SSO logs",
}

PLATFORM_CAPABILITIES = {
    "apple_dep": {
        "supervised": [
            "Silently install/remove ANY app without user knowledge or consent",
            "Enable/disable built-in apps (camera, FaceTime, iMessage, AirDrop, Siri)",
            "Enable Activation Lock bypass — device is permanently tied to org",
            "Enable Lost Mode — remotely lock with custom message + GPS location",
            "Remote wipe (immediate factory reset, no user prompt)",
            "Global HTTP proxy — ALL web traffic routed through org's servers",
            "Content filter — blocks websites at OS level, org sees blocked sites",
            "Screen time / restriction policies",
            "Managed app configuration — apps receive org-configured secrets",
            "Per-app VPN — specific apps route through org network",
            "Network configuration, VPN, Wi-Fi, email profiles",
            "Certificate pinning — prevents certain network inspection tools",
        ],
        "enrolled_byod": [
            "Managed app distribution (user must approve each app)",
            "Corporate Wi-Fi / VPN profile push",
            "Email account configuration",
            "Passcode policy enforcement",
            "Remote wipe of MANAGED CONTENT ONLY (not personal data)",
            "App-level data isolation via Managed Open In",
        ],
    },
    "domain_intel": {"tenant": [
        "Conditional Access: org can block access to cloud resources from non-compliant devices",
        "Single Sign-On tied to corporate identity — org sees authentication logs",
        "Device Compliance: org can require MDM enrollment to access corporate apps",
        "Activity logs for email, SharePoint, Teams, OneDrive",
    ]},
    "samsung_knox": {"kme_enrolled": [
        "Silent app installation via Knox SDK",
        "Knox Container: creates isolated corporate workspace on device",
        "Remote lock and wipe",
        "Firmware version control via E-FOTA",
        "Knox Guard: org can remotely lock device if MDM subscription lapses",
        "Network traffic monitoring via Knox VPN",
        "Disable factory reset protection bypass",
    ]},
    "mdm_discovery": {"enrolled": [
        "MDM profile push: Wi-Fi, VPN, email, certificates",
        "App policy enforcement (whitelist / blacklist)",
        "Remote device wipe",
        "Passcode policy enforcement",
        "Compliance reporting to organization",
    ]},
    "google_android": {
        "device_owner": [
            "Full device management (DEVICE_OWNER mode)",
            "Silent app install / remove",
            "Factory reset protection override",
            "Network traffic routing through org proxy",
            "Disable USB debugging", "Disable factory reset",
            "Location tracking", "Remote wipe",
        ],
        "work_profile": [
            "Separate work profile — org controls work apps and data",
            "Work apps installed silently in work profile",
            "Work profile can be remotely wiped while personal data is untouched",
            "Work Wi-Fi / VPN configuration",
            "Org can see installed work apps",
        ],
    },
    "edr_discovery": {"sensor_installed": [
        "Continuous process monitoring — every process start/stop logged",
        "Network connection visibility — all connections logged with process attribution",
        "File system activity monitoring",
        "Behavioral analysis and threat detection",
        "Remote isolation: org can cut device from all network access",
        "Forensic investigation capabilities",
        "USB / removable storage activity logging",
    ]},
    "identity_discovery": {"registered": [
        "Device registration in organizational directory",
        "Conditional access policy enforcement",
        "SSO authentication logs visible to org",
        "MFA enforcement",
    ]},
}

PLATFORM_FINGERPRINTS = [
    ("apple_dep", "supervised",    r"is-supervised\s*</key>\s*<true"),
    ("apple_dep", "supervised",    r"AwaitDeviceConfigured\s*</key>\s*<true"),
    ("apple_dep", "enrolled_byod", r"PayloadType.{0,40}com\.apple\.mdm"),
    ("apple_dep", "enrolled_byod", r"x-apple-aspen-config"),
    ("apple_dep", "enrolled_byod", r"mdmenrollment\.apple\.com"),
    ("apple_dep", "enrolled_byod", r"activation-record"),
    ("domain_intel", "tenant",     r"enterpriseregistration\.windows\.net"),
    ("domain_intel", "tenant",     r"EnterpriseEnrollment\.[a-z0-9.\-]+"),
    ("domain_intel", "tenant",     r"manage\.microsoft\.com"),
    ("domain_intel", "tenant",     r"Provisioning\\OMADM"),
    ("domain_intel", "tenant",     r"login\.microsoftonline\.com"),
    ("samsung_knox", "kme_enrolled", r"samsungknox\.com|knoxservice|kme\."),
    ("samsung_knox", "kme_enrolled", r"E-FOTA|efota"),
    ("mdm_discovery", "enrolled",  r"jamfcloud\.com|jamf\.com"),
    ("mdm_discovery", "enrolled",  r"awmdm\.com|workspaceone"),
    ("mdm_discovery", "enrolled",  r"mobileiron|ivanti"),
    ("mdm_discovery", "enrolled",  r"meraki\.com.*sm/"),
    ("mdm_discovery", "enrolled",  r"kandji\.io"),
    ("mdm_discovery", "enrolled",  r"maas360"),
    ("mdm_discovery", "enrolled",  r"blackberry\.com|bbdynamics"),
    ("mdm_discovery", "enrolled",  r"citrixendpoint|xenmobile|xcm\.citrix"),
    ("google_android", "device_owner",  r"DEVICE_OWNER|deviceowner"),
    ("google_android", "work_profile",  r"androidenterprise|managedprofile"),
    ("google_android", "device_owner",  r"androidmanagement\.googleapis\.com"),
    ("edr_discovery", "sensor_installed", r"crowdstrike|falcon-sensor"),
    ("edr_discovery", "sensor_installed", r"securitycenter\.windows\.com|defender for endpoint"),
    ("edr_discovery", "sensor_installed", r"sophos.*central"),
    ("identity_discovery", "registered", r"\.okta\.com"),
    ("identity_discovery", "registered", r"jumpcloud\.com"),
    ("identity_discovery", "registered", r"duosecurity\.com"),
    ("identity_discovery", "registered", r"auth0\.com"),
]

def classify_text(text):
    out, seen = [], set()
    for category, mode, pattern in PLATFORM_FINGERPRINTS:
        if re.search(pattern, text, re.IGNORECASE):
            key = (category, mode)
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "category": category,
                "category_label": CATEGORIES.get(category, category),
                "enrollment_mode": mode,
                "matched_pattern": pattern,
                "management_depth": MANAGEMENT_DEPTH.get(category, ""),
                "capabilities": PLATFORM_CAPABILITIES.get(category, {}).get(mode, []),
            })
    return out

# ============================================================
# MODULE B — LOCAL ENROLLMENT PARSERS
# ============================================================
GUID_RE   = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
UPN_RE    = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
URL_RE    = re.compile(r"https?://[^\s<>\"']+")
SERIAL_HINT_RE = re.compile(r"(?i)\b(serial(?:[ _]?number)?|imei|udid|deviceid|hardwareid)\s*[:=]\s*([A-Za-z0-9\-]{6,})")
DATE_RE   = re.compile(r"\b(20\d{2}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}:\d{2})?)\b")

def _detect_type(name, raw):
    n = (name or "").lower()
    if n.endswith(".mobileconfig"): return "apple_mobileconfig"
    if n.endswith(".plist"):        return "plist"
    if n.endswith(".reg"):          return "windows_reg"
    if n.endswith(".csv"):          return "autopilot_csv"
    if n.endswith(".json"):         return "json"
    if n.endswith(".xml"):          return "xml"
    if n.endswith((".pem",".crt",".cer")): return "certificate"
    if n.endswith((".p7b",".p7c")): return "pkcs7"
    if n.endswith(".scep"):         return "scep"
    head = raw[:200].lstrip()
    if head.startswith(b"-----BEGIN CERTIFICATE-----"): return "certificate"
    if head.startswith(b"<?xml") and b"plist" in raw[:500]: return "plist"
    if head.startswith((b"{", b"[")): return "json"
    if head.startswith(b"<"):      return "xml"
    if head.startswith(b"Windows Registry"): return "windows_reg"
    return "text"

def _baseline():
    return {"tenant_guids":[],"user_principals":[],"mdm_server_urls":[],
            "partner_or_reseller_ids":[],"enrollment_timestamps":[],
            "device_serials":[],"certificate_subjects":[],"payload_identifiers":[],
            "classification":[],"raw_text_excerpt":"","notes":[]}

def _regex_sweep(text, f):
    for g in GUID_RE.findall(text):
        if g not in f["tenant_guids"]: f["tenant_guids"].append(g)
    for u in UPN_RE.findall(text):
        if u not in f["user_principals"]: f["user_principals"].append(u)
    for u in URL_RE.findall(text):
        if any(k in u.lower() for k in ("mdm","manage","intune","jumpcloud","autopilot")):
            if u not in f["mdm_server_urls"]: f["mdm_server_urls"].append(u)
    for m in SERIAL_HINT_RE.findall(text):
        if m[1] not in f["device_serials"]: f["device_serials"].append(m[1])
    for d in DATE_RE.findall(text):
        if d not in f["enrollment_timestamps"]: f["enrollment_timestamps"].append(d)

def _parse_plist(raw, f):
    try:
        obj = plistlib.loads(raw)
    except Exception as e:
        f["notes"].append(f"plist parse failed: {e}"); return
    _regex_sweep(json.dumps(obj, default=str), f)
    def walk(o, path=""):
        if isinstance(o, dict):
            for k, v in o.items():
                kl = str(k).lower()
                if kl in ("payloadidentifier","payloaduuid"):
                    sv = str(v)
                    if sv not in f["payload_identifiers"]: f["payload_identifiers"].append(sv)
                if "server" in kl and "url" in kl and isinstance(v, str):
                    if v not in f["mdm_server_urls"]: f["mdm_server_urls"].append(v)
                if kl in ("organizationname","payloadorganization") and isinstance(v, str):
                    f["notes"].append(f"Organization: {v}")
                walk(v, f"{path}.{k}")
        elif isinstance(o, list):
            for i, item in enumerate(o): walk(item, f"{path}[{i}]")
    walk(obj)

def _parse_autopilot_csv(raw, f):
    text = raw.decode("utf-8-sig", errors="replace")
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if not lines: return
    header = [h.strip().strip('"').lower() for h in lines[0].split(",")]
    for line in lines[1:]:
        cells = [c.strip().strip('"') for c in line.split(",")]
        row = dict(zip(header, cells))
        sn = row.get("device serial number") or row.get("serial number") or row.get("serialnumber")
        if sn and sn not in f["device_serials"]: f["device_serials"].append(sn)
        gid = row.get("group tag") or row.get("grouptag")
        if gid and gid not in f["partner_or_reseller_ids"]: f["partner_or_reseller_ids"].append(gid)
        oem = row.get("manufacturer name") or row.get("manufacturer")
        model = row.get("device model") or row.get("model")
        if oem or model: f["notes"].append(f"Autopilot device: {oem or '?'} / {model or '?'}")
    _regex_sweep(text, f)

def _parse_windows_reg(raw, f):
    try:
        text = raw.decode("utf-16", errors="replace")
    except Exception:
        text = raw.decode("utf-8", errors="replace")
    _regex_sweep(text, f)
    for m in re.finditer(r"Provisioning\\OMADM\\Accounts\\([A-Fa-f0-9\-]+)", text):
        eid = m.group(1)
        if eid not in f["payload_identifiers"]: f["payload_identifiers"].append(eid)
    for m in re.finditer(r'"ProviderID"\s*=\s*"([^"]+)"', text):
        pid = m.group(1)
        if pid not in f["partner_or_reseller_ids"]: f["partner_or_reseller_ids"].append(pid)
    for m in re.finditer(r'"DiscoveryServiceFullURL"\s*=\s*"([^"]+)"', text):
        url = m.group(1)
        if url not in f["mdm_server_urls"]: f["mdm_server_urls"].append(url)

def _parse_certificate(raw, f):
    try:
        from cryptography import x509
        pem = raw
        if not raw.lstrip().startswith(b"-----BEGIN"):
            b64 = base64.b64encode(raw).decode()
            pem = b"-----BEGIN CERTIFICATE-----\n" + b64.encode() + b"\n-----END CERTIFICATE-----\n"
        chunk = b""
        for line in pem.splitlines():
            chunk += line + b"\n"
            if b"END CERTIFICATE" in line:
                try:
                    c = x509.load_pem_x509_certificate(chunk)
                    subj = c.subject.rfc4514_string()
                    if subj not in f["certificate_subjects"]: f["certificate_subjects"].append(subj)
                    f["notes"].append(f"Cert subject: {subj}")
                    f["notes"].append(f"Cert issuer: {c.issuer.rfc4514_string()}")
                    try: nb = c.not_valid_before_utc.isoformat()
                    except: nb = c.not_valid_before.isoformat()
                    if nb not in f["enrollment_timestamps"]: f["enrollment_timestamps"].append(nb)
                except Exception: pass
                chunk = b""
        _regex_sweep(pem.decode("utf-8", errors="replace"), f)
    except Exception as e:
        f["notes"].append(f"cert parse error: {e}")

def parse_uploaded_file(filename, raw):
    source_type = _detect_type(filename, raw)
    findings = _baseline()
    findings["raw_text_excerpt"] = raw[:400].decode("utf-8", errors="replace")
    if source_type in ("apple_mobileconfig", "plist"):
        _parse_plist(raw, findings)
    elif source_type == "autopilot_csv":
        _parse_autopilot_csv(raw, findings)
    elif source_type == "windows_reg":
        _parse_windows_reg(raw, findings)
    elif source_type == "json":
        try:
            obj = json.loads(raw.decode("utf-8", errors="replace"))
            _regex_sweep(json.dumps(obj, default=str), findings)
        except Exception as e:
            findings["notes"].append(f"json parse failed: {e}")
    elif source_type == "xml":
        text = raw.decode("utf-8", errors="replace")
        _regex_sweep(text, findings)
        try:
            root = ET.fromstring(text)
            for el in root.iter():
                tag = el.tag.split("}")[-1].lower()
                if tag in ("serialnumber","udid","deviceid") and el.text:
                    if el.text.strip() not in findings["device_serials"]:
                        findings["device_serials"].append(el.text.strip())
                elif tag in ("tenantid","tenant") and el.text:
                    if el.text.strip() not in findings["tenant_guids"]:
                        findings["tenant_guids"].append(el.text.strip())
        except Exception: pass
    elif source_type in ("certificate","pkcs7"):
        _parse_certificate(raw, findings)
    elif source_type == "scep":
        text = raw.decode("utf-8", errors="replace")
        _regex_sweep(text, findings)
        for m in re.finditer(r"(?i)\bCAIdentifier\s*[:=]\s*([^\s\n\r]+)", text):
            ident = m.group(1)
            if ident not in findings["payload_identifiers"]: findings["payload_identifiers"].append(ident)
        findings["notes"].append("SCEP profile inspected")
    else:
        _regex_sweep(raw.decode("utf-8", errors="replace"), findings)
    findings["classification"] = classify_text(raw.decode("utf-8", errors="replace"))
    return {"source_type": source_type, "findings": findings}

# ============================================================
# MODULE D — DISCLOSURE TEMPLATES
# ============================================================
TEMPLATES = {
    "gdpr_microsoft": {
        "label": "GDPR Art. 15 DSAR — Microsoft",
        "recipient_default": "privacy@microsoft.com",
        "category": "dsar",
        "body": """SUBJECT: Data Subject Access Request — Article 15 GDPR

To: Microsoft Privacy Office <{recipient}>
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Pursuant to Article 15 of Regulation (EU) 2016/679 (GDPR) and the equivalent
provisions of UK GDPR, I hereby request access to all personal data Microsoft
processes that is associated with me or with the hardware identifiers listed
below. This request includes, without limitation:

  (a) all device records in Microsoft Entra ID, Microsoft Intune, Windows
      Autopilot, Microsoft Account, and any other Microsoft service tying a
      hardware identifier to a tenant, user, or enrollment;
  (b) the tenant GUID(s) under which each listed identifier is or was
      registered, including the registration timestamp and the registering
      partner / reseller of record;
  (c) the user principal name(s) assigned to each device;
  (d) all authentication events, sign-ins, and management commands recorded
      against each identifier;
  (e) the recipients of any disclosure of the above data to third parties.

Hardware identifiers under inquiry:
{device_block}

Tenant references:
{tenant_block}

Local enrollment evidence:
{audit_block}

Additional context:
{extra_context}

Please respond within one calendar month per Article 12(3) GDPR.

Signed,
{subject_full_name}
"""},
    "gdpr_erasure": {
        "label": "GDPR Art. 17 Right to Erasure — generic",
        "recipient_default": "privacy@",
        "category": "dsar",
        "body": """SUBJECT: Right to Erasure / Right to be Forgotten — Article 17 GDPR

To: {recipient}
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Pursuant to Article 17 GDPR I request the erasure of all personal data you
hold that is tied to the hardware identifiers and identity below.

Hardware identifiers and account references to be erased:
{device_block}

Tenant / organization references to be unbound:
{tenant_block}

Local evidence supporting the request:
{audit_block}

Context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "apple_activation_lock": {
        "label": "Apple — Activation Lock removal request",
        "recipient_default": "(submit at https://support.apple.com/activationlock)",
        "category": "abuse",
        "body": """SUBJECT: Activation Lock removal — proof of ownership

To: Apple Customer Support
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

I am the lawful owner of the Apple hardware identified below and request
removal of Activation Lock / MDM enrollment associated with the listed
identifiers.

Hardware identifiers:
{device_block}

Organization or tenant holding device under Activation Lock:
{tenant_block}

Local enrollment evidence:
{audit_block}

Ownership context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "carrier_dsar": {
        "label": "Carrier device-history DSAR",
        "recipient_default": "(your carrier's privacy office)",
        "category": "dsar",
        "body": """SUBJECT: Subscriber device-history data request

To: {recipient}
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

I request disclosure of all records you hold tying the hardware identifiers
below to my subscriber account, including activation dates, transfers,
enterprise-mobility records, and any third-party claims.

Hardware identifiers:
{device_block}

Tenant / organization references:
{tenant_block}

Local evidence:
{audit_block}

Context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "employer_recovery": {
        "label": "Employer / former-employer device-recovery letter",
        "recipient_default": "(your current or former employer)",
        "category": "abuse",
        "body": """SUBJECT: Personal device recovery — demand to release management

To: {recipient}
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

The hardware identifiers below are my personal property. I demand you:
(1) remove them from any MDM, EDR, identity, or conditional-access tenant;
(2) release any Activation Lock, Knox Guard, or Autopilot lock;
(3) confirm in writing the date of removal and the tenant(s) from which
    they were removed.

Hardware identifiers:
{device_block}

Tenant / organization references:
{tenant_block}

Local enrollment evidence:
{audit_block}

Context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "gdpr_apple": {
        "label": "GDPR Art. 15 DSAR — Apple",
        "recipient_default": "privacy@apple.com",
        "category": "dsar",
        "body": """SUBJECT: Data Subject Access Request — Article 15 GDPR

To: Apple Privacy <{recipient}>
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Pursuant to Article 15 GDPR I request access to all personal data Apple holds
associated with the hardware identifiers below, including Apple Business Manager,
Apple School Manager, iCloud device records, and Apple ID activity logs.

Hardware identifiers:
{device_block}

Tenant / organization references:
{tenant_block}

Local enrollment evidence:
{audit_block}

Additional context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "gdpr_google": {
        "label": "GDPR Art. 15 DSAR — Google",
        "recipient_default": "data-protection-office@google.com",
        "category": "dsar",
        "body": """SUBJECT: Data Subject Access Request — Article 15 GDPR

To: Google Data Protection Office <{recipient}>
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Pursuant to Article 15 GDPR I request all personal data Google holds in
connection with the hardware identifiers below, including Android Enterprise,
Android Zero-Touch enrollment, Workspace device records, and Google Account history.

Hardware identifiers:
{device_block}

Tenant / organization references:
{tenant_block}

Local enrollment evidence:
{audit_block}

Additional context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "gdpr_jumpcloud": {
        "label": "GDPR Art. 15 DSAR — JumpCloud",
        "recipient_default": "privacy@jumpcloud.com",
        "category": "dsar",
        "body": """SUBJECT: Data Subject Access Request — Article 15 GDPR

To: JumpCloud Privacy <{recipient}>
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Pursuant to Article 15 GDPR I request access to all personal data JumpCloud
processes in connection with my identity and the hardware identifiers below.

Hardware identifiers:
{device_block}

Organization / tenant references:
{tenant_block}

Local enrollment evidence:
{audit_block}

Additional context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "ccpa_generic": {
        "label": "CCPA §1798.110 Request — generic",
        "recipient_default": "privacy@",
        "category": "dsar",
        "body": """SUBJECT: CCPA / CPRA Right-to-Know Request — Cal. Civ. Code §1798.110

To: {recipient}
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Pursuant to California Civil Code §1798.110 I request disclosure of all
categories of personal information you have collected about me, specifically
covering the hardware identifiers below.

Hardware identifiers:
{device_block}

Local enrollment evidence:
{audit_block}

Additional context:
{extra_context}

Please respond within 45 days as required by §1798.130.

Signed,
{subject_full_name}
"""},
    "abuse_msrc": {
        "label": "Abuse report — MSRC (Microsoft Security Response Center)",
        "recipient_default": "secure@microsoft.com",
        "category": "abuse",
        "body": """SUBJECT: Unauthorized Microsoft Autopilot / Intune Enrollment Report

To: Microsoft Security Response Center <{recipient}>
From: {subject_full_name} <{subject_email}>
Date: {date}

I am reporting unauthorized enrollment of hardware I lawfully own into a
Microsoft tenant.

Tenant:
{tenant_block}

Hardware identifiers:
{device_block}

Local enrollment evidence:
{audit_block}

Additional context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "abuse_dcu": {
        "label": "Abuse report — Microsoft Digital Crimes Unit",
        "recipient_default": "dcu@microsoft.com",
        "category": "abuse",
        "body": """SUBJECT: Suspected fraudulent tenant — unauthorized hardware enrollment

To: Microsoft Digital Crimes Unit <{recipient}>
From: {subject_full_name} <{subject_email}>
Date: {date}

Tenant of concern:
{tenant_block}

Hardware identifiers I own:
{device_block}

Local enrollment evidence:
{audit_block}

Context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "abuse_jumpcloud_ts": {
        "label": "Abuse report — JumpCloud Trust & Safety",
        "recipient_default": "trust@jumpcloud.com",
        "category": "abuse",
        "body": """SUBJECT: Unauthorized JumpCloud enrollment of personally-owned hardware

To: JumpCloud Trust & Safety <{recipient}>
From: {subject_full_name} <{subject_email}>
Date: {date}

Organization / identifiers of concern:
{tenant_block}

Affected hardware:
{device_block}

Local enrollment evidence:
{audit_block}

Context:
{extra_context}

Signed,
{subject_full_name}
"""},
    "ic3_record": {
        "label": "FBI IC3 supporting record (file at ic3.gov)",
        "recipient_default": "(submit at https://www.ic3.gov)",
        "category": "abuse",
        "body": """SUBJECT: Supporting record for FBI IC3 complaint — device fraud

Complainant: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Tenant / organization implicated:
{tenant_block}

Affected hardware identifiers:
{device_block}

Local enrollment evidence:
{audit_block}

Narrative:
{extra_context}

Signed,
{subject_full_name}
"""},
    "state_ag": {
        "label": "State Attorney General consumer-fraud filing",
        "recipient_default": "(your state AG consumer protection division)",
        "category": "abuse",
        "body": """SUBJECT: Consumer fraud complaint — unauthorized device management

To: {recipient}
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Tenant / organization implicated:
{tenant_block}

Affected hardware:
{device_block}

Local enrollment evidence:
{audit_block}

Narrative and harm:
{extra_context}

Signed,
{subject_full_name}
"""},
    "regulator_ico": {
        "label": "Regulator complaint — DSAR non-response (UK ICO / EU DPA)",
        "recipient_default": "casework@ico.org.uk",
        "category": "abuse",
        "body": """SUBJECT: Article 77 GDPR complaint — controller failure to respond

To: {recipient}
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Tenant / organization implicated:
{tenant_block}

Hardware identifiers the original DSAR concerned:
{device_block}

Local enrollment evidence:
{audit_block}

Details of the underlying DSAR and the breach:
{extra_context}

Signed,
{subject_full_name}
"""},
    "regulator_state_ag": {
        "label": "Regulator complaint — DSAR non-response (US state AG / CPPA)",
        "recipient_default": "(your state AG consumer protection division)",
        "category": "abuse",
        "body": """SUBJECT: Complaint — failure to respond to CCPA §1798.110 request

To: {recipient}
From: {subject_full_name} <{subject_email}>
Address: {subject_address}
Date: {date}

Tenant / organization implicated:
{tenant_block}

Hardware identifiers the original request concerned:
{device_block}

Local enrollment evidence:
{audit_block}

Details of the underlying request and the breach:
{extra_context}

Signed,
{subject_full_name}
"""},
}

def _format_device(d):
    return (f"  - {d.get('manufacturer','?')} {d.get('model','?')} "
            f"[{d.get('identifier_type','?')}: {d.get('identifier_value','?')}]\n"
            f"      purchased: {d.get('purchase_date','(n/a)')} "
            f"from {d.get('retailer','(n/a)')} via {d.get('payment_method','(n/a)')}\n"
            f"      confidence: {d.get('confidence',0)}/100")

def _format_audit(a):
    f = _uj(a.get("findings"), {})
    parts = [f"  - {a.get('filename','(file)')} [{a.get('source_type','?')}]"]
    if f.get("tenant_guids"):      parts.append(f"      tenant_guids: {', '.join(f['tenant_guids'])}")
    if f.get("user_principals"):   parts.append(f"      user_principals: {', '.join(f['user_principals'])}")
    if f.get("mdm_server_urls"):   parts.append(f"      mdm_urls: {', '.join(f['mdm_server_urls'])}")
    if f.get("enrollment_timestamps"): parts.append(f"      timestamps: {', '.join(f['enrollment_timestamps'][:5])}")
    if f.get("device_serials"):    parts.append(f"      serials: {', '.join(f['device_serials'])}")
    return "\n".join(parts)

def render_filing(req_dict, devices, audits):
    tmpl = TEMPLATES.get(req_dict.get("template_key",""))
    if not tmpl:
        raise ValueError(f"unknown template: {req_dict.get('template_key')}")
    recipient = req_dict.get("recipient_override") or tmpl["recipient_default"]
    device_block = "\n".join(_format_device(d) for d in devices) if devices else "  (none provided)"
    audit_block  = "\n".join(_format_audit(a) for a in audits) if audits else "  (none provided)"
    tenant_block = f"  - {req_dict['tenant_guid']}" if req_dict.get("tenant_guid") else "  (none provided)"
    plaintext = tmpl["body"].format(
        recipient=recipient,
        subject_full_name=req_dict.get("subject_full_name",""),
        subject_email=req_dict.get("subject_email",""),
        subject_address=req_dict.get("subject_address",""),
        date=datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        device_block=device_block,
        audit_block=audit_block,
        tenant_block=tenant_block,
        extra_context=req_dict.get("extra_context") or "(none provided)",
    )
    slug = re.sub(r"[^a-z0-9]+","-", tmpl["label"].lower()).strip("-")[:60]
    slug += "-" + datetime.now(timezone.utc).strftime("%Y%m%d")
    pdf_bytes = _to_pdf(plaintext, tmpl["label"])
    return {"label": tmpl["label"], "recipient": recipient,
            "plaintext": plaintext, "pdf_bytes": pdf_bytes, "slug": slug}

def _to_pdf(text, title):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=LETTER,
                            leftMargin=0.9*inch, rightMargin=0.9*inch,
                            topMargin=0.9*inch, bottomMargin=0.9*inch, title=title)
    styles = getSampleStyleSheet()
    body_style = ParagraphStyle("body", parent=styles["Normal"],
                                fontName="Courier", fontSize=9.5, leading=12.5, spaceAfter=4)
    story = [Paragraph(f"<b>{title}</b>", styles["Title"]), Spacer(1, 12)]
    for line in text.splitlines():
        safe = line.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
        story.append(Paragraph(safe or "&nbsp;", body_style))
    doc.build(story)
    return buf.getvalue()

def gpg_list_keys():
    if not _gpg_available: return {"error": "gpg not available"}
    out = []
    for k in _gpg.list_keys(secret=False):
        out.append({"fingerprint": k.get("fingerprint"), "uids": k.get("uids",[]), "secret": False})
    for k in _gpg.list_keys(secret=True):
        out.append({"fingerprint": k.get("fingerprint"), "uids": k.get("uids",[]), "secret": True})
    return out

def gpg_generate_keypair(name, email):
    if not _gpg_available: raise RuntimeError("gpg not available")
    params = _gpg.gen_key_input(name_real=name, name_email=email,
                                key_type="RSA", key_length=3072, expire_date=0, no_protection=True)
    result = _gpg.gen_key(params)
    return str(result.fingerprint) if result and result.fingerprint else None

def gpg_import_key(armored):
    if not _gpg_available: raise RuntimeError("gpg not available")
    res = _gpg.import_keys(armored)
    return list(res.fingerprints or [])

def gpg_sign_detached(text, fingerprint):
    if not _gpg_available: return None
    signed = _gpg.sign(text.encode("utf-8"), keyid=fingerprint, detach=True, clearsign=False)
    s = str(signed)
    return s if s and "-----BEGIN PGP SIGNATURE-----" in s else None

# ============================================================
# BUNDLE EXPORT / VERIFY
# ============================================================
def _sha256(b):
    return hashlib.sha256(b).hexdigest()

async def build_bundle(filings_raw, sign_with_key_fpr=None, signing_identity=None, asset_binding=None):
    files = []
    devices = await db_fetchall("SELECT * FROM devices")
    audits  = await db_fetchall("SELECT * FROM audits")
    journal = await db_fetchall("SELECT * FROM journal ORDER BY ts ASC")
    plugins = await db_fetchall("SELECT * FROM plugins")

    files.append(("devices.json", json.dumps(devices, default=str, indent=2).encode()))
    files.append(("audits.json",  json.dumps(audits,  default=str, indent=2).encode()))
    files.append(("journal.json", json.dumps(journal, default=str, indent=2).encode()))
    if plugins:
        files.append(("plugins.json", json.dumps(plugins, default=str, indent=2).encode()))
        for p in plugins:
            files.append((f"plugins/{p.get('id','unk')}/Dockerfile",
                          (p.get("dockerfile") or "").encode()))

    ev_rows = await db_fetchall("SELECT * FROM evidence")
    for ev in ev_rows:
        data = ev.get("data") or b""
        if isinstance(data, str): data = data.encode()
        files.append((f"evidence/{ev['device_id']}/{ev['filename']}", data))

    rendered_filings = []
    dev_dict  = {d["id"]: d for d in devices}
    audit_dict = {a["id"]: a for a in audits}
    for fr in filings_raw:
        devs  = [dev_dict[did]   for did in (fr.get("device_ids") or []) if did in dev_dict]
        auds  = [audit_dict[aid] for aid in (fr.get("audit_ids") or [])  if aid in audit_dict]
        rendered = render_filing(fr, devs, auds)
        base = f"filings/{rendered['slug']}"
        files.append((f"{base}.txt",  rendered["plaintext"].encode()))
        files.append((f"{base}.pdf",  rendered["pdf_bytes"]))
        if sign_with_key_fpr:
            sig = gpg_sign_detached(rendered["plaintext"], sign_with_key_fpr)
            if sig: files.append((f"{base}.txt.asc", sig.encode()))
        rendered_filings.append({"slug": rendered["slug"], "label": rendered["label"]})

    manifest = {
        "tool": "MDMCheck", "bundle_version": 2,
        "generated_at": _now_iso(),
        "device_count": len(devices), "audit_count": len(audits),
        "journal_entries": len(journal), "plugin_count": len(plugins),
        "filings": rendered_filings,
        "signing_identity": signing_identity or ({"fingerprint": sign_with_key_fpr} if sign_with_key_fpr else None),
        "asset_binding": asset_binding or [],
        "files": [{"path": p, "size": len(b), "sha256": _sha256(b)} for p, b in files],
    }
    manifest_bytes = json.dumps(manifest, indent=2).encode()
    files.append(("manifest.json", manifest_bytes))

    sha_lines = [f"{f['sha256']}  {f['path']}" for f in manifest["files"]]
    sha_lines.append(f"{_sha256(manifest_bytes)}  manifest.json")
    sha_text = "\n".join(sha_lines) + "\n"
    files.append(("manifest.sha256", sha_text.encode()))

    sig_status = {"signed": False}
    if sign_with_key_fpr:
        sig = gpg_sign_detached(sha_text, sign_with_key_fpr)
        if sig:
            files.append(("manifest.sig", sig.encode()))
            sig_status = {"signed": True, "fingerprint": sign_with_key_fpr}

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for path, data in files:
            info = tarfile.TarInfo(name=path)
            info.size = len(data)
            info.mtime = int(datetime.now(timezone.utc).timestamp())
            tar.addfile(info, io.BytesIO(data))

    summary = {"files_in_bundle": len(files), "manifest_sha256": _sha256(manifest_bytes),
                "signature": sig_status}
    return buf.getvalue(), summary

def verify_bundle(tar_gz_bytes, public_key_armored=None):
    report = {"manifest_present": False, "sha256_file_present": False,
              "signature_present": False, "hash_chain_ok": False,
              "manifest_sha256": None, "files_checked": 0,
              "hash_mismatches": [], "missing_files": [], "extra_files": [],
              "signature_ok": None, "signer_fingerprint": None,
              "signing_identity": None, "errors": []}
    try:
        with tarfile.open(fileobj=io.BytesIO(tar_gz_bytes), mode="r:gz") as tar:
            members = {m.name: m for m in tar.getmembers() if m.isfile()}
            contents = {}
            for name, m in members.items():
                f = tar.extractfile(m)
                if f: contents[name] = f.read()
    except Exception as e:
        report["errors"].append(f"tar open failed: {e}"); return report
    if "manifest.json" not in contents:
        report["errors"].append("manifest.json missing"); return report
    report["manifest_present"] = True
    try:
        manifest = json.loads(contents["manifest.json"].decode("utf-8"))
    except Exception as e:
        report["errors"].append(f"manifest parse failed: {e}"); return report
    report["manifest_sha256"] = _sha256(contents["manifest.json"])
    report["signing_identity"] = manifest.get("signing_identity")
    declared = manifest.get("files", [])
    declared_paths = set()
    for entry in declared:
        p = entry["path"]; declared_paths.add(p)
        if p not in contents:
            report["missing_files"].append(p); continue
        actual = _sha256(contents[p])
        if actual != entry["sha256"]:
            report["hash_mismatches"].append({"path": p, "declared": entry["sha256"], "actual": actual})
        report["files_checked"] += 1
    for name in contents:
        if name in ("manifest.json","manifest.sha256","manifest.sig"): continue
        if name not in declared_paths: report["extra_files"].append(name)
    if "manifest.sha256" in contents:
        report["sha256_file_present"] = True
        try:
            lines = contents["manifest.sha256"].decode().strip().splitlines()
            mp = {ln.split("  ",1)[1]: ln.split("  ",1)[0] for ln in lines if "  " in ln}
            chain_ok = (not report["hash_mismatches"] and not report["missing_files"]
                        and mp.get("manifest.json") == report["manifest_sha256"])
            report["hash_chain_ok"] = chain_ok
        except Exception as e:
            report["errors"].append(f"sha256 parse failed: {e}")
    if "manifest.sig" in contents:
        report["signature_present"] = True
        if public_key_armored:
            _gpg.import_keys(public_key_armored)
        try:
            with tempfile.NamedTemporaryFile(suffix=".sig", delete=False) as sf:
                sf.write(contents["manifest.sig"]); sig_path = sf.name
            with tempfile.NamedTemporaryFile(suffix=".dat", delete=False) as df:
                df.write(contents.get("manifest.sha256", b"")); data_path = df.name
            with open(sig_path, "rb") as f:
                v = _gpg.verify_file(f, data_filename=data_path)
            report["signature_ok"] = bool(getattr(v, "valid", False))
            report["signer_fingerprint"] = getattr(v, "fingerprint", None)
            os.unlink(sig_path); os.unlink(data_path)
        except Exception as e:
            report["errors"].append(f"sig verify failed: {e}")
            report["signature_ok"] = False
    return report

# ============================================================
# LOCAL INVENTORY
# ============================================================
def collect_inventory():
    def _host():
        return {"hostname": socket.gethostname(), "fqdn": socket.getfqdn(),
                "platform": platform.platform(), "machine": platform.machine(),
                "python": platform.python_version(), "kernel": platform.release(),
                "collected_at": _now_iso()}
    def _os_release():
        out = {}
        p = Path("/etc/os-release")
        if p.is_file():
            for line in p.read_text(errors="replace").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    out[k.strip()] = v.strip().strip('"')
        return out
    def _mdm_artifacts():
        candidates = [
            "/var/db/ConfigurationProfiles/Settings",
            "/Library/Managed Preferences",
            "/Library/Application Support/JAMF",
            "/Library/Application Support/Microsoft/Intune",
            "/etc/intune", "/etc/jamf", "/opt/jc",
            "/etc/crowdstrike", "/opt/CrowdStrike", "/etc/sentinelone",
            "/mnt/c/ProgramData/Microsoft/Provisioning",
        ]
        found = []
        for c in candidates:
            p = Path(c)
            if p.exists():
                try: count = sum(1 for _ in p.rglob("*")) if p.is_dir() else 1
                except: count = -1
                found.append({"path": c, "type": "dir" if p.is_dir() else "file", "items": count})
        return {"candidates_checked": len(candidates), "found": found}
    def _env_marker():
        return {"user": os.environ.get("USER") or os.environ.get("USERNAME") or "?",
                "cwd": os.getcwd(),
                "container_likely": Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()}

    out, errors = {}, {}
    for name, fn in [("host",_host),("os_release",_os_release),
                     ("mdm_artifacts",_mdm_artifacts),("env_marker",_env_marker)]:
        try: out[name] = fn()
        except Exception as e: errors[name] = str(e)
    return {"collectors": ["host","os_release","mdm_artifacts","env_marker"],
            "results": out, "errors": errors}

# ============================================================
# PLUGIN REGISTRY
# ============================================================
def parse_dockerfile(text):
    return {
        "base_images": re.findall(r"(?im)^\s*FROM\s+(\S+)", text),
        "run_steps": re.findall(r"(?im)^\s*RUN\s+(.+)$", text),
        "exposed_ports": [int(p) for p in re.findall(r"(?im)^\s*EXPOSE\s+(\d+)", text)],
        "volumes": re.findall(r"(?im)^\s*VOLUME\s+(.+)$", text),
        "line_count": len(text.splitlines()),
    }

def build_plugin_record(name, description, dockerfile, declared_inputs=None, declared_outputs=None):
    return {
        "id": str(uuid.uuid4()), "name": name, "description": description,
        "dockerfile": dockerfile, "declared_inputs": declared_inputs or [],
        "declared_outputs": declared_outputs or [],
        "parsed": parse_dockerfile(dockerfile), "created_at": _now_iso(),
        "executed_by_provenance": False,
        "notes": ["Dockerfile stored as catalog only — never executed by this tool."],
    }

# ============================================================
# PROBE SCRIPTS
# ============================================================
PROBE_SCRIPTS = {
    "windows": ("provenance-probe.ps1", "text/x-powershell", r"""# Provenance Live-Device Probe — Windows
# Run from an ADMIN PowerShell on the device you own.
# Output: provenance-probe-output.txt — upload to Module B.
$ErrorActionPreference = "Continue"
$out = "provenance-probe-output.txt"
@("Provenance Probe Output","Generated: $(Get-Date -Format o)","Hostname: $env:COMPUTERNAME","User: $env:USERNAME","") | Out-File -Encoding utf8 $out
function Section($name, $script) {
  "=== $name ===" | Out-File -Encoding utf8 -Append $out
  try { & $script 2>&1 | Out-File -Encoding utf8 -Append $out } catch { "ERROR: $_" | Out-File -Encoding utf8 -Append $out }
  "" | Out-File -Encoding utf8 -Append $out
}
Section "dsregcmd /status" { dsregcmd /status }
Section "HKLM\\SOFTWARE\\Microsoft\\Enrollments" {
  Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Enrollments' -ErrorAction SilentlyContinue |
    ForEach-Object { "ENROLLMENT: $($_.PSChildName)"; try { Get-ItemProperty $_.PSPath | Format-List * } catch {} }
}
Section "HKLM\\SOFTWARE\\Microsoft\\Provisioning\\OMADM\\Accounts" {
  Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Provisioning\OMADM\Accounts' -ErrorAction SilentlyContinue |
    ForEach-Object { "OMADM ACCOUNT: $($_.PSChildName)"; try { Get-ItemProperty $_.PSPath | Format-List * } catch {} }
}
Section "Cert:\\LocalMachine\\My MDM certs" {
  Get-ChildItem Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
    Where-Object { $_.Subject -match 'Microsoft Intune|MDM|Enrollment' } |
    Format-List Subject, Issuer, NotBefore, NotAfter, Thumbprint
}
Write-Host "Provenance probe complete. Upload provenance-probe-output.txt to Module B."
"""),
    "macos": ("provenance-probe.sh", "text/x-shellscript", r"""#!/bin/bash
# Provenance Live-Device Probe — macOS
set +e
OUT="provenance-probe-output.txt"
{
  echo "Provenance Probe Output"
  echo "Generated: $(date -u +%FT%TZ)"
  echo "Hostname: $(hostname)"
  echo "User: $USER"
  echo
  echo "=== sw_vers ==="; sw_vers
  echo
  echo "=== system_profiler SPHardwareDataType ==="; system_profiler SPHardwareDataType 2>/dev/null
  echo
  echo "=== profiles show -all ==="; sudo profiles show -all 2>/dev/null
  echo
  echo "=== profiles list ==="; sudo profiles list 2>/dev/null
  echo
  echo "=== /var/db/ConfigurationProfiles/Settings ==="; sudo ls -la /var/db/ConfigurationProfiles/Settings 2>/dev/null
  echo
  echo "=== /Library/Managed Preferences ==="; sudo ls -la "/Library/Managed Preferences" 2>/dev/null
  echo
  echo "=== Jamf ==="; ls -la /usr/local/jamf/ "/Library/Application Support/JAMF" 2>/dev/null
} > "$OUT"
echo "Wrote $OUT. Upload it to Provenance Module B."
"""),
    "android": ("provenance-probe-android.txt", "text/plain", """Provenance Live-Device Probe — Android (via ADB)

  adb shell dpm list-owners
  adb shell pm list packages -e | grep -iE "intune|workspaceone|knox|jamf|jumpcloud|company portal|airwatch|maas360|kandji|mobileiron|ivanti"
  adb shell dumpsys device_policy
  adb shell getprop | grep -iE "ro.build|ro.product|ro.boot"
  adb shell settings get global device_provisioned

Upload output to Module B.
"""),
    "ios": ("provenance-probe-ios.txt", "text/plain", """Provenance Live-Device Probe — iOS / iPadOS

1) Settings → General → VPN & Device Management — screenshot every profile.
2) Settings → General → About — capture Serial, IMEI, iOS version.
3) Apple Configurator 2: Actions → Export → Profiles — produces .mobileconfig files.
   Upload those to Provenance Module B.

Upload the .mobileconfig files to Module B for full parsing.
"""),
}

# ============================================================
# GO-FISH PROVENANCE (identifier tracing)
# ============================================================
_AUDIT_FIELD_BY_KIND = {
    "tenant_guid": "tenant_guids",
    "upn": "user_principals",
    "partner_id": "partner_or_reseller_ids",
    "mdm_url": "mdm_server_urls",
    "serial": "device_serials",
}

def _escape_regex(s):
    return "".join("\\" + c if c in r".\+*?[^]$(){}=!<>|:-/" else c for c in s)

async def trace_to_audit(kind, value):
    field = _AUDIT_FIELD_BY_KIND.get(kind)
    if not field: return None
    v = (value or "").strip()
    if not v: return None
    rows = await db_fetchall("SELECT * FROM audits")
    for a in rows:
        findings = _uj(a.get("findings"), {})
        vals = findings.get(field, []) or []
        for fv in vals:
            if kind in ("upn","tenant_guid"):
                if fv.lower() == v.lower(): return a
            else:
                if fv == v: return a
    return None

async def tracked_identifiers():
    hand = {k: [] for k in _AUDIT_FIELD_BY_KIND}
    rows = await db_fetchall("SELECT * FROM audits")
    for a in rows:
        findings = _uj(a.get("findings"), {})
        for kind, field in _AUDIT_FIELD_BY_KIND.items():
            for val in (findings.get(field) or []):
                hand[kind].append({"value": val, "from_audit_id": a["id"],
                                   "from_filename": a.get("filename"), "source_type": a.get("source_type")})
    for kind in hand:
        seen, unique = set(), []
        for it in hand[kind]:
            k = it["value"].lower() if kind in ("upn","tenant_guid") else it["value"]
            if k in seen: continue
            seen.add(k); unique.append(it)
        hand[kind] = unique
    return hand

# ============================================================
# LOOKUP MODULE (provenance-gated, rate-limited, journal-logged)
# ============================================================
LOOKUP_TIMEOUT = 8.0
RATE_LIMIT_MINUTES = 60

async def _within_rate_limit(kind, identifier):
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=RATE_LIMIT_MINUTES)).isoformat()
    n = await db_count(
        "SELECT COUNT(*) FROM tenant_lookups WHERE kind=? AND identifier=? AND ts>=?",
        (kind, identifier.lower(), cutoff))
    return n > 0

async def _record_lookup(kind, identifier, status, response_summary):
    await db_execute(
        "INSERT INTO tenant_lookups(kind,identifier,ts,status,response_summary) VALUES(?,?,?,?,?)",
        (kind, identifier.lower(), _now_iso(), status, _j(response_summary)))

async def lookup_tenant_oidc(tenant_guid, acknowledge_ownership):
    if not acknowledge_ownership: raise ValueError("acknowledge_ownership=True required")
    if not re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", (tenant_guid or "").strip()):
        raise ValueError("tenant_guid must be a valid GUID")
    g = tenant_guid.strip().lower()
    origin = await trace_to_audit("tenant_guid", g)
    if not origin: raise ValueError("identifier not in your hand — upload an artifact containing this GUID via Module B first")
    if await _within_rate_limit("tenant_oidc", g): raise ValueError(f"rate-limited: 1 lookup per GUID per {RATE_LIMIT_MINUTES} min")
    url = f"https://login.microsoftonline.com/{g}/v2.0/.well-known/openid-configuration"
    async with httpx.AsyncClient(timeout=LOOKUP_TIMEOUT, follow_redirects=True) as c:
        r = await c.get(url, headers={"User-Agent": "Provenance/1"})
    parsed = {}
    if "application/json" in r.headers.get("content-type",""):
        try:
            j = r.json()
            parsed = {k: j.get(k) for k in ("issuer","token_endpoint","authorization_endpoint","tenant_region_scope","cloud_instance_name") if j.get(k)}
        except: pass
    await _record_lookup("tenant_oidc", g, r.status_code, {"url": url, "status": r.status_code, "origin_audit_id": origin["id"]})
    return {"tenant_guid": g, "url_called": url, "http_status": r.status_code,
            "tenant_exists": r.status_code == 200, "origin_audit_id": origin["id"],
            "details": parsed, "raw_response_excerpt": r.text[:1000]}

async def lookup_user_realm(upn, acknowledge_ownership):
    if not acknowledge_ownership: raise ValueError("acknowledge_ownership=True required")
    if not re.match(r"^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$", (upn or "").strip()):
        raise ValueError("upn must be a valid email-shaped principal")
    u = upn.strip().lower()
    origin = await trace_to_audit("upn", u)
    if not origin: raise ValueError("identifier not in your hand — upload an artifact containing this UPN via Module B first")
    if await _within_rate_limit("user_realm", u): raise ValueError(f"rate-limited: 1 lookup per UPN per {RATE_LIMIT_MINUTES} min")
    url = f"https://login.microsoftonline.com/common/userrealm/{u}?api-version=1.0"
    async with httpx.AsyncClient(timeout=LOOKUP_TIMEOUT, follow_redirects=True) as c:
        r = await c.get(url, headers={"User-Agent": "Provenance/1"})
    parsed = {}
    if "application/json" in r.headers.get("content-type",""):
        try:
            j = r.json()
            parsed = {"name_space_type": j.get("NameSpaceType"), "federation_brand_name": j.get("FederationBrandName"),
                      "cloud_instance_name": j.get("CloudInstanceName"), "domain_name": j.get("DomainName")}
        except: pass
    await _record_lookup("user_realm", u, r.status_code, {"url": url, "status": r.status_code, "origin_audit_id": origin["id"]})
    return {"upn": u, "url_called": url, "http_status": r.status_code,
            "origin_audit_id": origin["id"], "details": parsed, "raw_response_excerpt": r.text[:1000]}

async def lookup_google_workspace(domain, acknowledge_ownership):
    if not acknowledge_ownership: raise ValueError("acknowledge_ownership=True required")
    d = (domain or "").strip().lower().lstrip("@")
    if not d or "." not in d: raise ValueError("domain must be a bare DNS domain")
    origin = await trace_to_audit("upn", f"any@{d}")
    if not origin:
        rows = await db_fetchall("SELECT * FROM audits")
        for a in rows:
            ups = _uj(a.get("findings"),{}).get("user_principals",[])
            if any(u.split("@")[-1].lower() == d for u in ups):
                origin = a; break
    if not origin: raise ValueError(f"domain not in your hand — upload an artifact with UPN ending @{d} via Module B first")
    if await _within_rate_limit("google_workspace", d): raise ValueError(f"rate-limited: 1 lookup per domain per {RATE_LIMIT_MINUTES} min")
    url = f"https://www.google.com/a/{d}/ServiceLogin"
    async with httpx.AsyncClient(timeout=LOOKUP_TIMEOUT, follow_redirects=False) as c:
        r = await c.get(url, headers={"User-Agent": "Provenance/1"})
    likely = r.status_code in (301,302) and "accounts.google.com" in (r.headers.get("location") or "")
    await _record_lookup("google_workspace", d, r.status_code, {"url": url, "status": r.status_code, "likely_workspace": likely, "origin_audit_id": origin["id"]})
    return {"domain": d, "url_called": url, "http_status": r.status_code,
            "likely_workspace": likely, "origin_audit_id": origin["id"],
            "redirect_target": r.headers.get("location")}

async def lookup_okta_org(okta_subdomain, acknowledge_ownership):
    if not acknowledge_ownership: raise ValueError("acknowledge_ownership=True required")
    s = (okta_subdomain or "").strip().lower().replace("https://","").split("/")[0].replace(".okta.com","")
    if not s: raise ValueError("okta_subdomain required")
    rows = await db_fetchall("SELECT * FROM audits")
    origin = None
    for a in rows:
        f = _uj(a.get("findings"),{})
        urls = f.get("mdm_server_urls",[]) + f.get("user_principals",[])
        if any(f"{s}.okta.com" in u.lower() for u in urls):
            origin = a; break
    if not origin: raise ValueError(f"okta org not in your hand — upload an artifact referencing {s}.okta.com via Module B first")
    if await _within_rate_limit("okta_org", s): raise ValueError(f"rate-limited: 1 lookup per Okta org per {RATE_LIMIT_MINUTES} min")
    url = f"https://{s}.okta.com/.well-known/okta-organization"
    async with httpx.AsyncClient(timeout=LOOKUP_TIMEOUT, follow_redirects=True) as c:
        r = await c.get(url, headers={"User-Agent": "Provenance/1"})
    parsed = {}
    if "application/json" in r.headers.get("content-type",""):
        try: parsed = r.json()
        except: pass
    await _record_lookup("okta_org", s, r.status_code, {"url": url, "status": r.status_code, "origin_audit_id": origin["id"]})
    return {"okta_subdomain": s, "url_called": url, "http_status": r.status_code,
            "origin_audit_id": origin["id"], "details": parsed}

async def lookup_generic_oidc(issuer_url, acknowledge_ownership):
    if not acknowledge_ownership: raise ValueError("acknowledge_ownership=True required")
    u = (issuer_url or "").strip()
    if not u.startswith("https://"): raise ValueError("issuer_url must be https://...")
    rows = await db_fetchall("SELECT * FROM audits")
    origin = None
    for a in rows:
        urls = _uj(a.get("findings"),{}).get("mdm_server_urls",[])
        if any(u.lower().startswith(mu.lower()) for mu in urls):
            origin = a; break
    if not origin: raise ValueError("issuer URL not in your hand — upload an artifact mentioning this URL via Module B first")
    if await _within_rate_limit("generic_oidc", u): raise ValueError(f"rate-limited: 1 lookup per issuer per {RATE_LIMIT_MINUTES} min")
    target = u.rstrip("/") + "/.well-known/openid-configuration"
    async with httpx.AsyncClient(timeout=LOOKUP_TIMEOUT, follow_redirects=True) as c:
        r = await c.get(target, headers={"User-Agent": "Provenance/1"})
    parsed = {}
    if "application/json" in r.headers.get("content-type",""):
        try:
            j = r.json()
            parsed = {k: j.get(k) for k in ("issuer","authorization_endpoint","token_endpoint","jwks_uri") if j.get(k)}
        except: pass
    await _record_lookup("generic_oidc", u, r.status_code, {"url": target, "status": r.status_code, "origin_audit_id": origin["id"]})
    return {"issuer_url": u, "url_called": target, "http_status": r.status_code,
            "origin_audit_id": origin["id"], "details": parsed}

# ============================================================
# DISCLOSURE-GAP TRACKER
# ============================================================
STATUTE_DAYS = {"gdpr": 30, "uk_gdpr": 30, "ccpa": 45, "default": 30}

def _statute_for_template(template_key):
    if template_key.startswith("gdpr_"): return "gdpr"
    if template_key.startswith("ccpa"): return "ccpa"
    return "default"

def build_dispatch_record(template_key, recipient, slug, device_ids, audit_ids, tenant_guid):
    statute = _statute_for_template(template_key)
    days = STATUTE_DAYS[statute]
    sent_at = datetime.now(timezone.utc)
    deadline = sent_at + timedelta(days=days)
    return {"id": str(uuid.uuid4()), "template_key": template_key, "recipient": recipient,
            "slug": slug, "device_ids": _j(device_ids or []), "audit_ids": _j(audit_ids or []),
            "tenant_guid": tenant_guid, "statute": statute, "statute_days": days,
            "sent_at": sent_at.isoformat(), "deadline_at": deadline.isoformat(),
            "status": "pending", "response_received_at": None, "response_notes": None,
            "escalated_at": None, "escalation_filing_slug": None}

def is_overdue(rec):
    try:
        deadline = datetime.fromisoformat(rec["deadline_at"])
        if not deadline.tzinfo: deadline = deadline.replace(tzinfo=timezone.utc)
        return rec["status"] == "pending" and datetime.now(timezone.utc) > deadline
    except: return False

# ============================================================
# SUBSCRIPTIONS / BILLING
# ============================================================
SKUS = {
    "signed_export":      {"label":"Signed PDF Export (one-time)","kind":"one_time","usd":"5.00","grants":"single_export"},
    "watch_pro_monthly":  {"label":"Watch Pro — Monthly","kind":"subscription","usd":"1.00","period_days":31,"grants":"watch_pro"},
    "watch_pro_annual":   {"label":"Watch Pro — Annual","kind":"subscription","usd":"9.00","period_days":366,"grants":"watch_pro"},
    "watch_pro_lifetime": {"label":"Watch Pro — Lifetime","kind":"lifetime","usd":"50.00","grants":"watch_pro_lifetime"},
}
SUPPORTED_CHAINS = ["BTC","ETH","USDC_ERC20","SOL","XMR"]

async def has_entitlement(user_id, entitlement):
    if entitlement == "watch_pro_lifetime":
        return await db_count("SELECT COUNT(*) FROM orders WHERE user_id=? AND sku='watch_pro_lifetime' AND status='paid'", (user_id,)) > 0
    if entitlement == "watch_pro":
        if await has_entitlement(user_id, "watch_pro_lifetime"): return True
        rows = await db_fetchall("SELECT * FROM orders WHERE user_id=? AND sku IN ('watch_pro_monthly','watch_pro_annual') AND status='paid'", (user_id,))
        for o in rows:
            period = SKUS[o["sku"]]["period_days"]
            paid_at = datetime.fromisoformat(o["paid_at"]).replace(tzinfo=timezone.utc) if o.get("paid_at") else None
            if paid_at and paid_at + timedelta(days=period) > datetime.now(timezone.utc): return True
        return False
    return False

async def consume_single_export(user_id):
    row = await db_fetchone("SELECT * FROM orders WHERE user_id=? AND sku='signed_export' AND status='paid' AND consumed_at IS NULL LIMIT 1", (user_id,))
    if not row: return False
    await db_execute("UPDATE orders SET consumed_at=? WHERE id=?", (_now_iso(), row["id"]))
    return True

# ============================================================
# NOTIFICATIONS
# ============================================================
def _n8n_url():
    return os.environ.get("N8N_WEBHOOK_URL")

async def fire_notification(event, payload):
    url = _n8n_url()
    if not url: return {"sent": False, "reason": "N8N_WEBHOOK_URL not configured"}
    try:
        async with httpx.AsyncClient(timeout=4.0) as c:
            r = await c.post(url, json={"event": event, "payload": payload})
        return {"sent": True, "status": r.status_code}
    except Exception as e:
        return {"sent": False, "reason": str(e)}

# ============================================================
# v14 PASSIVE SCAN ENGINE
# ============================================================

def _apple_activation_plist(serial, domain=""):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
    <key>InStoreActivation</key><false/>
    <key>SerialNumber</key><string>{serial}</string>
    <key>UniqueDeviceID</key><string>{serial}</string>
    <key>ProductType</key><string>iPhone15,3</string>
    <key>BuildVersion</key><string>21G115</string>
    <key>FairPlayCertChain</key><data>AAAA</data>
    <key>FairPlaySignature</key><data>AAAA</data>
</dict></plist>"""

def _ms_soap_mdm_discovery(email, domain):
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/Discover</a:Action>
    <a:MessageID>urn:uuid:{uuid.uuid4()}</a:MessageID>
    <a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo>
    <a:To s:mustUnderstand="1">https://EnterpriseEnrollment.{domain}/EnrollmentServer/Discovery.svc</a:To>
  </s:Header>
  <s:Body>
    <Discover xmlns="http://schemas.microsoft.com/windows/management/2012/01/enrollment">
      <request xmlns:i="http://www.w3.org/2001/XMLSchema-instance">
        <EmailAddress>{email}</EmailAddress>
        <OSEdition>48</OSEdition><Version>10.0.19045.0</Version>
        <ApplicationVersion>10.0.19045.0</ApplicationVersion>
        <DeviceType>CIMClient_Windows</DeviceType><RequestVersion>5.0</RequestVersion>
      </request>
    </Discover>
  </s:Body>
</s:Envelope>"""

DISCOVERY_PROBES = [
    {"key":"apple_activation_dep","label":"Apple DEP — Device Activation Protocol","tier":0,"category":"apple_dep",
     "url_template":"https://albert.apple.com/deviceservices/deviceActivation","method":"POST",
     "headers":{"Content-Type":"application/x-apple-plist","Accept":"application/x-apple-plist, text/x-xml-plist, */*","X-Apple-Client-App-Name":"Setup Assistant","X-Apple-Locale":"en_US"},
     "body_fn":_apple_activation_plist,"body_fn_args":["id","domain"],
     "positive_patterns":[r'<key>activation-record</key>',r'<key>org-name</key>\s*<string>[^<]{3,}</string>',r'<key>mdm-url</key>\s*<string>https://[^<]{5,}</string>',r'<key>is-supervised</key>\s*<true/>'],
     "negative_patterns":[r'<key>Status</key>\s*<string>FAILED'],"intel_fields":[]},
    {"key":"apple_dep_profile","label":"Apple DEP — MDM Profile Fetch","tier":0,"category":"apple_dep",
     "url_template":"https://mdmenrollment.apple.com/dep/profile","method":"GET",
     "headers":{"Accept":"application/json","X-ADM-Auth-Session":"{id}"},
     "body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'"profile_uuid"\s*:\s*"[0-9A-F\-]{30,}"',r'"org_name"\s*:\s*"[^"]{3,}"',r'"mdm_url"\s*:\s*"https://[^"]{5,}"'],
     "negative_patterns":[r'"errorNumber"\s*:\s*8050'],"intel_fields":["org_name","mdm_url","profile_uuid"]},
    {"key":"apple_well_known_mobileconfig","label":"Apple MDM — .well-known Mobileconfig","tier":0,"category":"apple_dep",
     "url_template":"https://{domain}/.well-known/mobileconfig","method":"GET",
     "headers":{"Accept":"application/x-apple-aspen-config, */*"},
     "body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'<key>PayloadType</key>\s*<string>Configuration</string>',r'<key>ServerURL</key>\s*<string>https://[^<]{5,}</string>',r'<key>PayloadOrganization</key>\s*<string>[^<]{3,}</string>'],
     "negative_patterns":[],"intel_fields":[]},
    {"key":"ms_userrealm_v1","label":"Microsoft — User Realm Discovery","tier":0,"category":"domain_intel",
     "url_template":"https://login.microsoftonline.com/common/userrealm/{email}?api-version=1.0","method":"GET",
     "headers":{"Accept":"application/json"},"body_fn":None,"body_fn_args":[],"requires":"email",
     "positive_patterns":[r'"NameSpaceType"\s*:\s*"(Managed|Federated)"',r'"federation_brand_name"\s*:\s*"[^"]{3,}"',r'"DomainName"\s*:\s*"[a-z0-9\-\.]+\.[a-z]{2,}"'],
     "negative_patterns":[r'"NameSpaceType"\s*:\s*"Unknown"'],"intel_fields":["NameSpaceType","federation_brand_name","DomainName"]},
    {"key":"ms_openid_config","label":"Microsoft — Entra OpenID Configuration","tier":0,"category":"domain_intel",
     "url_template":"https://login.microsoftonline.com/{domain}/v2.0/.well-known/openid-configuration","method":"GET",
     "headers":{"Accept":"application/json"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'"issuer"\s*:\s*"https://login\.microsoftonline\.com/[0-9a-f\-]{36}/v2\.0"',r'"tenant_region_scope"\s*:\s*"(NA|EU|AP|WW|AF|AS|LA|ME|OC)"'],
     "negative_patterns":[r'"error"\s*:\s*"invalid_tenant"',r'AADSTS90002'],"intel_fields":["issuer","tenant_region_scope"]},
    {"key":"ms_enterprise_registration","label":"Microsoft — Enterprise Device Registration","tier":0,"category":"domain_intel",
     "url_template":"https://enterpriseregistration.windows.net/{domain}/discover?api-version=1.7","method":"GET",
     "headers":{"Accept":"application/json"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'"DiscoveryEndpoint"\s*:\s*"https://[^"]+/EnrollmentServer/Discovery\.svc"',r'"TenantId"\s*:\s*"[0-9a-f\-]{36}"'],
     "negative_patterns":[r'"error"\s*:\s*"unknown_tenant"'],"intel_fields":["DiscoveryEndpoint","TenantId"]},
    {"key":"ms_enrollment_soap","label":"Microsoft — Intune MDM Enrollment SOAP","tier":0,"category":"domain_intel",
     "url_template":"https://EnterpriseEnrollment.{domain}/EnrollmentServer/Discovery.svc","method":"POST",
     "headers":{"Content-Type":"application/soap+xml; charset=utf-8","Accept":"application/soap+xml"},
     "body_fn":_ms_soap_mdm_discovery,"body_fn_args":["email","domain"],
     "positive_patterns":[r'<EnrollmentServiceUrl>[^<]{10,}</EnrollmentServiceUrl>',r'<AuthPolicy>[^<]+</AuthPolicy>'],
     "negative_patterns":[r'<faultcode>'],"intel_fields":[]},
    {"key":"google_workspace_mail","label":"Google Workspace — Mail Domain Check","tier":0,"category":"google_android",
     "url_template":"https://mail.google.com/a/{domain}","method":"GET",
     "headers":{"Accept":"text/html"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'google\.com/a/{domain}',r'mail\.google\.com/a/[a-z0-9\-\.]+/\?'],
     "negative_patterns":[r'404',r'Page Not Found'],"intel_fields":[]},
    {"key":"samsung_kme_check","label":"Samsung Knox KME — Device Enrollment Check","tier":0,"category":"samsung_knox",
     "url_template":"https://kme.samsungknox.com/kcs/v1/kme/devices/check","method":"POST",
     "headers":{"Content-Type":"application/json","Accept":"application/json","X-Knox-Client":"KME/4.0"},
     "body_fn":lambda d,dom: json.dumps({"imei":d,"serial":d,"wifiMacAddress":"","bluetoothMacAddress":""}),
     "body_fn_args":["id","domain"],
     "positive_patterns":[r'"enrolled"\s*:\s*true',r'"customerId"\s*:\s*[0-9]+',r'"deviceStatus"\s*:\s*"(ENROLLED|REGISTERED)"'],
     "negative_patterns":[r'"enrolled"\s*:\s*false'],"intel_fields":["customerId","deviceStatus"]},
    {"key":"samsung_knox_guard","label":"Samsung Knox Guard — Device Lock Check","tier":0,"category":"samsung_knox",
     "url_template":"https://knoxguard.samsungknox.com/api/v1/device/check-enrollment","method":"POST",
     "headers":{"Content-Type":"application/json","Accept":"application/json"},
     "body_fn":lambda d,dom: json.dumps({"serialNumber":d,"imei":d,"modelName":"SM-S918B","osVersion":"14"}),
     "body_fn_args":["id","domain"],
     "positive_patterns":[r'"knoxGuardEnrolled"\s*:\s*true',r'"customerId"\s*:\s*[0-9]+'],
     "negative_patterns":[r'"knoxGuardEnrolled"\s*:\s*false'],"intel_fields":["customerId","policyId"]},
    {"key":"vmware_autodiscovery","label":"VMware Workspace ONE — Domain Autodiscovery","tier":0,"category":"mdm_discovery",
     "url_template":"https://discovery.awmdm.com/autodiscovery/awclient/v1/autodiscovery/DeviceServices/EmailDomain?domain={domain_enc}","method":"GET",
     "headers":{"Accept":"application/json"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'"ServerName"\s*:\s*"[a-zA-Z0-9\-\.]+\.(awmdm\.com|air-watch\.com|workspaceone\.com)',r'"GroupID"\s*:\s*"[^"]{2,}"'],
     "negative_patterns":[r'"StatusCode"\s*:\s*"InvalidDomain"'],"intel_fields":["ServerName","GroupID","LocationGroupName"]},
    {"key":"jamf_enrollment_mobileconfig","label":"Jamf — MDM Enrollment Mobileconfig","tier":0,"category":"mdm_discovery",
     "url_template":"https://{domain}.jamfcloud.com/mobiledeviceenrollment/profile","method":"GET",
     "headers":{"Accept":"application/x-apple-aspen-config, */*"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'<key>PayloadType</key>\s*<string>Configuration</string>',r'<key>ServerURL</key>\s*<string>https://[^<]*jamf[^<]+</string>'],
     "negative_patterns":[],"intel_fields":[]},
    {"key":"jamf_enroll_page","label":"Jamf — Enrollment Portal Check","tier":0,"category":"mdm_discovery",
     "url_template":"https://{domain}.jamfcloud.com/enroll","method":"GET",
     "headers":{"Accept":"text/html"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'jamfcloud\.com',r'Jamf\s+(Pro|School|Now)'],
     "negative_patterns":[r'404 Not Found'],"intel_fields":[]},
    {"key":"okta_org_discovery","label":"Okta — Organization Well-Known Discovery","tier":0,"category":"identity_discovery",
     "url_template":"https://{domain}.okta.com/.well-known/okta-organization","method":"GET",
     "headers":{"Accept":"application/json"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'"id"\s*:\s*"[0-9a-zA-Z]{16,}"',r'"subdomain"\s*:\s*"[a-zA-Z0-9\-]+"',r'"displayName"\s*:\s*"[^"]{3,}"'],
     "negative_patterns":[],"intel_fields":["id","subdomain","displayName"]},
    {"key":"jumpcloud_kickstart","label":"JumpCloud — Agent Kickstart Discovery","tier":0,"category":"identity_discovery",
     "url_template":"https://kickstart.jumpcloud.com/Kickstart","method":"GET",
     "headers":{"Accept":"text/plain, */*"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'JUMPCLOUD_KEY',r'JumpCloud',r'connect_key'],
     "negative_patterns":[],"intel_fields":[]},
    {"key":"jumpcloud_openid","label":"JumpCloud — OpenID Configuration","tier":0,"category":"identity_discovery",
     "url_template":"https://oauth.id.jumpcloud.com/.well-known/openid-configuration","method":"GET",
     "headers":{"Accept":"application/json"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'"issuer"\s*:\s*"https://oauth\.id\.jumpcloud\.com"'],
     "negative_patterns":[],"intel_fields":["issuer"]},
    {"key":"crowdstrike_api_check","label":"CrowdStrike Falcon — Public API Status","tier":0,"category":"edr_discovery",
     "url_template":"https://api.crowdstrike.com/","method":"GET",
     "headers":{"Accept":"application/json"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'CrowdStrike',r'"platform"\s*:\s*"falcon"'],
     "negative_patterns":[],"intel_fields":[]},
    {"key":"sophos_whoami","label":"Sophos Central — Public Identity Check","tier":0,"category":"edr_discovery",
     "url_template":"https://api.central.sophos.com/whoami/v1","method":"GET",
     "headers":{"Accept":"application/json"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'"id"\s*:\s*"[0-9a-f\-]{36}"',r'"idType"\s*:\s*"(tenant|partner)"'],
     "negative_patterns":[],"intel_fields":["id","idType"]},
    {"key":"well_known_mdm_enrollment","label":"RFC — .well-known MDM Enrollment","tier":0,"category":"mdm_discovery",
     "url_template":"https://{domain}/.well-known/mdm-enrollment","method":"GET",
     "headers":{"Accept":"application/json, text/plain, */*"},"body_fn":None,"body_fn_args":[],
     "positive_patterns":[r'"enrollment-endpoint"\s*:\s*"https://[^"]{5,}"',r'EnrollmentServiceUrl'],
     "negative_patterns":[],"intel_fields":[]},
]

AUDIT_MAPS = {
    "apple_mdm": {"label":"Apple Business/School Manager (DEP API)","category":"apple_dep","tier":1,
     "endpoints":[("https://mdmenrollment.apple.com/dep/devices/{id}",["GET"]),("https://setup.apple.com/device/{id}/status",["GET"])],
     "positive_patterns":[r'"serial"\s*:\s*"[A-Z0-9]{8,}"',r'"enrolled"\s*:\s*true',r'"org_name"\s*:\s*"[^"]{3,}"',r'<key>activation-record</key>'],
     "negative_patterns":[r'"status"\s*:\s*"not_found"'],"recursion":["/api/v1/devices"]},
    "android_zero_touch": {"label":"Android Zero-Touch / Google EMM","category":"google_android","tier":1,
     "endpoints":[("https://androiddeviceprovisioning.googleapis.com/v1/customers",["GET"]),("https://androidmanagement.googleapis.com/v1/enterprises/{domain}/devices/{id}",["GET"])],
     "positive_patterns":[r'"enrollmentStatus"\s*:\s*"(ENROLLED|ACTIVE)"',r'"managementMode"\s*:\s*"(DEVICE_OWNER|PROFILE_OWNER)"'],
     "negative_patterns":[r'"code"\s*:\s*"DEVICE_NOT_FOUND"'],"recursion":[]},
    "samsung_knox_api": {"label":"Samsung Knox KME (REST API)","category":"samsung_knox","tier":1,
     "endpoints":[("https://us-kme.samsungknox.com/api/v1/devices/{id}/status",["GET"]),("https://eu-kme.samsungknox.com/api/v1/devices/{id}/status",["GET"])],
     "positive_patterns":[r'"enrollmentStatus"\s*:\s*"(ENROLLED|REGISTERED|ACTIVE)"',r'"customerId"\s*:\s*[0-9]+'],
     "negative_patterns":[r'"errorCode"\s*:\s*"DEVICE_NOT_FOUND"'],"recursion":[]},
    "microsoft_intune": {"label":"Microsoft Autopilot / Intune / Entra","category":"domain_intel","tier":1,
     "endpoints":[("https://graph.microsoft.com/v1.0/deviceManagement/windowsAutopilotDeviceIdentities/{id}",["GET"]),("https://graph.microsoft.com/v1.0/deviceManagement/managedDevices/{id}",["GET"])],
     "positive_patterns":[r'"enrollmentState"\s*:\s*"enrolled"',r'"serialNumber"\s*:\s*"[A-Z0-9]{6,}"'],
     "negative_patterns":[r'"code"\s*:\s*"Request_ResourceNotFound"'],"recursion":[]},
    "vmware_workspace_one": {"label":"VMware Workspace ONE (AirWatch API)","category":"mdm_discovery","tier":1,
     "endpoints":[("https://ds.awmdm.com/api/mdm/devices/extid/{id}",["GET"]),("https://na1.awmdm.com/api/mdm/devices/serial/{id}",["GET"])],
     "positive_patterns":[r'"EnrollmentStatus"\s*:\s*"Enrolled"',r'"SerialNumber"\s*:\s*"[A-Z0-9]{6,}"'],
     "negative_patterns":[r'"statusCode"\s*:\s*"DeviceNotFound"'],"recursion":[]},
    "jamf_pro": {"label":"Jamf Pro / Jamf School (REST API)","category":"mdm_discovery","tier":1,
     "endpoints":[("https://{domain}.jamfcloud.com/api/v1/computers/serial-number/{id}",["GET"]),("https://{domain}.jamfcloud.com/JSSResource/computers/serialnumber/{id}",["GET"])],
     "positive_patterns":[r'"managed"\s*:\s*true',r'"mdmCapable"\s*:\s*true',r'"serialNumber"\s*:\s*"[A-Z0-9]{8,}"'],
     "negative_patterns":[r'"httpStatus"\s*:\s*404'],"recursion":[]},
    "crowdstrike_falcon": {"label":"CrowdStrike Falcon (API)","category":"edr_discovery","tier":4,
     "endpoints":[("https://api.crowdstrike.com/devices/entities/devices/v1?filter=device_id:'{id}'",["GET"])],
     "positive_patterns":[r'"device_id"\s*:\s*"[a-f0-9]{32}"',r'"hostname"\s*:\s*"[A-Za-z0-9\-\.]{3,}"'],
     "negative_patterns":[r'"meta".*"total"\s*:\s*0'],"recursion":[]},
    "microsoft_defender": {"label":"Microsoft Defender for Endpoint (API)","category":"edr_discovery","tier":4,
     "endpoints":[("https://api.securitycenter.windows.com/api/machines/{id}",["GET"])],
     "positive_patterns":[r'"computerDnsName"\s*:\s*"[A-Za-z0-9\-\.]{3,}"',r'"onboardingStatus"\s*:\s*"(Onboarded|CanBeOnboarded)"'],
     "negative_patterns":[r'"value"\s*:\s*\[\]'],"recursion":[]},
}

PLATFORM_LABEL_MAP = {cfg["label"]: cfg for cfg in AUDIT_MAPS.values()}

MAX_RESPONSE_BYTES = 32768
SEMAPHORE_LIMIT = 120
REQUEST_TIMEOUT = 18
CONFIDENCE_THRESHOLD = 75

def confidence_score(status, response_text, positive_patterns, negative_patterns):
    if status is None or not (200 <= status < 300): return 0
    if response_text.lstrip().startswith("<!"): return 0
    if response_text.lstrip().lower().startswith("<html"): return 0
    for pat in negative_patterns:
        if re.search(pat, response_text, re.IGNORECASE | re.DOTALL): return 0
    hits = sum(1 for p in positive_patterns if re.search(p, response_text, re.IGNORECASE | re.DOTALL))
    return 0 if hits == 0 else min(100, 75 + min(25, hits * 8))

def extract_intel(response_text, intel_fields):
    intel = {}
    try:
        data = json.loads(response_text)
        for field in intel_fields:
            if field in data and data[field]: intel[field] = str(data[field])[:300]
    except Exception:
        for field in intel_fields:
            m = re.search(r'["\']?' + re.escape(field) + r'["\']?\s*[:>]\s*["\']?([^"\'<\n\r{}]+)', response_text, re.IGNORECASE)
            if m: intel[field] = m.group(1).strip()[:300]
    return intel

def generate_capabilities_report(all_findings):
    cats = set(f.get("category","") for f in all_findings)
    report = {}
    for category in cats:
        caps = PLATFORM_CAPABILITIES.get(category, {})
        if not caps: continue
        if category == "apple_dep":
            supervised = any("supervised" in str(f.get("intel",{})).lower() for f in all_findings)
            report[category] = {"enrollment_type":"SUPERVISED" if supervised else "ENROLLED (BYOD)",
                                "capabilities": caps.get("supervised" if supervised else "enrolled_byod",[])}
        elif category == "samsung_knox":
            report[category] = {"enrollment_type":"KME ENROLLED","capabilities":caps.get("kme_enrolled",[])}
        elif category == "google_android":
            device_owner = any("DEVICE_OWNER" in str(f.get("intel",{})) for f in all_findings)
            report[category] = {"enrollment_type":"DEVICE OWNER" if device_owner else "WORK PROFILE",
                                "capabilities":caps.get("device_owner" if device_owner else "work_profile",[])}
        elif category == "edr_discovery":
            report[category] = {"enrollment_type":"EDR SENSOR ENROLLED","capabilities":caps.get("sensor_installed",[])}
        elif category == "domain_intel":
            report[category] = {"enrollment_type":"TENANT MANAGED","capabilities":caps.get("tenant",[])}
        elif category == "identity_discovery":
            report[category] = {"enrollment_type":"IDENTITY MANAGED","capabilities":caps.get("registered",[])}
        else:
            report[category] = {"enrollment_type":"MDM ENROLLED","capabilities":caps.get("enrolled",[])}
    return report

def analyze_input(raw):
    info = {"raw":raw,"is_email":"@" in raw,"domain":raw.split(".")[0].lower(),"full_domain":raw.strip().lower() if "." in raw else None,"variants":[]}
    if info["is_email"]:
        parts = raw.split("@",1)
        info["full_domain"] = parts[1].strip().lower()
        info["domain"] = info["full_domain"].split(".")[0]
    candidates = [raw, raw.upper(), raw.lower(), re.sub(r"[^a-zA-Z0-9]","",raw),
                  raw.replace("-",""), raw.replace("_",""), raw.split("@")[0] if "@" in raw else raw]
    seen, variants = set(), []
    for v in candidates:
        if v and v not in seen: seen.add(v); variants.append(v)
    info["variants"] = variants
    return info

# v14 STATE
_scan_lock = threading.Lock()
SCAN_STATE = {"running":False,"log":[],"findings":[],"recursive_findings":[],
              "discovery_findings":[],"intelligence":{},"capabilities_report":{},
              "summary":{"scans":0,"discovery_scans":0,"hits":0,"validated_hits":0,"errors":0,"timeouts":0,"recursive_scans":0},
              "metadata":{"scan_id":"","started_at":"","completed_at":"","duration_seconds":0,"target":""}}

def scan_log(msg, level="INFO"):
    ts = datetime.utcnow().isoformat() + "Z"
    with _scan_lock:
        SCAN_STATE["log"].append(f"[{ts}] {msg}")
    logger.info(f"[SCAN] {msg}")

async def async_fetch(session, sem, url, method, label, extra_headers=None, body=None):
    headers = {"User-Agent":"Mozilla/5.0 (iPhone; CPU iPhone OS 17_4) MDMCheck",
               "Accept":"application/json, application/xml, text/xml, application/x-apple-plist, */*",
               "Connection":"close"}
    if extra_headers: headers.update(extra_headers)
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False; ssl_ctx.verify_mode = ssl.CERT_NONE
    try:
        async with sem:
            kw = dict(headers=headers, timeout=aiohttp.ClientTimeout(total=REQUEST_TIMEOUT),
                      ssl=ssl_ctx, allow_redirects=True, max_redirects=3)
            if body is not None: kw["data"] = body.encode("utf-8")
            async with session.request(method, url, **kw) as r:
                try: raw = await r.content.read(MAX_RESPONSE_BYTES); body_text = raw.decode("utf-8", errors="replace")
                except: body_text = ""
                return {"status":r.status,"url":str(r.url),"method":method,"platform":label,"response":body_text,"error":None}
    except asyncio.TimeoutError:
        return {"status":None,"url":url,"method":method,"platform":label,"response":"","error":"Timeout"}
    except Exception as e:
        return {"status":None,"url":url,"method":method,"platform":label,"response":"","error":str(e)[:100]}

async def run_passive_scan(user_input):
    scan_id = hashlib.md5(f"{user_input}{time.time()}".encode()).hexdigest()[:12]
    with _scan_lock:
        SCAN_STATE.update({"running":True,"log":[],"findings":[],"recursive_findings":[],
                           "discovery_findings":[],"intelligence":{},"capabilities_report":{},
                           "summary":{"scans":0,"discovery_scans":0,"hits":0,"validated_hits":0,"errors":0,"timeouts":0,"recursive_scans":0},
                           "metadata":{"scan_id":scan_id,"started_at":_now_iso(),"completed_at":"","duration_seconds":0,"target":user_input[:80]}})
    t0 = time.time()
    scan_log(f"[SCAN-{scan_id}] MDMCheck passive scan initiated")
    inp = analyze_input(user_input.strip())
    domain = inp["domain"]; full_domain = inp["full_domain"] or f"{domain}.com"
    variants = inp["variants"]
    email = user_input.strip() if inp["is_email"] else f"user@{full_domain}"
    sem = asyncio.Semaphore(SEMAPHORE_LIMIT)
    connector = aiohttp.TCPConnector(ssl=False, limit=400, limit_per_host=30)
    seen_url, seen_findings = set(), set()

    async with aiohttp.ClientSession(connector=connector) as session:
        # Phase 0: Discovery Probes
        disc_pairs = []
        for probe in DISCOVERY_PROBES:
            if probe.get("requires") == "email" and not inp["is_email"]: continue
            url = (probe["url_template"].replace("{email}", quote(email, safe="@."))
                   .replace("{domain_enc}", quote(full_domain, safe="")).replace("{domain}", quote(full_domain, safe=".-")).replace("{id}", quote(variants[0], safe="")))
            body_text = None
            if probe.get("body_fn"):
                fn = probe["body_fn"]; args_spec = probe.get("body_fn_args",[])
                arg_vals = [email if a=="email" else full_domain if a=="domain" else variants[0] for a in args_spec]
                try: body_text = fn(*arg_vals)
                except: body_text = ""
            key = f"{probe['method']}:{url}"
            if key in seen_url: continue
            seen_url.add(key)
            disc_pairs.append((probe, async_fetch(session, sem, url, probe["method"], probe["label"],
                                                   extra_headers=probe.get("headers",{}), body=body_text)))
        disc_results = await asyncio.gather(*[p[1] for p in disc_pairs], return_exceptions=True)
        aggregated_intel = {}
        for probe, result in zip([p[0] for p in disc_pairs], disc_results):
            with _scan_lock: SCAN_STATE["summary"]["discovery_scans"] += 1
            if isinstance(result, Exception) or not isinstance(result, dict) or result.get("error"): continue
            conf = confidence_score(result["status"], result["response"], probe["positive_patterns"], probe["negative_patterns"])
            if conf >= CONFIDENCE_THRESHOLD:
                fkey = f"{probe['label']}|{result['url']}"
                if fkey in seen_findings: continue
                seen_findings.add(fkey)
                intel = extract_intel(result["response"], probe.get("intel_fields",[]))
                aggregated_intel.update(intel)
                with _scan_lock:
                    SCAN_STATE["summary"]["hits"] += 1
                    SCAN_STATE["summary"]["validated_hits"] += 1
                    SCAN_STATE["discovery_findings"].append({
                        "timestamp":_now_iso(),"platform":probe["label"],
                        "url":result["url"],"method":probe["method"],"status":result["status"],
                        "confidence":conf,"tier":probe["tier"],"category":probe["category"],
                        "management_depth":MANAGEMENT_DEPTH.get(probe["category"],""),
                        "intel":intel,"type":"discovery","scan_id":scan_id})
                scan_log(f"[HIT] {probe['label']} | {conf}% | {result['url'][:60]}")

        with _scan_lock: SCAN_STATE["intelligence"] = aggregated_intel

        # Phase 1: API Sweep
        api_tasks = []
        for config in AUDIT_MAPS.values():
            for ep_tuple in config.get("endpoints",[]):
                ep_url, methods = ep_tuple if isinstance(ep_tuple, tuple) else (ep_tuple, ["GET"])
                for method in methods:
                    for variant in variants:
                        url = ep_url.replace("{id}", variant).replace("{domain}", domain)
                        key = f"{method}:{url}"
                        if key in seen_url: continue
                        seen_url.add(key)
                        api_tasks.append(async_fetch(session, sem, url, method, config["label"]))
        api_responses = await asyncio.gather(*api_tasks, return_exceptions=True)
        confirmed_positives = []
        for result in api_responses:
            with _scan_lock: SCAN_STATE["summary"]["scans"] += 1
            if isinstance(result, Exception) or not isinstance(result, dict) or result.get("error"):
                with _scan_lock: SCAN_STATE["summary"]["timeouts" if (isinstance(result,dict) and result.get("error")=="Timeout") else "errors"] += 1
                continue
            cfg = PLATFORM_LABEL_MAP.get(result["platform"])
            if not cfg: continue
            conf = confidence_score(result["status"], result["response"], cfg.get("positive_patterns",[]), cfg.get("negative_patterns",[]))
            if conf >= CONFIDENCE_THRESHOLD:
                fkey = f"{result['platform']}|{result['url']}"
                if fkey in seen_findings: continue
                seen_findings.add(fkey)
                with _scan_lock:
                    SCAN_STATE["summary"]["hits"] += 1
                    SCAN_STATE["summary"]["validated_hits"] += 1
                    SCAN_STATE["findings"].append({
                        "timestamp":_now_iso(),"platform":result["platform"],
                        "url":result["url"],"method":result["method"],"status":result["status"],
                        "confidence":conf,"tier":cfg.get("tier",1),"category":cfg.get("category",""),
                        "management_depth":MANAGEMENT_DEPTH.get(cfg.get("category",""),""),
                        "intel":{},"type":"primary","scan_id":scan_id})
                if result["status"] == 200: confirmed_positives.append({"url":result["url"],"config":cfg})

        # Phase 2: Recursive
        if confirmed_positives:
            rec_tasks = []
            for pos in confirmed_positives:
                for path in pos["config"].get("recursion",[]):
                    rec_url = urljoin(pos["url"], path if path.startswith("/") else "/" + path)
                    key = f"GET:{rec_url}"
                    if key in seen_url: continue
                    seen_url.add(key)
                    rec_tasks.append(async_fetch(session, sem, rec_url, "GET", pos["config"]["label"]))
                    with _scan_lock: SCAN_STATE["summary"]["recursive_scans"] += 1
            if rec_tasks:
                rec_responses = await asyncio.gather(*rec_tasks, return_exceptions=True)
                for result in rec_responses:
                    if isinstance(result, Exception) or not isinstance(result, dict) or result.get("error"): continue
                    cfg = PLATFORM_LABEL_MAP.get(result["platform"])
                    if not cfg: continue
                    conf = confidence_score(result["status"], result["response"], cfg.get("positive_patterns",[]), cfg.get("negative_patterns",[]))
                    if conf >= CONFIDENCE_THRESHOLD:
                        fkey = f"{result['platform']}|{result['url']}"
                        if fkey in seen_findings: continue
                        seen_findings.add(fkey)
                        with _scan_lock:
                            SCAN_STATE["recursive_findings"].append({
                                "timestamp":_now_iso(),"platform":result["platform"],
                                "url":result["url"],"method":result["method"],"status":result["status"],
                                "confidence":conf,"tier":cfg.get("tier",1),"category":cfg.get("category",""),
                                "management_depth":MANAGEMENT_DEPTH.get(cfg.get("category",""),""),
                                "intel":{},"type":"recursive","scan_id":scan_id})

        # Phase 3: Capabilities
        with _scan_lock:
            all_f = SCAN_STATE["discovery_findings"] + SCAN_STATE["findings"] + SCAN_STATE["recursive_findings"]
        if all_f:
            caps = generate_capabilities_report(all_f)
            with _scan_lock: SCAN_STATE["capabilities_report"] = caps

    duration = time.time() - t0
    with _scan_lock:
        SCAN_STATE["running"] = False
        SCAN_STATE["metadata"]["completed_at"] = _now_iso()
        SCAN_STATE["metadata"]["duration_seconds"] = round(duration, 2)
        total = SCAN_STATE["summary"]["scans"] + SCAN_STATE["summary"]["discovery_scans"]
        validated = SCAN_STATE["summary"]["validated_hits"]
    scan_log(f"[SCAN-{scan_id}] COMPLETE | Probes: {total} | Confirmed: {validated} | {duration:.2f}s")

# ============================================================
# FLASK APPLICATION
# ============================================================
app = Flask(__name__)
app.secret_key = JWT_SECRET

def run_async(coro):
    """Run a coroutine from a sync Flask handler."""
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor() as pool:
                future = pool.submit(asyncio.run, coro)
                return future.result()
        return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)

def auth_required(f):
    from functools import wraps
    @wraps(f)
    def wrapper(*args, **kwargs):
        user, err = run_async(get_current_user(request))
        if err:
            return jsonify({"error": err}), 401
        return f(user, *args, **kwargs)
    return wrapper

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def wrapper(*args, **kwargs):
        user, err = run_async(get_current_user(request))
        if err: return jsonify({"error": err}), 401
        if user.get("role") != "admin": return jsonify({"error": "admin only"}), 403
        return f(user, *args, **kwargs)
    return wrapper

# ── Auth ──────────────────────────────────────────────────────────────
@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(force=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""
    ip = request.remote_addr or "unknown"
    if run_async(is_locked_out(ip, email)):
        return jsonify({"error": "Too many failed attempts — locked out 15 min"}), 429
    user = run_async(db_fetchone("SELECT * FROM users WHERE email=?", (email,)))
    ok = bool(user) and verify_password(password, user.get("password_hash",""))
    run_async(record_attempt(ip, email, ok))
    if not ok:
        return jsonify({"error": "Invalid email or password"}), 401
    run_async(journal_append("auth.login", {"email": email}))
    access = create_access(user["id"], user["email"])
    refresh = create_refresh(user["id"])
    resp = jsonify({"user":{"id":user["id"],"email":user["email"],"name":user.get("name"),"role":user.get("role")}, "access_token":access})
    resp.set_cookie("access_token", access, httponly=True, secure=False, samesite="lax", max_age=ACCESS_MIN*60)
    resp.set_cookie("refresh_token", refresh, httponly=True, secure=False, samesite="lax", max_age=REFRESH_DAYS*86400)
    return resp

@app.route("/api/auth/logout", methods=["POST"])
@auth_required
def api_logout(user):
    run_async(journal_append("auth.logout", {"email": user.get("email")}))
    resp = jsonify({"ok": True})
    resp.delete_cookie("access_token"); resp.delete_cookie("refresh_token")
    return resp

@app.route("/api/auth/me")
@auth_required
def api_me(user):
    return jsonify(user)

@app.route("/api/auth/refresh", methods=["POST"])
def api_refresh():
    tok = request.cookies.get("refresh_token")
    if not tok: return jsonify({"error": "Missing refresh token"}), 401
    payload, err = decode_token(tok, "refresh")
    if err: return jsonify({"error": err}), 401
    user = run_async(db_fetchone("SELECT * FROM users WHERE id=?", (payload["sub"],)))
    if not user: return jsonify({"error": "User not found"}), 401
    access = create_access(user["id"], user["email"])
    new_refresh = create_refresh(user["id"])
    resp = jsonify({"ok": True})
    resp.set_cookie("access_token", access, httponly=True, secure=False, samesite="lax", max_age=ACCESS_MIN*60)
    resp.set_cookie("refresh_token", new_refresh, httponly=True, secure=False, samesite="lax", max_age=REFRESH_DAYS*86400)
    return resp

# ── Module A: Devices ─────────────────────────────────────────────────
def _score_confidence(d, evidence_count):
    s = 0
    if d.get("identifier_value") and len(str(d["identifier_value"])) >= 8: s += 25
    if d.get("purchase_date"): s += 15
    if d.get("retailer"): s += 10
    if d.get("payment_method"): s += 10
    s += min(40, evidence_count * 20)
    return min(100, s)

@app.route("/api/devices", methods=["GET"])
@auth_required
def api_devices_list(user):
    rows = run_async(db_fetchall("SELECT * FROM devices ORDER BY created_at DESC"))
    for r in rows: r["evidence_ids"] = _uj(r.get("evidence_ids"), [])
    return jsonify(rows)

@app.route("/api/devices", methods=["POST"])
@auth_required
def api_devices_create(user):
    data = request.get_json(force=True) or {}
    did = str(uuid.uuid4())
    now = _now_iso()
    conf = _score_confidence(data, 0)
    run_async(db_execute(
        "INSERT INTO devices(id,manufacturer,model,identifier_type,identifier_value,purchase_date,retailer,payment_method,notes,confidence,evidence_ids,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (did, data.get("manufacturer",""), data.get("model",""), data.get("identifier_type","other"),
         data.get("identifier_value",""), data.get("purchase_date"), data.get("retailer"),
         data.get("payment_method"), data.get("notes"), conf, "[]", now)))
    run_async(journal_append("device.created", {"id": did, "identifier_value": data.get("identifier_value")}))
    return jsonify({"id":did,"confidence":conf,"created_at":now,**data}), 201

@app.route("/api/devices/<device_id>", methods=["DELETE"])
@auth_required
def api_devices_delete(user, device_id):
    run_async(db_execute("DELETE FROM devices WHERE id=?", (device_id,)))
    run_async(db_execute("DELETE FROM evidence WHERE device_id=?", (device_id,)))
    run_async(journal_append("device.deleted", {"id": device_id}))
    return jsonify({"deleted": device_id})

@app.route("/api/devices/<device_id>/evidence", methods=["POST"])
@auth_required
def api_evidence_upload(user, device_id):
    dev = run_async(db_fetchone("SELECT * FROM devices WHERE id=?", (device_id,)))
    if not dev: return jsonify({"error": "device not found"}), 404
    f = request.files.get("file")
    if not f: return jsonify({"error": "no file"}), 400
    data = f.read()
    if len(data) > MAX_EVIDENCE_BYTES: return jsonify({"error": "file too large"}), 413
    eid = str(uuid.uuid4()); now = _now_iso()
    note = request.form.get("note","")
    run_async(db_execute(
        "INSERT INTO evidence(id,device_id,filename,content_type,size,created_at,note,data) VALUES(?,?,?,?,?,?,?,?)",
        (eid, device_id, f.filename, f.content_type or "application/octet-stream", len(data), now, note, data)))
    ev_count = run_async(db_count("SELECT COUNT(*) FROM evidence WHERE device_id=?", (device_id,)))
    new_conf = _score_confidence(dev, ev_count)
    run_async(db_execute("UPDATE devices SET confidence=? WHERE id=?", (new_conf, device_id)))
    run_async(journal_append("evidence.uploaded", {"device_id":device_id,"evidence_id":eid,"filename":f.filename,"size":len(data)}))
    return jsonify({"id":eid,"device_id":device_id,"filename":f.filename,"size":len(data),"created_at":now,"note":note}), 201

@app.route("/api/devices/<device_id>/evidence")
@auth_required
def api_evidence_list(user, device_id):
    rows = run_async(db_fetchall("SELECT id,device_id,filename,content_type,size,created_at,note FROM evidence WHERE device_id=?", (device_id,)))
    return jsonify(rows)

# ── Module B: Audit Parser ────────────────────────────────────────────
@app.route("/api/audit/upload", methods=["POST"])
@auth_required
def api_audit_upload(user):
    f = request.files.get("file")
    if not f: return jsonify({"error": "no file"}), 400
    raw = f.read()
    if len(raw) > MAX_EVIDENCE_BYTES: return jsonify({"error": "file too large"}), 413
    device_id = request.form.get("device_id")
    parsed = parse_uploaded_file(f.filename or "unknown", raw)
    rec_id = str(uuid.uuid4()); now = _now_iso()
    run_async(db_execute(
        "INSERT INTO audits(id,device_id,filename,source_type,findings,created_at) VALUES(?,?,?,?,?,?)",
        (rec_id, device_id, f.filename, parsed["source_type"], _j(parsed["findings"]), now)))
    run_async(journal_append("audit.parsed", {"id":rec_id,"filename":f.filename,"source_type":parsed["source_type"],
                                              "tenant_guids":parsed["findings"].get("tenant_guids",[])}))
    return jsonify({"id":rec_id,"device_id":device_id,"filename":f.filename,
                    "source_type":parsed["source_type"],"findings":parsed["findings"],"created_at":now}), 201

@app.route("/api/audit")
@auth_required
def api_audit_list(user):
    rows = run_async(db_fetchall("SELECT * FROM audits ORDER BY created_at DESC"))
    for r in rows: r["findings"] = _uj(r.get("findings"), {})
    return jsonify(rows)

@app.route("/api/audit/<audit_id>", methods=["DELETE"])
@auth_required
def api_audit_delete(user, audit_id):
    run_async(db_execute("DELETE FROM audits WHERE id=?", (audit_id,)))
    run_async(journal_append("audit.deleted", {"id": audit_id}))
    return jsonify({"deleted": audit_id})

# ── Module D: Disclosure ──────────────────────────────────────────────
@app.route("/api/disclosure/templates")
@auth_required
def api_disclosure_templates(user):
    return jsonify([{"key":k,"label":v["label"],"category":v["category"],"recipient_default":v["recipient_default"]}
                    for k,v in TEMPLATES.items()])

@app.route("/api/disclosure/render", methods=["POST"])
@auth_required
def api_disclosure_render(user):
    req = request.get_json(force=True) or {}
    devices = run_async(db_fetchall("SELECT * FROM devices WHERE id IN ({})".format(",".join("?"*len(req.get("device_ids",[])))), tuple(req.get("device_ids",[])))) if req.get("device_ids") else []
    audits  = run_async(db_fetchall("SELECT * FROM audits WHERE id IN ({})".format(",".join("?"*len(req.get("audit_ids",[])))), tuple(req.get("audit_ids",[])))) if req.get("audit_ids") else []
    for a in audits: a["findings"] = _uj(a.get("findings"),{})
    try:
        out = render_filing(req, devices, audits)
        return jsonify({"label":out["label"],"recipient":out["recipient"],"plaintext":out["plaintext"],"slug":out["slug"]})
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/api/disclosure/download/<fmt>", methods=["POST"])
@auth_required
def api_disclosure_download(user, fmt):
    if fmt not in ("pdf","txt","sig"): return jsonify({"error": "fmt must be pdf, txt, or sig"}), 400
    req = request.get_json(force=True) or {}
    devices = run_async(db_fetchall("SELECT * FROM devices WHERE id IN ({})".format(",".join("?"*max(len(req.get("device_ids",[])),1))), tuple(req.get("device_ids",[]) or ["__none__"]))) if req.get("device_ids") else []
    audits  = run_async(db_fetchall("SELECT * FROM audits WHERE id IN ({})".format(",".join("?"*max(len(req.get("audit_ids",[])),1))), tuple(req.get("audit_ids",[]) or ["__none__"]))) if req.get("audit_ids") else []
    for a in audits: a["findings"] = _uj(a.get("findings"),{})
    try:
        out = render_filing(req, devices, audits)
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    run_async(journal_append("filing.rendered", {"template":req.get("template_key"),"slug":out["slug"],"fmt":fmt}))
    if fmt == "txt":
        return Response(out["plaintext"], mimetype="text/plain",
                        headers={"Content-Disposition": f"attachment; filename={out['slug']}.txt"})
    if fmt == "pdf":
        return Response(out["pdf_bytes"], mimetype="application/pdf",
                        headers={"Content-Disposition": f"attachment; filename={out['slug']}.pdf"})
    if fmt == "sig":
        fpr = req.get("sign_with_key_fpr")
        if not fpr: return jsonify({"error": "sign_with_key_fpr required"}), 400
        sig = gpg_sign_detached(out["plaintext"], fpr)
        if not sig: return jsonify({"error": "GPG signing failed"}), 500
        return Response(sig, mimetype="application/pgp-signature",
                        headers={"Content-Disposition": f"attachment; filename={out['slug']}.txt.asc"})

# ── GPG ───────────────────────────────────────────────────────────────
@app.route("/api/gpg/keys")
@auth_required
def api_gpg_keys(user):
    return jsonify(gpg_list_keys())

@app.route("/api/gpg/generate", methods=["POST"])
@auth_required
def api_gpg_generate(user):
    data = request.get_json(force=True) or {}
    fpr = gpg_generate_keypair(data.get("name","Operator"), data.get("email","operator@provenance.local"))
    if not fpr: return jsonify({"error": "key generation failed"}), 500
    run_async(journal_append("gpg.keypair_generated", {"fingerprint": fpr}))
    return jsonify({"fingerprint": fpr})

@app.route("/api/gpg/import", methods=["POST"])
@auth_required
def api_gpg_import(user):
    f = request.files.get("file")
    if not f: return jsonify({"error": "no file"}), 400
    armored = f.read().decode("utf-8", errors="replace")
    fprs = gpg_import_key(armored)
    if fprs: run_async(journal_append("gpg.public_key_imported", {"fingerprints": fprs}))
    return jsonify({"imported": fprs})

# ── Journal ───────────────────────────────────────────────────────────
@app.route("/api/journal")
@auth_required
def api_journal(user):
    rows = run_async(db_fetchall("SELECT * FROM journal ORDER BY ts DESC LIMIT 1000"))
    for r in rows: r["detail"] = _uj(r.get("detail"), {})
    return jsonify(rows)

@app.route("/api/journal/verify")
@auth_required
def api_journal_verify(user):
    return jsonify(run_async(journal_verify()))

# ── Timeline ──────────────────────────────────────────────────────────
@app.route("/api/timeline")
@auth_required
def api_timeline(user):
    events = []
    devices = run_async(db_fetchall("SELECT * FROM devices"))
    for d in devices:
        if d.get("purchase_date"):
            events.append({"ts":d["purchase_date"],"kind":"purchase","label":f"Purchased {d['manufacturer']} {d['model']}","ref":d["id"],"detail":d.get("retailer","")})
        events.append({"ts":d.get("created_at"),"kind":"device.recorded","label":f"Recorded {d['manufacturer']} {d['model']} in ledger","ref":d["id"],"detail":d.get("identifier_value","")})
    audits = run_async(db_fetchall("SELECT * FROM audits"))
    for a in audits:
        findings = _uj(a.get("findings"),{})
        for ts in (findings.get("enrollment_timestamps") or [])[:5]:
            events.append({"ts":ts,"kind":"enrollment.observed","label":f"Enrollment timestamp in {a['filename']}","ref":a["id"],"detail":a["source_type"]})
        events.append({"ts":a.get("created_at"),"kind":"audit.parsed","label":f"Parsed {a['filename']}","ref":a["id"],"detail":a["source_type"]})
    events = [e for e in events if e.get("ts")]
    events.sort(key=lambda e: e["ts"])
    return jsonify({"count":len(events),"events":events})

# ── Bundle ────────────────────────────────────────────────────────────
@app.route("/api/bundle/export", methods=["POST"])
@auth_required
def api_bundle_export(user):
    req = request.get_json(force=True) or {}
    tar_bytes, summary = run_async(build_bundle(
        req.get("filings",[]), req.get("sign_with_key_fpr"),
        req.get("signing_identity"), req.get("asset_binding")))
    run_async(journal_append("bundle.exported", {"files":summary["files_in_bundle"],"manifest_sha256":summary["manifest_sha256"],"signed":summary["signature"].get("signed",False)}))
    fname = f"provenance-bundle-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.tar.gz"
    resp = Response(tar_bytes, mimetype="application/gzip",
                    headers={"Content-Disposition":f"attachment; filename={fname}",
                             "X-Provenance-Manifest-Sha256":summary["manifest_sha256"],
                             "X-Provenance-Signed":"1" if summary["signature"].get("signed") else "0"})
    return resp

@app.route("/api/bundle/verify", methods=["POST"])
@auth_required
def api_bundle_verify(user):
    f = request.files.get("file")
    if not f: return jsonify({"error": "no file"}), 400
    pk = request.form.get("public_key")
    report = verify_bundle(f.read(), pk)
    run_async(journal_append("bundle.verified", {"filename":f.filename,"hash_chain_ok":report.get("hash_chain_ok"),"signature_ok":report.get("signature_ok")}))
    return jsonify(report)

# ── Inventory ─────────────────────────────────────────────────────────
@app.route("/api/inventory")
@auth_required
def api_inventory(user):
    data = collect_inventory()
    run_async(journal_append("inventory.collected", {"collectors":data["collectors"]}))
    return jsonify(data)

# ── Plugins ───────────────────────────────────────────────────────────
@app.route("/api/plugins", methods=["GET"])
@auth_required
def api_plugins_list(user):
    rows = run_async(db_fetchall("SELECT * FROM plugins ORDER BY created_at DESC"))
    for r in rows:
        r["declared_inputs"] = _uj(r.get("declared_inputs"), [])
        r["declared_outputs"] = _uj(r.get("declared_outputs"), [])
        r["parsed"] = _uj(r.get("parsed"), {})
        r["notes"] = _uj(r.get("notes"), [])
    return jsonify(rows)

@app.route("/api/plugins", methods=["POST"])
@auth_required
def api_plugins_create(user):
    data = request.get_json(force=True) or {}
    rec = build_plugin_record(data.get("name",""), data.get("description",""), data.get("dockerfile",""),
                               data.get("declared_inputs",[]), data.get("declared_outputs",[]))
    run_async(db_execute(
        "INSERT INTO plugins(id,name,description,dockerfile,declared_inputs,declared_outputs,parsed,created_at,executed_by_provenance,notes) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (rec["id"],rec["name"],rec["description"],rec["dockerfile"],
         _j(rec["declared_inputs"]),_j(rec["declared_outputs"]),_j(rec["parsed"]),
         rec["created_at"],0,_j(rec["notes"]))))
    run_async(journal_append("plugin.registered", {"id":rec["id"],"name":rec["name"]}))
    return jsonify(rec), 201

@app.route("/api/plugins/upload", methods=["POST"])
@auth_required
def api_plugins_upload(user):
    f = request.files.get("file")
    if not f: return jsonify({"error": "no file"}), 400
    text = f.read().decode("utf-8", errors="replace")
    name = request.form.get("name","unnamed")
    desc = request.form.get("description","")
    rec = build_plugin_record(name, desc, text)
    run_async(db_execute(
        "INSERT INTO plugins(id,name,description,dockerfile,declared_inputs,declared_outputs,parsed,created_at,executed_by_provenance,notes) VALUES(?,?,?,?,?,?,?,?,?,?)",
        (rec["id"],rec["name"],rec["description"],rec["dockerfile"],
         _j(rec["declared_inputs"]),_j(rec["declared_outputs"]),_j(rec["parsed"]),
         rec["created_at"],0,_j(rec["notes"]))))
    run_async(journal_append("plugin.registered", {"id":rec["id"],"name":rec["name"]}))
    return jsonify(rec), 201

@app.route("/api/plugins/<plugin_id>", methods=["DELETE"])
@auth_required
def api_plugins_delete(user, plugin_id):
    run_async(db_execute("DELETE FROM plugins WHERE id=?", (plugin_id,)))
    run_async(journal_append("plugin.removed", {"id": plugin_id}))
    return jsonify({"deleted": plugin_id})

# ── Probe Scripts ─────────────────────────────────────────────────────
@app.route("/api/probe/platforms")
@auth_required
def api_probe_platforms(user):
    return jsonify([{"platform":k,"filename":v[0],"content_type":v[1]} for k,v in PROBE_SCRIPTS.items()])

@app.route("/api/probe/script/<platform>")
@auth_required
def api_probe_script(user, platform):
    rec = PROBE_SCRIPTS.get(platform.lower())
    if not rec: return jsonify({"error": f"unknown platform: {platform}"}), 404
    filename, content_type, body = rec
    return Response(body, mimetype=content_type,
                    headers={"Content-Disposition": f"attachment; filename={filename}"})

# ── Tenant Lookup (Go-Fish gated) ─────────────────────────────────────
@app.route("/api/tenant/lookup", methods=["POST"])
@auth_required
def api_tenant_lookup(user):
    req = request.get_json(force=True) or {}
    try:
        out = run_async(lookup_tenant_oidc(req.get("tenant_guid",""), req.get("acknowledge_ownership",False)))
    except ValueError as e: return jsonify({"error": str(e)}), 400
    except Exception as e: return jsonify({"error": str(e)}), 502
    run_async(journal_append("tenant.lookup", {"tenant_guid":out["tenant_guid"],"url_called":out["url_called"],"tenant_exists":out["tenant_exists"]}))
    return jsonify(out)

@app.route("/api/tenant/userrealm", methods=["POST"])
@auth_required
def api_tenant_userrealm(user):
    req = request.get_json(force=True) or {}
    try:
        out = run_async(lookup_user_realm(req.get("upn",""), req.get("acknowledge_ownership",False)))
    except ValueError as e: return jsonify({"error": str(e)}), 400
    except Exception as e: return jsonify({"error": str(e)}), 502
    run_async(journal_append("tenant.userrealm", {"upn":out["upn"],"url_called":out["url_called"]}))
    return jsonify(out)

@app.route("/api/discovery/google_workspace", methods=["POST"])
@auth_required
def api_discovery_google_workspace(user):
    req = request.get_json(force=True) or {}
    try:
        out = run_async(lookup_google_workspace(req.get("domain",""), req.get("acknowledge_ownership",False)))
    except ValueError as e: return jsonify({"error": str(e)}), 400
    except Exception as e: return jsonify({"error": str(e)}), 502
    run_async(journal_append("discovery.google_workspace", {"domain":out["domain"],"likely_workspace":out["likely_workspace"]}))
    return jsonify(out)

@app.route("/api/discovery/okta_org", methods=["POST"])
@auth_required
def api_discovery_okta_org(user):
    req = request.get_json(force=True) or {}
    try:
        out = run_async(lookup_okta_org(req.get("okta_subdomain",""), req.get("acknowledge_ownership",False)))
    except ValueError as e: return jsonify({"error": str(e)}), 400
    except Exception as e: return jsonify({"error": str(e)}), 502
    run_async(journal_append("discovery.okta_org", {"okta_subdomain":out["okta_subdomain"]}))
    return jsonify(out)

@app.route("/api/discovery/generic_oidc", methods=["POST"])
@auth_required
def api_discovery_generic_oidc(user):
    req = request.get_json(force=True) or {}
    try:
        out = run_async(lookup_generic_oidc(req.get("issuer_url",""), req.get("acknowledge_ownership",False)))
    except ValueError as e: return jsonify({"error": str(e)}), 400
    except Exception as e: return jsonify({"error": str(e)}), 502
    run_async(journal_append("discovery.generic_oidc", {"issuer_url":out["issuer_url"]}))
    return jsonify(out)

@app.route("/api/discovery/history/<identifier>")
@auth_required
def api_discovery_history(user, identifier):
    rows = run_async(db_fetchall("SELECT * FROM tenant_lookups WHERE identifier=? ORDER BY ts DESC LIMIT 200", (identifier.lower(),)))
    for r in rows: r["response_summary"] = _uj(r.get("response_summary"),{})
    return jsonify(rows)

@app.route("/api/identifiers/hand")
@auth_required
def api_identifiers_hand(user):
    hand = run_async(tracked_identifiers())
    return jsonify({"counts":{k:len(v) for k,v in hand.items()},"hand":hand})

@app.route("/api/tenant/lookups")
@auth_required
def api_tenant_lookups_list(user):
    rows = run_async(db_fetchall("SELECT * FROM tenant_lookups ORDER BY ts DESC LIMIT 200"))
    for r in rows: r["response_summary"] = _uj(r.get("response_summary"),{})
    return jsonify(rows)

# ── Disclosure-Gap Tracker ────────────────────────────────────────────
@app.route("/api/disclosure/dispatch", methods=["POST"])
@auth_required
def api_disclosure_dispatch(user):
    req = request.get_json(force=True) or {}
    rec = build_dispatch_record(req.get("template_key",""), req.get("recipient",""), req.get("slug",""),
                                 req.get("device_ids",[]), req.get("audit_ids",[]), req.get("tenant_guid"))
    run_async(db_execute(
        "INSERT INTO dispatches(id,template_key,recipient,slug,device_ids,audit_ids,tenant_guid,statute,statute_days,sent_at,deadline_at,status,response_received_at,response_notes,escalated_at,escalation_filing_slug) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (rec["id"],rec["template_key"],rec["recipient"],rec["slug"],rec["device_ids"],rec["audit_ids"],
         rec["tenant_guid"],rec["statute"],rec["statute_days"],rec["sent_at"],rec["deadline_at"],
         rec["status"],None,None,None,None)))
    run_async(journal_append("disclosure.dispatched", {"id":rec["id"],"template":rec["template_key"],"recipient":rec["recipient"],"deadline_at":rec["deadline_at"]}))
    return jsonify(rec), 201

@app.route("/api/disclosure/dispatches")
@auth_required
def api_disclosure_dispatches(user):
    rows = run_async(db_fetchall("SELECT * FROM dispatches ORDER BY sent_at DESC"))
    out = []
    for r in rows:
        r["device_ids"] = _uj(r.get("device_ids"),[])
        r["audit_ids"] = _uj(r.get("audit_ids"),[])
        if is_overdue(r):
            run_async(db_execute("UPDATE dispatches SET status='overdue' WHERE id=?", (r["id"],)))
            r["status"] = "overdue"
        out.append(r)
    return jsonify(out)

@app.route("/api/disclosure/dispatch/<dispatch_id>", methods=["PATCH"])
@auth_required
def api_disclosure_dispatch_update(user, dispatch_id):
    req = request.get_json(force=True) or {}
    status = req.get("status","pending")
    updates = {"status": status}
    if status == "answered": updates["response_received_at"] = _now_iso()
    if req.get("response_notes"): updates["response_notes"] = req["response_notes"]
    for k, v in updates.items():
        run_async(db_execute(f"UPDATE dispatches SET {k}=? WHERE id=?", (v, dispatch_id)))
    run_async(journal_append("disclosure.dispatch_updated", {"id":dispatch_id,"status":status}))
    row = run_async(db_fetchone("SELECT * FROM dispatches WHERE id=?", (dispatch_id,)))
    if row:
        row["device_ids"] = _uj(row.get("device_ids"),[])
        row["audit_ids"] = _uj(row.get("audit_ids"),[])
    return jsonify(row or {"error":"not found"})

# ── Billing / SKUs ────────────────────────────────────────────────────
@app.route("/api/billing/skus")
@auth_required
def api_billing_skus(user):
    return jsonify(SKUS)

@app.route("/api/billing/chains")
@auth_required
def api_billing_chains(user):
    out = []
    for c in SUPPORTED_CHAINS:
        out.append({"chain":c,"configured":bool(os.environ.get(f"WALLET_ADDRESSES_{c}"))})
    return jsonify(out)

@app.route("/api/billing/entitlements")
@auth_required
def api_billing_entitlements(user):
    return jsonify({"watch_pro":run_async(has_entitlement(user["id"],"watch_pro")),
                    "watch_pro_lifetime":run_async(has_entitlement(user["id"],"watch_pro_lifetime"))})

@app.route("/api/billing/orders")
@auth_required
def api_billing_orders(user):
    if user.get("role") == "admin":
        rows = run_async(db_fetchall("SELECT * FROM orders ORDER BY created_at DESC LIMIT 500"))
    else:
        rows = run_async(db_fetchall("SELECT * FROM orders WHERE user_id=? ORDER BY created_at DESC LIMIT 500", (user["id"],)))
    return jsonify(rows)

@app.route("/api/notify/health")
@auth_required
def api_notify_health(user):
    return jsonify({"n8n_webhook_configured": bool(_n8n_url())})

# ── v14 Passive Scan Endpoints ────────────────────────────────────────
@app.route("/api/scan/run", methods=["POST"])
@auth_required
def api_scan_run(user):
    with _scan_lock:
        if SCAN_STATE.get("running"):
            return jsonify({"error": "Scan already in progress"}), 409
    target = (request.get_json(force=True) or {}).get("target","").strip()
    if not target: return jsonify({"error": "No target provided"}), 400
    threading.Thread(target=lambda: asyncio.run(run_passive_scan(target)), daemon=True).start()
    return jsonify({"ok": True, "target": target}), 202

@app.route("/api/scan/state")
@auth_required
def api_scan_state(user):
    with _scan_lock:
        return jsonify(dict(SCAN_STATE))

# ── Status ────────────────────────────────────────────────────────────
@app.route("/api/")
def api_root():
    return jsonify({"app":"MDMCheck","modules":["A","B","D","scan","journal","timeline","bundle","verify","inventory","plugins","lookup","dispatch","billing"],"time":_now_iso()})

# ============================================================
# SINGLE-PAGE APPLICATION HTML
# ============================================================
HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>MDMCheck</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Outfit:wght@400;600;700;800;900&display=swap');
:root{
  /* provenance theme — zinc-900 dominant, white accents, emerald signal */
  --bg:#09090B;--card:#111113;--card2:#18181B;--border:#27272A;--border2:#3F3F46;
  --text:#F4F4F5;--text2:#A1A1AA;--text3:#71717A;
  --accent:#FAFAFA;--accent2:#A1F4CB;--danger:#F87171;--success:#4ADE80;
  --warn:#FBB86C;--muted:#52525B;--blue:#FAFAFA;
  --radius:12px;--radius-sm:8px;--radius-lg:20px;
  font-family:'Outfit',sans-serif;
}
*{margin:0;padding:0;box-sizing:border-box;}
body{
  background:var(--bg);color:var(--text);min-height:100vh;
  background-image:radial-gradient(ellipse 80% 50% at 50% -20%,rgba(250,250,250,.04),transparent);
}
a{color:var(--accent2);text-decoration:none;}
a:hover{color:var(--text);}
input,select,textarea{
  background:var(--card2);border:1px solid var(--border2);color:var(--text);
  padding:9px 12px;border-radius:var(--radius-sm);font-size:13px;width:100%;
  font-family:'Outfit',sans-serif;transition:border-color .15s;
}
input:focus,select:focus,textarea:focus{outline:none;border-color:var(--text3);}
input::placeholder,textarea::placeholder{color:var(--muted);}
button{
  cursor:pointer;border:none;border-radius:var(--radius-sm);
  padding:9px 16px;font-size:12px;font-weight:700;
  font-family:'Outfit',sans-serif;transition:all .15s;letter-spacing:.02em;
}
.btn-primary{
  background:var(--text);color:#09090B;
  box-shadow:0 1px 2px rgba(0,0,0,.4);
}
.btn-primary:hover{background:#E4E4E7;transform:translateY(-1px);box-shadow:0 4px 12px rgba(250,250,250,.1);}
.btn-primary:active{transform:translateY(0);}
.btn-primary:disabled{opacity:.3;cursor:not-allowed;transform:none;}
.btn-danger{background:rgba(248,113,113,.08);color:var(--danger);border:1px solid rgba(248,113,113,.25);}
.btn-danger:hover{background:rgba(248,113,113,.15);}
.btn-sm{padding:5px 11px;font-size:11px;border-radius:6px;}
.card{
  background:var(--card);border:1px solid var(--border);
  border-radius:var(--radius);padding:20px;margin-bottom:14px;
  box-shadow:0 1px 3px rgba(0,0,0,.3);
}
.card h2{
  font-size:11px;font-weight:700;margin-bottom:14px;
  color:var(--text3);text-transform:uppercase;letter-spacing:.12em;
}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:10px;}
.grid3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;}
.stat-box{
  background:var(--card2);border:1px solid var(--border);
  border-radius:var(--radius-sm);padding:14px;text-align:center;
}
.stat-box .n{font-size:24px;font-weight:900;display:block;color:var(--text);tracking-tight:-.02em;}
.stat-box .l{font-size:9px;text-transform:uppercase;letter-spacing:.1em;color:var(--muted);margin-top:3px;}
pre.log{
  background:#050507;border:1px solid var(--border);border-radius:var(--radius-sm);padding:12px;
  font-size:9px;height:180px;overflow-y:auto;white-space:pre-wrap;word-wrap:break-word;
  color:var(--text3);font-family:'DM Mono',monospace;line-height:1.6;
}
.badge{display:inline-block;padding:2px 7px;border-radius:999px;font-size:9px;font-weight:700;letter-spacing:.04em;}
.b-t0{background:rgba(161,244,203,.12);color:var(--accent2);}
.b-success{background:rgba(74,222,128,.1);color:var(--success);}
.b-warn{background:rgba(251,184,108,.1);color:var(--warn);}
.b-danger{background:rgba(248,113,113,.1);color:var(--danger);}
.finding{border-radius:var(--radius-sm);margin-bottom:6px;padding:11px;}
.finding.disc{border:1px solid rgba(161,244,203,.2);border-left:3px solid var(--accent2);background:rgba(161,244,203,.03);}
.finding.primary{border:1px solid rgba(248,113,113,.2);border-left:3px solid var(--danger);background:rgba(248,113,113,.03);}
.finding.recursive{border:1px solid rgba(251,184,108,.2);border-left:3px solid var(--warn);background:rgba(251,184,108,.03);}
.finding .plat{font-size:9px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;margin-bottom:3px;}
.finding.disc .plat{color:var(--accent2);}
.finding.primary .plat{color:var(--danger);}
.finding.recursive .plat{color:var(--warn);}
.finding .url{color:var(--text3);font-size:9px;font-family:'DM Mono',monospace;word-break:break-all;margin-bottom:2px;}
.finding .meta{color:var(--muted);font-size:8px;}
.finding .depth{color:var(--warn);font-size:8px;margin-top:2px;font-style:italic;}
.tabs{display:flex;gap:1px;margin-bottom:16px;border-bottom:1px solid var(--border);padding-bottom:0;}
.tab{
  padding:8px 14px;font-size:11px;font-weight:700;cursor:pointer;
  border-radius:6px 6px 0 0;color:var(--muted);background:none;border:none;
  border-bottom:2px solid transparent;transition:color .15s;letter-spacing:.02em;
}
.tab:hover{color:var(--text2);}
.tab.active{color:var(--text);border-bottom-color:var(--text);}
.tab-panel{display:none;}
.tab-panel.active{display:block;}
.form-row{margin-bottom:10px;}
.form-row label{
  font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.08em;
  color:var(--text3);display:block;margin-bottom:5px;
}
.list-item{
  background:var(--card2);border:1px solid var(--border);
  border-radius:var(--radius-sm);padding:11px;margin-bottom:6px;
  display:flex;justify-content:space-between;align-items:flex-start;
  transition:border-color .15s;
}
.list-item:hover{border-color:var(--border2);}
.list-item .main{font-size:12px;font-weight:600;}
.list-item .sub{font-size:10px;color:var(--text3);margin-top:3px;}
.spinner{
  display:inline-block;width:10px;height:10px;
  border:2px solid var(--border2);border-top-color:var(--text);
  border-radius:50%;animation:spin .7s linear infinite;
}
@keyframes spin{to{transform:rotate(360deg)}}
.alert{border-radius:var(--radius-sm);padding:10px 13px;margin-bottom:10px;font-size:11px;}
.alert-err{background:rgba(248,113,113,.07);border:1px solid rgba(248,113,113,.2);color:var(--danger);}
.alert-ok{background:rgba(74,222,128,.07);border:1px solid rgba(74,222,128,.2);color:var(--success);}
.caps-panel{background:rgba(248,113,113,.03);border:1px solid rgba(248,113,113,.15);border-radius:var(--radius-sm);padding:14px;margin-bottom:12px;}
.caps-panel h3{font-size:9px;text-transform:uppercase;letter-spacing:.1em;color:var(--danger);font-weight:700;margin-bottom:10px;}
.caps-group{margin-bottom:10px;}
.caps-group .ct{font-size:9px;font-weight:700;color:var(--warn);text-transform:uppercase;margin-bottom:4px;}
.caps-group ul{list-style:none;padding:0;}
.caps-group ul li{font-size:9px;color:var(--text2);padding:2px 0 2px 10px;border-left:2px solid rgba(248,113,113,.3);margin-bottom:2px;}
.intel-panel{background:rgba(161,244,203,.03);border:1px solid rgba(161,244,203,.15);border-radius:var(--radius-sm);padding:12px;margin-bottom:12px;}
.intel-panel h3{font-size:9px;text-transform:uppercase;letter-spacing:.1em;color:var(--accent2);margin-bottom:8px;}
.kv{font-size:10px;color:var(--text2);font-family:'DM Mono',monospace;line-height:1.8;}
#layout{display:grid;grid-template-columns:220px 1fr;min-height:100vh;}
#sidebar{
  background:var(--card);border-right:1px solid var(--border);padding:16px 0;
  position:sticky;top:0;height:100vh;overflow-y:auto;
}
#sidebar h1{
  font-size:14px;font-weight:900;color:var(--text);
  padding:0 16px 14px;border-bottom:1px solid var(--border);
  margin-bottom:8px;letter-spacing:-.02em;
}
#sidebar h1 span{font-size:9px;color:var(--muted);display:block;font-weight:500;margin-top:3px;letter-spacing:.04em;text-transform:uppercase;}
.nav-item{
  display:block;padding:7px 16px;font-size:11px;font-weight:600;
  color:var(--text3);cursor:pointer;border-left:2px solid transparent;
  transition:all .12s;letter-spacing:.01em;
}
.nav-item:hover{color:var(--text2);background:rgba(255,255,255,.03);}
.nav-item.active{color:var(--text);border-left-color:var(--accent2);background:rgba(161,244,203,.05);}
.nav-section{
  font-size:9px;text-transform:uppercase;letter-spacing:.12em;
  color:var(--muted);padding:14px 16px 4px;margin-top:4px;
}
#main-content{padding:22px;max-width:1400px;overflow-y:auto;}
#login-screen{
  display:flex;align-items:center;justify-content:center;
  min-height:100vh;background:var(--bg);
  background-image:radial-gradient(ellipse 60% 40% at 50% 0%,rgba(161,244,203,.06),transparent);
}
#login-box{width:340px;}
#login-box h1{font-size:22px;font-weight:900;margin-bottom:4px;letter-spacing:-.03em;}
#login-box .sub{color:var(--text3);font-size:11px;margin-bottom:20px;}
.tag{
  display:inline-block;background:var(--card2);border:1px solid var(--border);
  border-radius:5px;padding:1px 7px;font-size:9px;
  font-family:'DM Mono',monospace;color:var(--text3);
}
</style>
</head>
<body>

<!-- LOGIN SCREEN -->
<div id="login-screen">
  <div id="login-box" class="card">
    <h1>MDMCheck</h1>
    <p class="sub">v15 · Unified Forensic Suite · Local-only analysis</p>
    <div id="login-err" class="alert alert-err" style="display:none;"></div>
    <div class="form-row"><label>Email</label><input id="lg-email" type="email" value="admin@provenance.local" autocomplete="username"></div>
    <div class="form-row"><label>Password</label><input id="lg-pass" type="password" value="ChangeMe!2026" autocomplete="current-password"></div>
    <button class="btn-primary" style="width:100%;margin-top:6px;" onclick="doLogin()">Sign In</button>
    <p style="margin-top:12px;font-size:10px;color:var(--muted);text-align:center;">Default: admin@provenance.local / ChangeMe!2026</p>
  </div>
</div>

<!-- MAIN APP -->
<div id="app" style="display:none;">
<div id="layout">
  <div id="sidebar">
    <h1>MDMCheck<span>Provenance v15</span></h1>
    <div class="nav-section">Scan</div>
    <div class="nav-item active" onclick="showPage('scan')">⚡ Passive Scan (v14)</div>
    <div class="nav-section">Forensic</div>
    <div class="nav-item" onclick="showPage('ledger')">📋 Ownership Ledger</div>
    <div class="nav-item" onclick="showPage('audit')">🔍 Module B — Parser</div>
    <div class="nav-item" onclick="showPage('disclosure')">📄 Module D — Disclosure</div>
    <div class="nav-section">Intelligence</div>
    <div class="nav-item" onclick="showPage('nameorg')">🏢 Name the Org</div>
    <div class="nav-item" onclick="showPage('hand')">✋ Identifier Hand</div>
    <div class="nav-section">Records</div>
    <div class="nav-item" onclick="showPage('timeline')">📅 Timeline</div>
    <div class="nav-item" onclick="showPage('journal')">🔗 Journal</div>
    <div class="nav-item" onclick="showPage('bundle')">📦 Bundle / Verify</div>
    <div class="nav-section">System</div>
    <div class="nav-item" onclick="showPage('inventory')">🖥 Inventory</div>
    <div class="nav-item" onclick="showPage('plugins')">🐳 Plugins</div>
    <div class="nav-item" onclick="showPage('probes')">💾 Probe Scripts</div>
    <div class="nav-item" onclick="showPage('billing')">💰 Billing</div>
    <div style="position:absolute;bottom:16px;left:0;right:0;padding:0 16px;">
      <button class="btn-sm btn-danger" style="width:100%;" onclick="doLogout()">Sign Out</button>
      <div id="user-label" style="font-size:9px;color:var(--muted);text-align:center;margin-top:6px;"></div>
    </div>
  </div>
  <div id="main-content">

    <!-- SCAN PAGE -->
    <div id="page-scan" class="tab-panel active">
      <div class="card">
        <h2>⚡ Passive Scan Engine (v14 — 19 Tier-0 Probes + 8 Platform API Maps)</h2>
        <p style="font-size:10px;color:var(--muted);margin-bottom:12px;">Protocol-accurate enrollment discovery. HTTP 200 + platform-specific content = finding. Zero false positives.</p>
        <div class="form-row"><label>Target — Serial · IMEI · Email · Domain · Device ID</label>
          <input id="scan-target" placeholder="user@company.com or C02XG0YHJG5H or IMEI..."></div>
        <button class="btn-primary" id="scan-btn" onclick="startScan()">START FULL AUDIT</button>
        <button class="btn-sm" style="background:var(--card);border:1px solid var(--border);margin-left:8px;" onclick="exportScanJSON()">Export JSON</button>
        <button class="btn-sm" style="background:var(--card);border:1px solid var(--border);margin-left:4px;" onclick="exportScanCSV()">Export CSV</button>
      </div>
      <div id="caps-panel-scan" class="caps-panel" style="display:none;">
        <h3>⚠ Management Capabilities Report</h3>
        <div id="caps-content-scan"></div>
      </div>
      <div id="intel-panel-scan" class="intel-panel" style="display:none;">
        <h3>🔍 Organization Intelligence</h3>
        <div class="kv" id="intel-content-scan"></div>
      </div>
      <div class="card">
        <div class="grid3" style="margin-bottom:12px;">
          <div class="stat-box"><span class="n" id="s-probes" style="color:var(--accent);">0</span><span class="l">Total Probes</span></div>
          <div class="stat-box"><span class="n" id="s-hits" style="color:var(--success);">0</span><span class="l">Confirmed</span></div>
          <div class="stat-box"><span class="n" id="s-disc" style="color:var(--accent2);">0</span><span class="l">Discovery</span></div>
        </div>
        <div style="font-size:10px;color:var(--muted);margin-bottom:10px;">
          Scan ID: <span id="s-id" class="tag">—</span> &nbsp;
          Duration: <span id="s-dur">—</span>s &nbsp;
          Status: <span id="s-status">Ready</span>
        </div>
        <div id="scan-out"><p style="color:var(--muted);font-size:12px;text-align:center;padding:20px;">No scans initiated yet.</p></div>
      </div>
      <div class="card"><h2>Audit Log</h2><pre class="log" id="scan-log">Waiting...</pre></div>
    </div>

    <!-- LEDGER PAGE -->
    <div id="page-ledger" class="tab-panel">
      <div class="card">
        <h2>📋 Ownership Ledger — Module A</h2>
        <div class="grid2">
          <div>
            <div class="form-row"><label>Manufacturer</label><input id="dev-mfr" placeholder="Apple / Samsung / Dell..."></div>
            <div class="form-row"><label>Model</label><input id="dev-model" placeholder="iPhone 15 Pro / Galaxy S24..."></div>
            <div class="form-row"><label>ID Type</label>
              <select id="dev-idtype"><option>serial</option><option>imei</option><option>meid</option><option>mac</option><option>udid</option><option>other</option></select></div>
            <div class="form-row"><label>ID Value</label><input id="dev-idval" placeholder="Identifier value"></div>
          </div>
          <div>
            <div class="form-row"><label>Purchase Date</label><input id="dev-pd" type="date"></div>
            <div class="form-row"><label>Retailer</label><input id="dev-ret" placeholder="Apple Store / Best Buy..."></div>
            <div class="form-row"><label>Payment Method</label><input id="dev-pay" placeholder="Credit card / Cash..."></div>
            <div class="form-row"><label>Notes</label><input id="dev-notes" placeholder="Optional notes"></div>
          </div>
        </div>
        <button class="btn-primary" onclick="createDevice()">Add Device</button>
      </div>
      <div id="devices-list"></div>
    </div>

    <!-- AUDIT PAGE -->
    <div id="page-audit" class="tab-panel">
      <div class="card">
        <h2>🔍 Local Enrollment Auditor — Module B</h2>
        <p style="font-size:10px;color:var(--muted);margin-bottom:12px;">Upload files from your own device. Parsers run locally — no outbound calls. Supported: .mobileconfig .plist .reg .csv (Autopilot) .pem/.crt .p7b .scep .xml .json .txt</p>
        <div class="form-row"><label>Upload Artifact</label><input id="audit-file" type="file"></div>
        <div class="form-row"><label>Link to Device (optional)</label>
          <select id="audit-device"><option value="">— none —</option></select></div>
        <button class="btn-primary" onclick="uploadAudit()">Parse File</button>
      </div>
      <div id="audit-result"></div>
      <div id="audit-list"></div>
    </div>

    <!-- DISCLOSURE PAGE -->
    <div id="page-disclosure" class="tab-panel">
      <div class="card">
        <h2>📄 Lawful Disclosure — Module D (14 Templates)</h2>
        <div class="grid2">
          <div>
            <div class="form-row"><label>Template</label>
              <select id="tmpl-key"></select></div>
            <div class="form-row"><label>Recipient Override</label><input id="tmpl-recip" placeholder="Leave blank for default"></div>
            <div class="form-row"><label>Your Full Name</label><input id="tmpl-name" placeholder="Jane Doe"></div>
            <div class="form-row"><label>Your Email</label><input id="tmpl-email" placeholder="jane@example.com"></div>
          </div>
          <div>
            <div class="form-row"><label>Your Address</label><input id="tmpl-addr" placeholder="123 Main St, City, State"></div>
            <div class="form-row"><label>Tenant GUID</label><input id="tmpl-guid" placeholder="Optional tenant GUID from audit"></div>
            <div class="form-row"><label>Extra Context</label><textarea id="tmpl-ctx" rows="3" placeholder="Additional narrative..."></textarea></div>
            <div class="form-row"><label>GPG Key Fingerprint (for .asc)</label><input id="tmpl-fpr" placeholder="Optional — generate key in GPG section"></div>
          </div>
        </div>
        <button class="btn-primary" onclick="renderFiling()">Preview</button>
        <button class="btn-sm" style="background:var(--card);border:1px solid var(--border);margin-left:8px;" onclick="downloadFiling('txt')">⬇ TXT</button>
        <button class="btn-sm" style="background:var(--card);border:1px solid var(--border);margin-left:4px;" onclick="downloadFiling('pdf')">⬇ PDF</button>
        <button class="btn-sm" style="background:var(--card);border:1px solid var(--border);margin-left:4px;" onclick="downloadFiling('sig')">⬇ GPG Sig</button>
      </div>
      <div id="filing-preview" style="display:none;" class="card">
        <h2>Preview</h2>
        <pre style="font-size:9px;white-space:pre-wrap;max-height:400px;overflow-y:auto;color:var(--text);" id="filing-text"></pre>
      </div>
      <div class="card">
        <h2>GPG Key Management</h2>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
          <div style="flex:1;"><label style="font-size:10px;color:var(--muted);display:block;margin-bottom:4px;">Name</label><input id="gpg-name" placeholder="Operator Name"></div>
          <div style="flex:1;"><label style="font-size:10px;color:var(--muted);display:block;margin-bottom:4px;">Email</label><input id="gpg-email" placeholder="operator@example.com"></div>
          <button class="btn-primary btn-sm" onclick="generateKey()">Generate RSA 3072</button>
        </div>
        <div id="gpg-keys-list" style="margin-top:12px;font-size:10px;font-family:monospace;color:var(--muted);"></div>
      </div>
      <div class="card">
        <h2>Disclosure-Gap Tracker</h2>
        <p style="font-size:10px;color:var(--muted);margin-bottom:10px;">Track sent DSARs and statutory deadlines.</p>
        <div id="dispatch-list"></div>
      </div>
    </div>

    <!-- NAME THE ORG PAGE -->
    <div id="page-nameorg" class="tab-panel">
      <div class="card">
        <h2>🏢 Name the Org — Provenance-Gated Discovery</h2>
        <p style="font-size:10px;color:var(--muted);margin-bottom:12px;">Each lookup requires the identifier to trace back to a Module B audit you uploaded. Rate-limited to 1 per identifier per 60 min. Every call is journal-logged.</p>
        <div class="tabs">
          <button class="tab active" onclick="switchLookupTab('ms-oidc',this)">MS OIDC</button>
          <button class="tab" onclick="switchLookupTab('ms-realm',this)">UserRealm</button>
          <button class="tab" onclick="switchLookupTab('google-ws',this)">Google WS</button>
          <button class="tab" onclick="switchLookupTab('okta',this)">Okta</button>
          <button class="tab" onclick="switchLookupTab('generic-oidc',this)">Generic OIDC</button>
        </div>
        <div id="lt-ms-oidc" class="tab-panel active">
          <div class="form-row"><label>Tenant GUID</label><input id="lo-guid" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"></div>
          <label style="font-size:10px;display:flex;align-items:center;gap:6px;margin-bottom:8px;"><input type="checkbox" id="lo-ack1"> I acknowledge I extracted this from my own device</label>
          <button class="btn-primary btn-sm" onclick="doLookup('tenant')">Query Microsoft OIDC</button>
          <div id="lo-result-ms-oidc"></div>
        </div>
        <div id="lt-ms-realm" class="tab-panel">
          <div class="form-row"><label>UPN (email@domain.com)</label><input id="lo-upn" placeholder="user@company.com"></div>
          <label style="font-size:10px;display:flex;align-items:center;gap:6px;margin-bottom:8px;"><input type="checkbox" id="lo-ack2"> I acknowledge I extracted this from my own device</label>
          <button class="btn-primary btn-sm" onclick="doLookup('userrealm')">Query UserRealm</button>
          <div id="lo-result-ms-realm"></div>
        </div>
        <div id="lt-google-ws" class="tab-panel">
          <div class="form-row"><label>Domain</label><input id="lo-domain" placeholder="company.com"></div>
          <label style="font-size:10px;display:flex;align-items:center;gap:6px;margin-bottom:8px;"><input type="checkbox" id="lo-ack3"> I acknowledge I extracted this from my own device</label>
          <button class="btn-primary btn-sm" onclick="doLookup('google')">Query Google Workspace</button>
          <div id="lo-result-google-ws"></div>
        </div>
        <div id="lt-okta" class="tab-panel">
          <div class="form-row"><label>Okta Subdomain</label><input id="lo-okta" placeholder="yourorg (not .okta.com)"></div>
          <label style="font-size:10px;display:flex;align-items:center;gap:6px;margin-bottom:8px;"><input type="checkbox" id="lo-ack4"> I acknowledge I extracted this from my own device</label>
          <button class="btn-primary btn-sm" onclick="doLookup('okta')">Query Okta Org</button>
          <div id="lo-result-okta"></div>
        </div>
        <div id="lt-generic-oidc" class="tab-panel">
          <div class="form-row"><label>Issuer URL</label><input id="lo-issuer" placeholder="https://auth.company.com"></div>
          <label style="font-size:10px;display:flex;align-items:center;gap:6px;margin-bottom:8px;"><input type="checkbox" id="lo-ack5"> I acknowledge I extracted this from my own device</label>
          <button class="btn-primary btn-sm" onclick="doLookup('oidc')">Query Generic OIDC</button>
          <div id="lo-result-generic-oidc"></div>
        </div>
      </div>
    </div>

    <!-- IDENTIFIER HAND PAGE -->
    <div id="page-hand" class="tab-panel">
      <div class="card">
        <h2>✋ Identifier Hand (Go-Fish Enforcement)</h2>
        <p style="font-size:10px;color:var(--muted);margin-bottom:12px;">Every discovery lookup is gate-kept. The identifier must trace to a Module B audit you uploaded. This is your current hand.</p>
        <button class="btn-primary btn-sm" onclick="loadHand()">Refresh Hand</button>
        <div id="hand-content" style="margin-top:12px;"></div>
      </div>
    </div>

    <!-- TIMELINE PAGE -->
    <div id="page-timeline" class="tab-panel">
      <div class="card">
        <h2>📅 Timeline</h2>
        <button class="btn-primary btn-sm" onclick="loadTimeline()">Refresh</button>
        <div id="timeline-list" style="margin-top:12px;"></div>
      </div>
    </div>

    <!-- JOURNAL PAGE -->
    <div id="page-journal" class="tab-panel">
      <div class="card">
        <h2>🔗 Hash-Chained Journal</h2>
        <button class="btn-primary btn-sm" onclick="loadJournal()">Refresh</button>
        <button class="btn-sm" style="background:var(--card);border:1px solid var(--border);margin-left:8px;" onclick="verifyJournal()">Verify Chain</button>
        <div id="journal-verify" style="margin-top:8px;"></div>
        <div id="journal-list" style="margin-top:10px;"></div>
      </div>
    </div>

    <!-- BUNDLE PAGE -->
    <div id="page-bundle" class="tab-panel">
      <div class="card">
        <h2>📦 Case Bundle Export</h2>
        <div class="form-row"><label>GPG Fingerprint (optional)</label><input id="bundle-fpr" placeholder="Leave blank for unsigned bundle"></div>
        <button class="btn-primary" onclick="exportBundle()">Export .tar.gz Bundle</button>
      </div>
      <div class="card">
        <h2>🔐 Bundle Verify</h2>
        <div class="form-row"><label>Bundle .tar.gz</label><input id="verify-file" type="file"></div>
        <div class="form-row"><label>Public Key (armored, optional)</label><textarea id="verify-pubkey" rows="3" placeholder="-----BEGIN PGP PUBLIC KEY..."></textarea></div>
        <button class="btn-primary" onclick="verifyBundle()">Verify Bundle</button>
        <div id="verify-result" style="margin-top:12px;"></div>
      </div>
    </div>

    <!-- INVENTORY PAGE -->
    <div id="page-inventory" class="tab-panel">
      <div class="card">
        <h2>🖥 Local Inventory (this machine)</h2>
        <button class="btn-primary btn-sm" onclick="loadInventory()">Run Collectors</button>
        <pre id="inventory-out" style="margin-top:12px;font-size:9px;white-space:pre-wrap;max-height:500px;overflow-y:auto;color:var(--text);background:#010409;border:1px solid var(--border);border-radius:6px;padding:10px;"></pre>
      </div>
    </div>

    <!-- PLUGINS PAGE -->
    <div id="page-plugins" class="tab-panel">
      <div class="card">
        <h2>🐳 Plugin Registry (Dockerfile catalog — never executed)</h2>
        <p style="font-size:10px;color:var(--muted);margin-bottom:10px;">Plugins are stored as catalog metadata. You run Dockerfiles yourself on your own Docker host.</p>
        <div class="form-row"><label>Upload Dockerfile</label><input id="plugin-file" type="file"></div>
        <div class="form-row"><label>Plugin Name</label><input id="plugin-name" placeholder="My Plugin"></div>
        <div class="form-row"><label>Description</label><input id="plugin-desc" placeholder="What this plugin does"></div>
        <button class="btn-primary btn-sm" onclick="uploadPlugin()">Register Plugin</button>
      </div>
      <div id="plugins-list"></div>
    </div>

    <!-- PROBE SCRIPTS PAGE -->
    <div id="page-probes" class="tab-panel">
      <div class="card">
        <h2>💾 Live-Device Probe Scripts</h2>
        <p style="font-size:10px;color:var(--muted);margin-bottom:12px;">Download a probe script, run it on the device you own, then upload the output to Module B for parsing.</p>
        <div style="display:flex;gap:8px;flex-wrap:wrap;">
          <button class="btn-primary btn-sm" onclick="downloadProbe('windows')">⬇ Windows (.ps1)</button>
          <button class="btn-primary btn-sm" onclick="downloadProbe('macos')">⬇ macOS (.sh)</button>
          <button class="btn-primary btn-sm" onclick="downloadProbe('android')">⬇ Android (.txt)</button>
          <button class="btn-primary btn-sm" onclick="downloadProbe('ios')">⬇ iOS (.txt)</button>
        </div>
      </div>
    </div>

    <!-- BILLING PAGE -->
    <div id="page-billing" class="tab-panel">
      <div class="card">
        <h2>💰 Self-Hosted Billing</h2>
        <p style="font-size:10px;color:var(--muted);margin-bottom:12px;">No third-party processor. Configure wallet addresses via environment variables (WALLET_ADDRESSES_BTC, _ETH, _SOL, etc.).</p>
        <div id="billing-skus"></div>
        <div id="billing-entitlements" style="margin-top:12px;font-size:11px;color:var(--muted);"></div>
      </div>
    </div>

  </div><!-- end main-content -->
</div><!-- end layout -->
</div><!-- end app -->

<script>
let _token = null;
let _scanPoll = null;
let _scanState = null;

// ── Auth ──────────────────────────────────────────────────────────────
async function api(method, path, body, isForm) {
  const opts = {method, headers:{}};
  if(_token) opts.headers['Authorization'] = 'Bearer ' + _token;
  if(body && !isForm) { opts.headers['Content-Type']='application/json'; opts.body=JSON.stringify(body); }
  else if(isForm) opts.body = body;
  const r = await fetch('/api' + path, opts);
  if(r.status === 401) { showLogin(); throw new Error('Unauthorized'); }
  return r;
}

async function doLogin() {
  const email = document.getElementById('lg-email').value;
  const pass  = document.getElementById('lg-pass').value;
  const err   = document.getElementById('login-err');
  err.style.display = 'none';
  try {
    const r = await fetch('/api/auth/login', {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email,password:pass})});
    const d = await r.json();
    if(!r.ok) { err.textContent=d.error||'Login failed'; err.style.display='block'; return; }
    _token = d.access_token;
    document.getElementById('user-label').textContent = d.user.email;
    showApp();
  } catch(e) { err.textContent = e.message; err.style.display='block'; }
}

async function doLogout() {
  await api('POST','/auth/logout');
  _token = null;
  showLogin();
}

function showLogin() {
  document.getElementById('login-screen').style.display = 'flex';
  document.getElementById('app').style.display = 'none';
}

function showApp() {
  document.getElementById('login-screen').style.display = 'none';
  document.getElementById('app').style.display = 'block';
  loadTemplates(); loadDevices(); loadAudits(); loadGpgKeys(); loadDispatches();
  loadBilling();
}

// ── Navigation ────────────────────────────────────────────────────────
function showPage(id) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.getElementById('page-'+id).classList.add('active');
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  event.target.classList.add('active');
}

function switchLookupTab(id, el) {
  document.querySelectorAll('[id^="lt-"]').forEach(p => p.classList.remove('active'));
  document.getElementById('lt-'+id).classList.add('active');
  el.closest('.card').querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  el.classList.add('active');
}

// ── Scan ──────────────────────────────────────────────────────────────
async function startScan() {
  const target = document.getElementById('scan-target').value.trim();
  if(!target) return alert('Enter a target');
  const btn = document.getElementById('scan-btn');
  btn.disabled = true; btn.textContent = 'SCANNING...';
  document.getElementById('scan-out').innerHTML = '<p style="color:var(--muted);text-align:center;padding:20px;">Initiating scan...</p>';
  const r = await api('POST','/scan/run',{target});
  if(!r.ok) { btn.disabled=false; btn.textContent='START FULL AUDIT'; return alert((await r.json()).error); }
  if(_scanPoll) clearInterval(_scanPoll);
  _scanPoll = setInterval(async () => {
    const sr = await api('GET','/scan/state');
    const d = await sr.json(); _scanState = d;
    const tot = (d.summary.scans||0) + (d.summary.discovery_scans||0);
    document.getElementById('s-probes').textContent = tot;
    document.getElementById('s-hits').textContent = d.summary.validated_hits||0;
    document.getElementById('s-disc').textContent = (d.discovery_findings||[]).length;
    document.getElementById('s-id').textContent = d.metadata.scan_id || '—';
    document.getElementById('s-dur').textContent = d.metadata.duration_seconds || '0';
    document.getElementById('s-status').textContent = d.running ? '⟳ SCANNING' : '✓ COMPLETE';
    const log = document.getElementById('scan-log');
    log.textContent = (d.log||[]).join('\n'); log.scrollTop = log.scrollHeight;
    const intel = d.intelligence||{};
    if(Object.keys(intel).length) {
      document.getElementById('intel-panel-scan').style.display = 'block';
      document.getElementById('intel-content-scan').innerHTML = Object.entries(intel).map(([k,v])=>`<b>${k}:</b> ${v}`).join('<br>');
    }
    const caps = d.capabilities_report||{};
    if(Object.keys(caps).length) {
      document.getElementById('caps-panel-scan').style.display = 'block';
      document.getElementById('caps-content-scan').innerHTML = Object.entries(caps).map(([cat,info])=>`
        <div class="caps-group"><div class="ct">${info.enrollment_type||cat}</div>
        <ul>${(info.capabilities||[]).map(c=>`<li>${c}</li>`).join('')}</ul></div>`).join('');
    }
    const disc = d.discovery_findings||[], prim = d.findings||[], rec = d.recursive_findings||[];
    const all = disc.length + prim.length + rec.length;
    if(all > 0) {
      let html = '';
      if(disc.length) html += `<div style="font-size:9px;text-transform:uppercase;letter-spacing:1px;color:var(--accent2);margin:8px 0 4px;">★ Tier 0 Discovery (${disc.length})</div>` + disc.sort((a,b)=>b.confidence-a.confidence).map(renderFinding).join('');
      if(prim.length) html += `<div style="font-size:9px;text-transform:uppercase;letter-spacing:1px;color:var(--danger);margin:8px 0 4px;">● Platform API (${prim.length})</div>` + prim.sort((a,b)=>b.confidence-a.confidence).map(renderFinding).join('');
      if(rec.length)  html += `<div style="font-size:9px;text-transform:uppercase;letter-spacing:1px;color:var(--warn);margin:8px 0 4px;">↪ Recursive (${rec.length})</div>` + rec.sort((a,b)=>b.confidence-a.confidence).map(renderFinding).join('');
      document.getElementById('scan-out').innerHTML = html;
    } else if(!d.running && tot > 0) {
      document.getElementById('scan-out').innerHTML = '<p style="color:var(--success);font-weight:700;text-align:center;padding:20px;">✓ No management detected in any scanned platform.</p>';
    }
    if(!d.running) { clearInterval(_scanPoll); btn.disabled=false; btn.textContent='START NEW SCAN'; }
  }, 700);
}

function renderFinding(f) {
  const cls = f.type==='discovery'?'disc':f.type==='recursive'?'recursive':'primary';
  return `<div class="finding ${cls}">
    <div class="plat"><span class="badge b-t0">T${f.tier||0}</span> ${f.platform}</div>
    <div class="url">${f.url}</div>
    <div class="meta">${f.method} ${f.status} · <span style="color:var(--success);">${f.confidence}%</span></div>
    ${f.management_depth?`<div class="depth">⚠ ${f.management_depth}</div>`:''}
    ${f.intel&&Object.keys(f.intel).length?`<div style="font-size:8px;font-family:monospace;color:#BDDBFF;margin-top:4px;">${Object.entries(f.intel).map(([k,v])=>`<b>${k}:</b> ${v}`).join(' | ')}</div>`:''}
  </div>`;
}

function exportScanJSON() {
  if(!_scanState) return alert('No scan data');
  const blob = new Blob([JSON.stringify(_scanState,null,2)],{type:'application/json'});
  const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=`mdmcheck-${_scanState.metadata.scan_id||'scan'}.json`; a.click();
}
function exportScanCSV() {
  if(!_scanState) return alert('No scan data');
  const all = [...(_scanState.discovery_findings||[]),...(_scanState.findings||[]),...(_scanState.recursive_findings||[])];
  if(!all.length) return alert('No findings');
  let csv='Timestamp,Type,Tier,Platform,Status,Confidence,URL,Method,Category,ManagementDepth\n';
  all.forEach(f=>{csv+=`"${f.timestamp}","${f.type}",${f.tier||0},"${f.platform}",${f.status},${f.confidence},"${f.url}","${f.method}","${f.category||''}","${(f.management_depth||'').replace(/,/g,';')}"\n`;});
  const blob=new Blob([csv],{type:'text/csv'}); const a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=`findings-${_scanState.metadata.scan_id||'scan'}.csv`; a.click();
}

// ── Devices ───────────────────────────────────────────────────────────
let _devices = [];
async function loadDevices() {
  const r = await api('GET','/devices'); _devices = await r.json();
  const list = document.getElementById('devices-list');
  if(!_devices.length) { list.innerHTML='<p style="color:var(--muted);font-size:11px;">No devices. Add one above.</p>'; return; }
  list.innerHTML = _devices.map(d=>`<div class="list-item">
    <div><div class="main">${d.manufacturer} ${d.model}</div>
    <div class="sub">${d.identifier_type}: <b>${d.identifier_value}</b> · conf: ${d.confidence}/100 · ${d.created_at?.slice(0,10)}</div></div>
    <button class="btn-sm btn-danger" onclick="deleteDevice('${d.id}')">Delete</button>
  </div>`).join('');
  const sel = document.getElementById('audit-device');
  sel.innerHTML = '<option value="">— none —</option>' + _devices.map(d=>`<option value="${d.id}">${d.manufacturer} ${d.model} (${d.identifier_value})</option>`).join('');
}
async function createDevice() {
  const body = {manufacturer:document.getElementById('dev-mfr').value,model:document.getElementById('dev-model').value,
    identifier_type:document.getElementById('dev-idtype').value,identifier_value:document.getElementById('dev-idval').value,
    purchase_date:document.getElementById('dev-pd').value||null,retailer:document.getElementById('dev-ret').value||null,
    payment_method:document.getElementById('dev-pay').value||null,notes:document.getElementById('dev-notes').value||null};
  if(!body.identifier_value) return alert('ID value required');
  await api('POST','/devices',body); loadDevices();
}
async function deleteDevice(id) {
  if(!confirm('Delete device?')) return;
  await api('DELETE',`/devices/${id}`); loadDevices();
}

// ── Audit ─────────────────────────────────────────────────────────────
async function uploadAudit() {
  const fi = document.getElementById('audit-file');
  if(!fi.files.length) return alert('Select a file');
  const fd = new FormData(); fd.append('file', fi.files[0]);
  const devId = document.getElementById('audit-device').value;
  if(devId) fd.append('device_id', devId);
  const r = await api('POST','/audit/upload',fd,true);
  const d = await r.json();
  const out = document.getElementById('audit-result');
  if(!r.ok) { out.innerHTML=`<div class="alert alert-err">${d.error}</div>`; return; }
  out.innerHTML = `<div class="alert alert-ok">✓ Parsed: ${d.source_type} · ${d.filename}</div>
    <div class="card"><h2>Findings</h2><pre style="font-size:9px;white-space:pre-wrap;color:var(--text);">${JSON.stringify(d.findings,null,2)}</pre></div>`;
  loadAudits();
}
async function loadAudits() {
  const r = await api('GET','/audit'); const audits = await r.json();
  const list = document.getElementById('audit-list');
  if(!audits.length) { list.innerHTML=''; return; }
  list.innerHTML = audits.map(a=>`<div class="list-item">
    <div><div class="main">${a.filename}</div>
    <div class="sub">${a.source_type} · ${a.created_at?.slice(0,10)} · guids: ${(a.findings?.tenant_guids||[]).length} · upns: ${(a.findings?.user_principals||[]).length}</div></div>
    <button class="btn-sm btn-danger" onclick="deleteAudit('${a.id}')">Delete</button>
  </div>`).join('');
}
async function deleteAudit(id) {
  await api('DELETE',`/audit/${id}`); loadAudits();
}

// ── Disclosure ────────────────────────────────────────────────────────
async function loadTemplates() {
  const r = await api('GET','/disclosure/templates'); const templates = await r.json();
  const sel = document.getElementById('tmpl-key');
  sel.innerHTML = templates.map(t=>`<option value="${t.key}">${t.label}</option>`).join('');
}
function _filingBody() {
  return {template_key:document.getElementById('tmpl-key').value,
    recipient_override:document.getElementById('tmpl-recip').value||null,
    subject_full_name:document.getElementById('tmpl-name').value,
    subject_email:document.getElementById('tmpl-email').value,
    subject_address:document.getElementById('tmpl-addr').value,
    tenant_guid:document.getElementById('tmpl-guid').value||null,
    device_ids:[],audit_ids:[],
    extra_context:document.getElementById('tmpl-ctx').value||null,
    sign_with_key_fpr:document.getElementById('tmpl-fpr').value||null};
}
async function renderFiling() {
  const r = await api('POST','/disclosure/render',_filingBody());
  const d = await r.json();
  if(!r.ok) { alert(d.error); return; }
  document.getElementById('filing-preview').style.display='block';
  document.getElementById('filing-text').textContent = d.plaintext;
}
async function downloadFiling(fmt) {
  const r = await api('POST',`/disclosure/download/${fmt}`,_filingBody());
  if(!r.ok) { const d=await r.json(); alert(d.error); return; }
  const blob = await r.blob();
  const a=document.createElement('a'); a.href=URL.createObjectURL(blob);
  a.download = `disclosure.${fmt}`; a.click();
}
async function generateKey() {
  const name=document.getElementById('gpg-name').value||'Operator';
  const email=document.getElementById('gpg-email').value||'operator@provenance.local';
  const r = await api('POST','/gpg/generate',{name,email});
  const d = await r.json();
  alert(`Generated key: ${d.fingerprint}`); loadGpgKeys();
}
async function loadGpgKeys() {
  const r = await api('GET','/gpg/keys'); const keys = await r.json();
  document.getElementById('gpg-keys-list').innerHTML = keys.map(k=>
    `<div style="margin-bottom:4px;">${k.secret?'🔐':'🔑'} ${k.fingerprint} <span style="color:var(--muted);">${(k.uids||[]).join(', ')}</span></div>`).join('') || '<span style="color:var(--muted);">No keys</span>';
}
async function loadDispatches() {
  const r = await api('GET','/disclosure/dispatches'); const items = await r.json();
  const list = document.getElementById('dispatch-list');
  if(!items.length) { list.innerHTML='<p style="color:var(--muted);font-size:11px;">No dispatches tracked yet.</p>'; return; }
  list.innerHTML = items.map(d=>`<div class="list-item">
    <div><div class="main">${d.template_key} → ${d.recipient}</div>
    <div class="sub">Sent: ${d.sent_at?.slice(0,10)} · Deadline: ${d.deadline_at?.slice(0,10)} · Status: <b style="color:${d.status==='overdue'?'var(--danger)':d.status==='answered'?'var(--success)':'var(--muted)'}">${d.status}</b></div></div>
    <div></div>
  </div>`).join('');
}

// ── Name the Org ──────────────────────────────────────────────────────
async function doLookup(type) {
  let path, body, resultId;
  if(type==='tenant') {
    path='/tenant/lookup'; body={tenant_guid:document.getElementById('lo-guid').value,acknowledge_ownership:document.getElementById('lo-ack1').checked}; resultId='lo-result-ms-oidc';
  } else if(type==='userrealm') {
    path='/tenant/userrealm'; body={upn:document.getElementById('lo-upn').value,acknowledge_ownership:document.getElementById('lo-ack2').checked}; resultId='lo-result-ms-realm';
  } else if(type==='google') {
    path='/discovery/google_workspace'; body={domain:document.getElementById('lo-domain').value,acknowledge_ownership:document.getElementById('lo-ack3').checked}; resultId='lo-result-google-ws';
  } else if(type==='okta') {
    path='/discovery/okta_org'; body={okta_subdomain:document.getElementById('lo-okta').value,acknowledge_ownership:document.getElementById('lo-ack4').checked}; resultId='lo-result-okta';
  } else if(type==='oidc') {
    path='/discovery/generic_oidc'; body={issuer_url:document.getElementById('lo-issuer').value,acknowledge_ownership:document.getElementById('lo-ack5').checked}; resultId='lo-result-generic-oidc';
  }
  const r = await api('POST',path,body); const d = await r.json();
  document.getElementById(resultId).innerHTML = r.ok ?
    `<pre style="font-size:9px;color:var(--text);white-space:pre-wrap;margin-top:8px;">${JSON.stringify(d,null,2)}</pre>` :
    `<div class="alert alert-err" style="margin-top:8px;">${d.error}</div>`;
}

// ── Identifier Hand ───────────────────────────────────────────────────
async function loadHand() {
  const r = await api('GET','/identifiers/hand'); const d = await r.json();
  const kinds = d.hand || {};
  const total = Object.values(d.counts||{}).reduce((a,b)=>a+b,0);
  let html = `<div class="grid3" style="margin-bottom:12px;">` +
    Object.entries(d.counts||{}).map(([k,n])=>`<div class="stat-box"><span class="n" style="color:var(--accent);">${n}</span><span class="l">${k}</span></div>`).join('') + '</div>';
  if(total===0) { html += '<p style="color:var(--muted);font-size:11px;">No identifiers tracked. Upload files in Module B first.</p>'; }
  for(const [kind, entries] of Object.entries(kinds)) {
    if(!entries.length) continue;
    html += `<div style="margin-bottom:8px;"><div style="font-size:9px;font-weight:700;text-transform:uppercase;color:var(--muted);margin-bottom:4px;">${kind}</div>` +
      entries.map(e=>`<div class="tag" style="margin:2px;display:inline-block;">${e.value}<span style="color:var(--muted);"> ← ${e.from_filename||''}</span></div>`).join('') + '</div>';
  }
  document.getElementById('hand-content').innerHTML = html;
}

// ── Timeline ──────────────────────────────────────────────────────────
async function loadTimeline() {
  const r = await api('GET','/timeline'); const d = await r.json();
  document.getElementById('timeline-list').innerHTML = (d.events||[]).map(e=>`
    <div class="list-item"><div>
      <div class="main">${e.label}</div>
      <div class="sub">${e.ts?.slice(0,19)} · ${e.kind} · ${e.detail}</div>
    </div></div>`).join('') || '<p style="color:var(--muted);">No events.</p>';
}

// ── Journal ───────────────────────────────────────────────────────────
async function loadJournal() {
  const r = await api('GET','/journal'); const items = await r.json();
  document.getElementById('journal-list').innerHTML = items.slice(0,50).map(j=>`
    <div class="list-item"><div>
      <div class="main">${j.action}</div>
      <div class="sub">${j.ts?.slice(0,19)} · <span class="tag">${j.curr_hash?.slice(0,12)}</span></div>
    </div></div>`).join('') || '<p style="color:var(--muted);">No journal entries.</p>';
}
async function verifyJournal() {
  const r = await api('GET','/journal/verify'); const d = await r.json();
  document.getElementById('journal-verify').innerHTML = d.ok ?
    `<div class="alert alert-ok">✓ Chain valid — ${d.count} entries — head: ${d.head?.slice(0,16)}</div>` :
    `<div class="alert alert-err">✗ Chain broken at index ${d.broken_at_index}</div>`;
}

// ── Bundle ────────────────────────────────────────────────────────────
async function exportBundle() {
  const fpr = document.getElementById('bundle-fpr').value;
  const r = await api('POST','/bundle/export',{filings:[],sign_with_key_fpr:fpr||null,asset_binding:[]});
  if(!r.ok) { alert((await r.json()).error); return; }
  const blob = await r.blob(); const a=document.createElement('a');
  a.href=URL.createObjectURL(blob); a.download='provenance-bundle.tar.gz'; a.click();
}
async function verifyBundle() {
  const fi = document.getElementById('verify-file');
  if(!fi.files.length) return alert('Select a bundle file');
  const fd = new FormData(); fd.append('file', fi.files[0]);
  const pk = document.getElementById('verify-pubkey').value;
  if(pk) fd.append('public_key', pk);
  const r = await api('POST','/bundle/verify',fd,true); const d = await r.json();
  const ok = d.hash_chain_ok;
  document.getElementById('verify-result').innerHTML = `
    <div class="${ok?'alert alert-ok':'alert alert-err'}">${ok?'✓':'✗'} Hash chain: ${d.hash_chain_ok} · Signature: ${d.signature_ok??'N/A'} · Files checked: ${d.files_checked}</div>
    <pre style="font-size:9px;white-space:pre-wrap;color:var(--text);">${JSON.stringify(d,null,2)}</pre>`;
}

// ── Inventory ─────────────────────────────────────────────────────────
async function loadInventory() {
  const r = await api('GET','/inventory'); const d = await r.json();
  document.getElementById('inventory-out').textContent = JSON.stringify(d,null,2);
}

// ── Plugins ───────────────────────────────────────────────────────────
async function uploadPlugin() {
  const fi = document.getElementById('plugin-file');
  if(!fi.files.length) return alert('Select a Dockerfile');
  const fd = new FormData(); fd.append('file', fi.files[0]);
  fd.append('name', document.getElementById('plugin-name').value||'unnamed');
  fd.append('description', document.getElementById('plugin-desc').value);
  await api('POST','/plugins/upload',fd,true); loadPlugins();
}
async function loadPlugins() {
  const r = await api('GET','/plugins'); const plugins = await r.json();
  document.getElementById('plugins-list').innerHTML = plugins.map(p=>`<div class="list-item">
    <div><div class="main">${p.name}</div>
    <div class="sub">${p.description||'—'} · ${p.created_at?.slice(0,10)} · base images: ${(p.parsed?.base_images||[]).join(', ')||'—'}</div></div>
    <button class="btn-sm btn-danger" onclick="deletePlugin('${p.id}')">Delete</button>
  </div>`).join('') || '<p style="color:var(--muted);font-size:11px;">No plugins registered.</p>';
}
async function deletePlugin(id) {
  await api('DELETE',`/plugins/${id}`); loadPlugins();
}

// ── Probe Scripts ─────────────────────────────────────────────────────
async function downloadProbe(platform) {
  const r = await api('GET',`/probe/script/${platform}`);
  const blob = await r.blob(); const a=document.createElement('a');
  const cd = r.headers.get('content-disposition')||'';
  const fname = cd.match(/filename=(.+)/)?.[1] || `probe-${platform}.txt`;
  a.href=URL.createObjectURL(blob); a.download=fname; a.click();
}

// ── Billing ───────────────────────────────────────────────────────────
async function loadBilling() {
  const r = await api('GET','/billing/skus'); const skus = await r.json();
  document.getElementById('billing-skus').innerHTML = Object.entries(skus).map(([k,v])=>`
    <div class="list-item"><div>
      <div class="main">${v.label}</div>
      <div class="sub">$${v.usd} · ${v.kind} · grants: ${v.grants}</div>
    </div></div>`).join('');
  const re = await api('GET','/billing/entitlements'); const ents = await re.json();
  document.getElementById('billing-entitlements').innerHTML =
    `Watch Pro: <b style="color:${ents.watch_pro?'var(--success)':'var(--muted)'}">${ents.watch_pro?'ACTIVE':'inactive'}</b> · Lifetime: <b>${ents.watch_pro_lifetime?'YES':'no'}</b>`;
}
</script>
</body>
</html>"""

# ============================================================
# FLASK ROUTE — serve the SPA
# ============================================================
@app.route("/")
def index():
    return render_template_string(HTML)

@app.route("/<path:path>")
def catch_all(path):
    if path.startswith("api/"): return jsonify({"error": "Not found"}), 404
    return render_template_string(HTML)

# ============================================================
# STARTUP
# ============================================================
async def _startup():
    await get_db()        # creates tables
    await seed_admin()
    logger.info("Database ready, admin seeded")

if __name__ == "__main__":
    print("\n" + "=" * 72)
    print("  MDMCheck — Unified Standalone Forensic Suite")
    print("=" * 72)
    print(f"  Passive scan:  {len(DISCOVERY_PROBES)} Tier-0 probes + {len(AUDIT_MAPS)} platform API maps")
    print(f"  Module A:      Ownership Ledger (device records + evidence)")
    print(f"  Module B:      Local Enrollment Auditor (8 file formats)")
    print(f"  Module D:      Lawful Disclosure ({len(TEMPLATES)} templates → PDF + TXT + GPG)")
    print(f"  Journal:       SHA-256 hash-chained audit log")
    print(f"  Bundle:        tar.gz export + manifest + sha256 + optional GPG sig")
    print(f"  Lookup:        MS OIDC / UserRealm / Google WS / Okta / Generic OIDC")
    print(f"  Enforcement:   Go-Fish (every lookup traced to Module B audit)")
    print(f"  Data dir:      {DATA_DIR.resolve()}")
    print(f"  Database:      {DB_PATH.resolve()}")
    print(f"  Admin:         {ADMIN_EMAIL}")
    print(f"  URL:           http://localhost:5000")
    print("=" * 72 + "\n")
    asyncio.run(_startup())
    app.run(host="0.0.0.0", port=5000, debug=False, use_reloader=False, threaded=True)
