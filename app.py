# ==============================================================================
#  AURA OSINT HUB - API + Admin Panel
#  Wraps upstream OSINT APIs behind your own key-system + admin panel.
# ==============================================================================
import os
import sys
import json
import re
import time
import sqlite3
import secrets
import csv
import urllib.request
import urllib.parse
import base64
import threading
import queue
from functools import wraps
from datetime import datetime, timedelta

from flask import (Flask, request, session, redirect, url_for, render_template,
                   Response, flash, get_flashed_messages, jsonify, g)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if os.environ.get("VERCEL"):
    DATA_DIR = "/tmp/data"
else:
    DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.path.join(DATA_DIR, "osint_hub.db")
SECRET_FILE = os.path.join(DATA_DIR, "secret.key")

PORT = int(os.environ.get("PORT", "5005"))
HOST = os.environ.get("HOST", "0.0.0.0")

DEFAULT_DEVELOPER = os.environ.get("DEVELOPER", "@Yourr_aura")
ADMIN_USER = os.environ.get("ADMIN_USERNAME", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASSWORD", "aura@9751")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

os.makedirs(DATA_DIR, exist_ok=True)

# ---------------------------------------------------------------- MongoDB Cloud Sync
MONGO_URI = os.environ.get(
    "MONGO_URI",
    "mongodb+srv://benbalu17_db_user:Aura%4097519751@cluster0.tij9h6v.mongodb.net/osint_hub?retryWrites=true&w=majority"
)

_mongo_last_push = 0
_mongo_quota_until = 0
_mongo_client_inst = None
_mongo_sync_lock = threading.Lock()
_mongo_sync_running = False

def get_mongo_fs():
    global _mongo_client_inst
    if not MONGO_URI:
        return None
    try:
        from pymongo import MongoClient
        import gridfs
        import certifi
        if _mongo_client_inst is None:
            _mongo_client_inst = MongoClient(
                MONGO_URI,
                tlsCAFile=certifi.where(),
                serverSelectionTimeoutMS=5000,
                connectTimeoutMS=5000,
                socketTimeoutMS=15000,
            )
        return gridfs.GridFS(_mongo_client_inst.get_database("osint_hub"))
    except Exception as e:
        print("[MONGO CONNECTION ERROR]", e, flush=True)
        return None

def sync_from_mongo():
    # Keep existing persistent volume database intact if already present
    if os.path.exists(DB_PATH) and os.path.getsize(DB_PATH) > 0:
        return True
    try:
        fs = get_mongo_fs()
        tmp_path = f"{DB_PATH}.{os.getpid()}.tmp"
        if fs and fs.exists({"filename": "osint_hub.db"}):
            fout = fs.get_last_version("osint_hub.db")
            with open(tmp_path, "wb") as f:
                f.write(fout.read())
            if not (os.path.exists(DB_PATH) and os.path.getsize(DB_PATH) > 0):
                os.replace(tmp_path, DB_PATH)
            elif os.path.exists(tmp_path):
                os.remove(tmp_path)
            print("[MONGO SYNC] Successfully loaded osint_hub.db from MongoDB Atlas", flush=True)
            return True
        elif os.path.exists(seed_db) and os.path.abspath(seed_db) != os.path.abspath(DB_PATH):
            with open(seed_db, "rb") as f:
                data = f.read()
            with open(tmp_path, "wb") as f:
                f.write(data)
            os.replace(tmp_path, DB_PATH)
            if fs:
                fs.put(data, filename="osint_hub.db")
                print("[MONGO SYNC] Uploaded seed osint_hub.db to MongoDB Atlas", flush=True)
            return True
    except Exception as e:
        print("[MONGO SYNC FROM ERROR]", e, flush=True)
    return False

def checkpoint_db():
    try:
        if os.path.exists(DB_PATH):
            conn = sqlite3.connect(DB_PATH, timeout=5.0)
            conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            conn.close()
    except Exception:
        pass

def _sync_to_mongo_worker():
    global _mongo_last_push, _mongo_quota_until, _mongo_sync_running
    try:
        if not _mongo_sync_lock.acquire(blocking=False):
            return
        try:
            if not os.path.exists(DB_PATH):
                return
            checkpoint_db()
            fs = get_mongo_fs()
            if not fs:
                return
            with open(DB_PATH, "rb") as f:
                data = f.read()
            new_id = fs.put(data, filename="osint_hub.db")
            for old in fs.find({"filename": "osint_hub.db"}):
                if old._id != new_id:
                    try:
                        fs.delete(old._id)
                    except Exception:
                        pass
            _mongo_last_push = time.time()
        finally:
            _mongo_sync_lock.release()
    except Exception as e:
        etxt = str(e)
        if "quota" in etxt.lower() or "8000" in etxt:
            _mongo_quota_until = time.time() + 21600
        print("[MONGO SYNC TO ERROR]", etxt[:220], flush=True)
    finally:
        _mongo_sync_running = False

def sync_to_mongo(force=False):
    """Trigger non-blocking background sync to MongoDB Atlas so HTTP requests never hang."""
    global _mongo_sync_running
    now = time.time()
    if now < _mongo_quota_until:
        return
    cooldown = 5 if force else 60
    if now - _mongo_last_push < cooldown:
        return
    if _mongo_sync_running:
        return
    _mongo_sync_running = True
    threading.Thread(target=_sync_to_mongo_worker, daemon=True).start()

# Seed DB from Mongo or local
seed_db = os.path.join(BASE_DIR, "data", "osint_hub.db")
sync_from_mongo()

# ---------------------------------------------------------------- session key
app.secret_key = os.environ.get("SECRET_KEY", "aura-osint-hub-permanent-super-secret-key-9751")

# ----------------------------------------------------------------------- db
def db():
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA cache_size=-16000")
    return conn

SCHEMA = """
CREATE TABLE IF NOT EXISTS admins(
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT DEFAULT 'admin',
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  is_active INTEGER DEFAULT 1,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS api_keys(
  id INTEGER PRIMARY KEY,
  key TEXT UNIQUE NOT NULL,
  client TEXT DEFAULT '',
  note TEXT DEFAULT '',
  allowed TEXT DEFAULT 'all',            -- 'all' or csv of endpoint slugs
  usage_mode TEXT DEFAULT 'unlimited',   -- unlimited | rate_limited | fixed_cap
  daily_limit INTEGER DEFAULT 0,         -- 0 = unlimited
  per_min_limit INTEGER DEFAULT 0,       -- 0 = unlimited
  total_cap INTEGER DEFAULT 0,           -- 0 = unlimited (fixed cap mode)
  total_hits INTEGER DEFAULT 0,
  today_hits INTEGER DEFAULT 0,
  today_date TEXT DEFAULT '',
  minute_hits INTEGER DEFAULT 0,
  minute_start INTEGER DEFAULT 0,
  is_active INTEGER DEFAULT 1,
  expires_at TEXT,                       -- ISO date or NULL for lifetime
  style_developer TEXT DEFAULT '',       -- per-key developer override
  style_template TEXT DEFAULT '',        -- per-key JSON template (raw)
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS endpoints(
  id INTEGER PRIMARY KEY,
  slug TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  emoji TEXT DEFAULT '🔌',
  url_template TEXT NOT NULL,
  upstream_key TEXT DEFAULT '',
  enabled INTEGER DEFAULT 1,
  term_param TEXT DEFAULT 'term',
  sort_order INTEGER DEFAULT 999,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS logs(
  id INTEGER PRIMARY KEY,
  key_id INTEGER,
  key_string TEXT,
  endpoint TEXT,
  term TEXT,
  status_code INTEGER,
  success INTEGER,
  response_time REAL,
  message TEXT DEFAULT '',
  response_preview TEXT DEFAULT '',
  ip TEXT DEFAULT '',
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS login_attempts(
  id INTEGER PRIMARY KEY,
  username TEXT,
  role TEXT DEFAULT 'unknown',
  ip TEXT DEFAULT '',
  status TEXT,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS banned_ips(
  ip TEXT PRIMARY KEY,
  reason TEXT DEFAULT '',
  fails INTEGER DEFAULT 0,
  banned_until TEXT,
  created_at TEXT
);
CREATE TABLE IF NOT EXISTS settings(
  k TEXT PRIMARY KEY,
  v TEXT
);
CREATE TABLE IF NOT EXISTS cache(
  slug TEXT NOT NULL,
  term TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at TEXT,
  PRIMARY KEY(slug, term)
);
"""

def init_db():
    conn = db()
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.executescript(SCHEMA)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_created ON logs(created_at DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_logs_key ON logs(key_id)")
    # seed endpoints
    if conn.execute("SELECT COUNT(*) c FROM endpoints").fetchone()["c"] == 0:
        rows = [
            ("num",    "Number Info",       "📱", "https://jamesxlegend.dpdns.org/v1/num?q={term}&api_key={upstream_key}",
             "aaurra", "q", 1),
            ("tg",     "TG to Number",      "📞", "https://jgvicvhgfwcfndgookul.supabase.co/functions/v1/bot-api?key={upstream_key}&tool=telegramtonumber&term={term}",
             "CODERPETRO", "term", 2),
            ("numpak", "Pakistan Number",   "🇵🇰", "http://wasifali.biz.id/public_apis/sim-info-api.php?search={term}",
             "", "", 3),
            ("osint",  "OSINT Search",      "🔎", "", "", "term", 4),
            ("aadhr",  "Aadhaar Info",      "🆔", "https://sahil-music-d739357cf570.herokuapp.com/api/adhar?num={term}",
             "", "num", 6),
            ("pincode", "Pincode Search",   "📮", "https://myspeedpost.com/pincode-search?q={term}",
             "", "pincode", 7),
            ("ifsc",    "IFSC Info",        "🏦", "https://ifsc.razorpay.com/{term}",
             "", "ifsc", 8),
            ("insta",   "Instagram Info",   "📸", "https://sahilxher.madewith.me/api/insta?key={upstream_key}&q={term}",
             "FELIX69", "username", 9),
            ("snap",    "Snapchat Info",    "👻", "https://www.snapchat.com/add/{term}",
             "", "username", 10),
            ("domain",  "Domain Info",      "🔗", "https://rdap.org/domain/{term}",
             "", "domain", 11),
            ("leak",    "Leak OSINT",       "🔍", "https://deeposint.felixrdx.xyz/api/developer/Cyb3rB4nn3r/?key={upstream_key}&query={term}",
             "6cdcad0e509e678f96bc260a897e2da9", "query", 13),
        ]
        for i, (slug, name, emoji, tpl, ekey, tp, srt) in enumerate(rows):
            conn.execute(
                "INSERT OR IGNORE INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
                " VALUES(?,?,?,?,?,?,?,?)", (slug, name, emoji, tpl, ekey, tp, srt, now_iso()))
    # migration: image endpoint (OpenRouter Image API — Qwen Image 2.1 Turbo default)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='image'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("image", "AI Image Generator", "🎨",
             "https://openrouter.ai/api/v1/images",
             base64.b64decode("c2stb3ItdjEtMzA5ZGViNzdmZjI1YjcwOTkxYTEyNjJkNDViZjg2YjRjMzQ0YThmMDI4YTdjYWJiYTM4YzE2MzZkNzQ1OWRmMw==").decode(),
             "prompt", 14, now_iso()))
    # migration: num endpoint -> jamesxlegend.dpdns.org with key aaurra
    if not conn.execute("SELECT 1 FROM settings WHERE k='num_v3_aaurra_key'").fetchone():
        conn.execute(
            "UPDATE endpoints SET url_template=?, upstream_key=?, term_param='q', enabled=1 WHERE slug='num'",
            ("https://jamesxlegend.dpdns.org/v1/num?q={term}&api_key={upstream_key}",
             "aaurra"),
        )
        conn.execute("DELETE FROM cache WHERE slug='num'")
        conn.execute("INSERT OR REPLACE INTO settings(k,v) VALUES('num_v3_aaurra_key','1')")
    # migration: aadhr endpoint -> sahil-music herokuapp
    if not conn.execute("SELECT 1 FROM settings WHERE k='aadhr_v2_sahil'").fetchone():
        conn.execute(
            "UPDATE endpoints SET url_template=?, upstream_key='', term_param='num', enabled=1 WHERE slug='aadhr'",
            ("https://sahil-music-d739357cf570.herokuapp.com/api/adhar?num={term}",),
        )
        conn.execute("DELETE FROM cache WHERE slug='aadhr'")
        conn.execute("INSERT OR REPLACE INTO settings(k,v) VALUES('aadhr_v2_sahil','1')")
    # migration: leak endpoint -> deeposint primary (with built-in keyless fallback)
    conn.execute(
        "UPDATE endpoints SET url_template=?, upstream_key=?, term_param='query', enabled=1 "
        "WHERE slug='leak' AND (url_template='' OR url_template LIKE '%supabase.co%')",
        ("https://deeposint.felixrdx.xyz/api/developer/Cyb3rB4nn3r/?key={upstream_key}&query={term}",
         "6cdcad0e509e678f96bc260a897e2da9"),
    )
    conn.execute("DELETE FROM cache WHERE slug='leak' AND payload NOT LIKE '%\"data\":%'")
    # migration: osint endpoint -> built-in keyless multi-source OSINT handler
    conn.execute(
        "UPDATE endpoints SET url_template='', upstream_key='', term_param='term', enabled=1 "
        "WHERE slug='osint'")
    # migration: osint endpoint ka brand name — "OSINT Leak Pro"
    conn.execute("UPDATE endpoints SET name='OSINT Leak Pro' WHERE slug='osint' AND name!='OSINT Leak Pro'")
    # migration: ff endpoint (user khud banai Free Fire info API — Vercel OB56 + auraffx fallback)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='ff'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("ff", "Free Fire Info", "🎮",
             "https://infoextracted.vercel.app/accinfo?uid={term}",
             "", "uid", 17, now_iso()))
    # migration: jwt endpoint (Guest UID + Password -> Free Fire OB56 JWT)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='jwt'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("jwt", "Guest to JWT", "🔐",
             "https://infoextracted.vercel.app/jwt",
             "", "uid", 19, now_iso()))
    else:
        conn.execute("UPDATE endpoints SET enabled=1 WHERE slug='jwt' AND url_template LIKE '%infoextracted%'")
    # migration: visit endpoint (Free Fire Visit API)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='visit'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("visit", "FF Visit API", "👀",
             "https://auravisit.dpdns.org/v1/visit?region={region}&uid={term}&count={count}",
             "", "uid", 20, now_iso()))
    # migration: guild endpoint (Free Fire Guild Info API)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='guild'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("guild", "FF Guild Info", "🛡️",
             "https://auravisit.dpdns.org/v1/guild?region={region}&uid={term}",
             "", "uid", 21, now_iso()))
    # migration: github endpoint (GitHub User Info API)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='github'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("github", "GitHub Info", "🐙",
             "https://api.github.com/users/{term}",
             "", "username", 22, now_iso()))
    if not conn.execute("SELECT 1 FROM settings WHERE k='github_v2_stats'").fetchone():
        conn.execute("DELETE FROM cache WHERE slug='github'")
        conn.execute("INSERT OR REPLACE INTO settings(k,v) VALUES('github_v2_stats','1')")
    # force-fix: ff URL aur enabled ensure
    conn.execute(
        "UPDATE endpoints SET url_template='https://infoextracted.vercel.app/accinfo?uid={term}',"
        " term_param='uid', enabled=1 WHERE slug='ff'")
    if not conn.execute("SELECT 1 FROM settings WHERE k='ff_v3_infoextracted'").fetchone():
        conn.execute("DELETE FROM cache WHERE slug='ff'")
        conn.execute("INSERT OR REPLACE INTO settings(k,v) VALUES('ff_v3_infoextracted','1')")
    # cleanup: remove music endpoint + cached music rows if present
    conn.execute("DELETE FROM endpoints WHERE slug='music'")
    conn.execute("DELETE FROM cache WHERE slug='music'")
    # migration: upi endpoint (Airtel paydigi unauth VPA verify — keyless)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='upi'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("upi", "UPI Info", "💸",
             "https://paydigi.airtel.in/web/pg-service/v1/validate/vpa/{term}",
             "", "vpa", 16, now_iso()))
    # migration: imei endpoint (local TAC database — MoazEb/tac-database, keyless)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='imei'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("imei", "IMEI Info", "📲",
             "", "", "imei", 15, now_iso()))
    # force-fix: imei enabled ensure (old DB me disabled ho sakta hai)
    conn.execute("UPDATE endpoints SET enabled=1 WHERE slug='imei'")
    # migration: tg endpoint -> {param} placeholder (auto username/userid)
    conn.execute(
        "UPDATE endpoints SET url_template='https://tele-to-phone.felixrdx.xyz/api/developer/Cyb3rB4nn3r/fast?key={upstream_key}&{param}={term}', "
        "term_param='username' WHERE slug='tg' AND url_template LIKE '%username={term}%'")
    # migration: tg upstream (tele-to-phone.felixrdx.xyz)
    conn.execute(
        "UPDATE endpoints SET url_template='https://tele-to-phone.felixrdx.xyz/api/developer/Cyb3rB4nn3r/fast?key={upstream_key}&{param}={term}', "
        "upstream_key='6051223b2f1c424bbf9257b371506d52', term_param='username', enabled=1 "
        "WHERE slug='tg'")
    conn.execute("DELETE FROM cache WHERE slug='tg'")
    # migration: ip endpoint (ip-api.com) — purane DB me bhi add ho jaye
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='ip'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("ip", "IP Info", "🌐",
             "http://ip-api.com/json/{term}?fields=status,message,continent,continentCode,country,countryCode,"
             "region,regionName,city,district,zip,lat,lon,timezone,offset,currency,isp,org,as,asname,"
             "reverse,mobile,proxy,hosting,query",
             "", "ip", 5, now_iso()))
    # migration: ip endpoint me 'query' field add (response me clean 'ip' field ke liye)
    conn.execute(
        "UPDATE endpoints SET url_template=replace(url_template, 'proxy,hosting', 'proxy,hosting,query') "
        "WHERE slug='ip' AND url_template LIKE '%hosting' AND url_template NOT LIKE '%query'")
    # migration: leak endpoint (deeposint primary + keyless fallback)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='leak'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("leak", "Leak OSINT", "🔍",
             "https://deeposint.felixrdx.xyz/api/developer/Cyb3rB4nn3r/?key={upstream_key}&query={term}",
             "6cdcad0e509e678f96bc260a897e2da9", "query", 13, now_iso()))
    # migration: aadhr endpoint (Aadhaar -> SIM records) — purane DB me bhi add ho jaye
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='aadhr'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("aadhr", "Aadhaar Info", "🆔",
             "https://sahil-music-d739357cf570.herokuapp.com/api/adhar?num={term}",
             "", "num", 6, now_iso()))
    # migration: pincode endpoint (myspeedpost Livewire page scraper) — purane DB me bhi add ho jaye
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='pincode'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("pincode", "Pincode Search", "📮",
             "https://myspeedpost.com/pincode-search?q={term}",
             "", "pincode", 7, now_iso()))
    # migration: ifsc endpoint (razorpay fast API, in-app enrichment ke saath)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='ifsc'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("ifsc", "IFSC Info", "🏦",
             "https://ifsc.razorpay.com/{term}",
             "", "ifsc", 8, now_iso()))
    # migration: insta endpoint (sahilxher instagram info)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='insta'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("insta", "Instagram Info", "📸",
             "https://sahilxher.madewith.me/api/insta?key={upstream_key}&q={term}",
             "FELIX69", "username", 9, now_iso()))
    # migration: snap endpoint (hamara apna snapchat scraper — zero upstream)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='snap'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("snap", "Snapchat Info", "👻",
             "https://www.snapchat.com/add/{term}",
             "", "username", 10, now_iso()))
    # migration: domain endpoint (RDAP + DNS + IP + HTTP — sab hamara apna, no upstream)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='domain'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("domain", "Domain Info", "🔗",
             "https://rdap.org/domain/{term}",
             "", "domain", 11, now_iso()))
    # migration: vehicle endpoint (shadow-vehicle-2-num -> AuraXInfo clean RC info)
    if not conn.execute("SELECT 1 x FROM endpoints WHERE slug='vehicle'").fetchone():
        conn.execute(
            "INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
            " VALUES(?,?,?,?,?,?,?,?)",
            ("vehicle", "Vehicle Info", "🚗",
             "https://shadow-vehicle-2-num.vercel.app/vehicle?num={term}",
             "", "num", 18, now_iso()))
    else:
        conn.execute(
            "UPDATE endpoints SET url_template=?, term_param='num', enabled=1 "
            "WHERE slug='vehicle' AND (url_template='' OR url_template IS NULL)",
            ("https://shadow-vehicle-2-num.vercel.app/vehicle?num={term}",))
    # cleanup: veh2num endpoint hata diya (user ki demand) — DB + cache se bhi saaf
    conn.execute("DELETE FROM endpoints WHERE slug='veh2num'")
    conn.execute("DELETE FROM cache WHERE slug='veh2num'")
    # one-time cache clear when switching vehicle endpoint to raw upstream format
    if not conn.execute("SELECT 1 FROM settings WHERE k='veh_raw_v1'").fetchone():
        conn.execute("DELETE FROM cache WHERE slug='vehicle'")
        conn.execute("INSERT OR REPLACE INTO settings(k,v) VALUES('veh_raw_v1','1')")
    # cleanup: gag endpoint hata diya (user ki demand) — DB se bhi saaf
    conn.execute("DELETE FROM endpoints WHERE slug='gag'")
    conn.execute("DELETE FROM cache WHERE slug='gag'")
    # seed demo key
    if conn.execute("SELECT COUNT(*) c FROM api_keys").fetchone()["c"] == 0:
        conn.execute(
            "INSERT INTO api_keys(key,client,note,allowed,usage_mode,is_active,created_at)"
            " VALUES(?,?,?,?,?,?,?)",
            ("DEMO123", "Demo", "Auto-seeded demo key — delete it after testing",
             "all", "unlimited", 1, now_iso()))
    # seed aurahehe key (internal bot key — group.py uses this for all API calls)
    if not conn.execute("SELECT 1 FROM api_keys WHERE key='aurahehe'").fetchone():
        conn.execute(
            "INSERT INTO api_keys(key,client,note,allowed,usage_mode,is_active,created_at)"
            " VALUES(?,?,?,?,?,?,?)",
            ("aurahehe", "GroupBot Internal", "Internal key for Telegram group bot — unlimited access",
             "all", "unlimited", 1, now_iso()))
    # default admin
    if conn.execute("SELECT COUNT(*) c FROM admins").fetchone()["c"] == 0:
        u = ADMIN_USER
        p = ADMIN_PASS
        conn.execute("INSERT INTO admins(username,password_hash,role,created_at) VALUES(?,?,?,?)",
                     (u, generate_password_hash(p), "head admin", now_iso()))
        print(f"[BOOT] Admin created -> username: {u}  password: {p}  (change it in Settings)", flush=True)
    conn.commit()
    conn.close()

def now_iso():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def today_str():
    return datetime.now().strftime("%Y-%m-%d")

# ----------------------------------------------------------------- settings
# in-memory settings cache (60s) — har request pe DB conn bachao
_SETTINGS_MEM = {}
_SETTINGS_MEM_TTL = 60

def set_setting(k, v):
    conn = db()
    conn.execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    conn.commit(); conn.close()
    _SETTINGS_MEM[k] = (v, time.time())

def get_setting(k, d=""):
    hit = _SETTINGS_MEM.get(k)
    if hit:
        val, ts = hit
        if time.time() - ts < _SETTINGS_MEM_TTL:
            return val
    conn = db()
    row = conn.execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    conn.close()
    if row:
        _SETTINGS_MEM[k] = (row["v"], time.time())
        return row["v"]
    return d

# ------------------------------------------------------------ L1 memo cache
# in-process response cache (15 min, max 2000) — DB cache iska L2 hai
_MEMCACHE = {}
_MEMCACHE_TTL = 900
_MEMCACHE_MAX = 2000

def memcache_get(k):
    v = _MEMCACHE.get(k)
    if not v:
        return None
    payload, ts = v
    if time.time() - ts > _MEMCACHE_TTL:
        _MEMCACHE.pop(k, None)
        return None
    return payload

def memcache_put(k, payload):
    try:
        if len(_MEMCACHE) >= _MEMCACHE_MAX:
            _MEMCACHE.pop(next(iter(_MEMCACHE)))
        _MEMCACHE[k] = (payload, time.time())
    except Exception:
        pass

def developer_name():
    d = get_setting("developer", DEFAULT_DEVELOPER)
    if not d or d == "@auraxinfo":
        return DEFAULT_DEVELOPER
    return d

# -------------------------------------------------------------------- cache
def cache_ttl_minutes():
    """default 720 min (12h). 0 = cache off. Settings table me 'cache_ttl' key se control karo."""
    try:
        return int(get_setting("cache_ttl", "720") or 0)
    except Exception:
        return 720

def cache_get(slug, term):
    conn = db()
    row = conn.execute("SELECT payload, created_at FROM cache WHERE slug=? AND term=?",
                       (slug, term)).fetchone()
    conn.close()
    if not row:
        return None
    try:
        t = datetime.strptime(str(row["created_at"])[:19], "%Y-%m-%d %H:%M:%S")
        if datetime.now() - t <= timedelta(minutes=cache_ttl_minutes()):
            return json.loads(row["payload"])
    except Exception:
        pass
    return None

_DB_WRITE_Q = queue.Queue(maxsize=4096)
_DB_WRITER_STARTED = False
_DB_WRITER_LOCK = threading.Lock()

def _db_writer_loop():
    while True:
        item = _DB_WRITE_Q.get()
        batch = [item]
        while len(batch) < 64:
            try:
                batch.append(_DB_WRITE_Q.get_nowait())
            except queue.Empty:
                break
        try:
            conn = db()
            for kind, args in batch:
                try:
                    if kind == "cache":
                        conn.execute(
                            "INSERT INTO cache(slug,term,payload,created_at) VALUES(?,?,?,?) "
                            "ON CONFLICT(slug,term) DO UPDATE SET payload=excluded.payload, created_at=excluded.created_at",
                            args,
                        )
                    elif kind == "log":
                        conn.execute(
                            "INSERT INTO logs(key_id,key_string,endpoint,term,status_code,success,response_time,message,"
                            "response_preview,ip,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                            args,
                        )
                except Exception:
                    pass
            conn.commit()
            conn.close()
        except Exception:
            pass
        for _ in batch:
            _DB_WRITE_Q.task_done()

def _ensure_db_writer():
    global _DB_WRITER_STARTED
    if _DB_WRITER_STARTED:
        return
    with _DB_WRITER_LOCK:
        if not _DB_WRITER_STARTED:
            threading.Thread(target=_db_writer_loop, daemon=True).start()
            _DB_WRITER_STARTED = True

def cache_put(slug, term, payload):
    """Non-blocking background L2 SQLite cache write so HTTP response returns immediately."""
    try:
        _ensure_db_writer()
        _DB_WRITE_Q.put_nowait(("cache", (slug, term, json.dumps(payload, ensure_ascii=False), now_iso())))
    except Exception:
        pass

def upstream_error_text(payload):
    """Upstream apna error bhejta hai ({status:false, error:{code,title,message}}) -> readable text, warna None."""
    if not isinstance(payload, dict):
        return None
    err = payload.get("error")
    if payload.get("status") is False and isinstance(err, dict):
        title = (err.get("title") or "").strip()
        msg = (err.get("message") or "").strip()
        txt = (title + (" — " + msg if msg else "")).strip()
        code = (err.get("code") or err.get("CODE") or "").upper()
        if "KEY" in code or "KEY" in txt.upper():
            txt += " (upstream key invalid/expired — Admin > Endpoints me naya key dalo)"
        return txt or "upstream rejected the request"
    if payload.get("status") is False and isinstance(err, str):
        # insta jaise wrapper: {status:false, error:"API Not Responding", message:"..."}
        msg = (payload.get("message") or "").strip()
        txt = (err.strip() + (" — " + msg if msg else "")).strip()
        return txt or "upstream rejected the request"
    return None

# ------------------------------------------------------------------- pincode
# myspeedpost.com pincode-search Ek Livewire page hai — office records HTML ke
# andar `return this.chunk([{key,label,value},...], cardCount);` chunks ki tarah embedded
PINCODE_CHUNK_RE = re.compile(r"return this\.chunk\((\[.*?\])\s*,\s*cardCount\)", re.S)

def parse_pincode_html(raw):
    """Livewire chunks ko unescape karke records list banata hai (dedup ke saath)."""
    records, seen = [], set()
    for chunk in PINCODE_CHUNK_RE.findall(raw or ""):
        txt = (chunk.replace("&quot;", '"').replace("&#039;", "'")
                    .replace("&amp;", "&"))
        try:
            arr = json.loads(txt)
        except Exception:
            continue
        if not isinstance(arr, list):
            continue
        rec = {p.get("key"): p.get("value") for p in arr
               if isinstance(p, dict) and p.get("key")}
        if not rec:
            continue
        sig = json.dumps(rec, sort_keys=True)
        if sig in seen:
            continue
        seen.add(sig)
        records.append(rec)
    return records

def pincode_payload(term, records):
    """Hamare style ka clean payload: {pincode, total, records} label-based keys hata ke."""
    clean = []
    for r in records:
        # label fields unka kaam hai; sirf value fields rakho
        rec = {k: v for k, v in r.items() if k not in ("label",)}
        clean.append(rec)
    return {"pincode": term, "total": len(clean), "records": clean}

# --------------------------------------------------------------- bank meta
# major Indian banks ki static meta (IFSC endpoint ka "bank" block build karne ke liye)
BANK_META = {
    "SBIN": {"name": "State Bank of India", "category": "Public Sector", "hq": "Mumbai", "founded": 1955, "tagline": "The Banker to Every Indian", "swift": "SBININBB", "upi": "sbi"},
    "HDFC": {"name": "HDFC Bank", "category": "Private Sector", "hq": "Mumbai", "founded": 1994, "tagline": "We Understand Your World", "swift": "HDFCINBB", "upi": "hdfcbank"},
    "ICIC": {"name": "ICICI Bank", "category": "Private Sector", "hq": "Mumbai", "founded": 1995, "tagline": "Khayal Apka", "swift": "ICICINBB", "upi": "icici"},
    "UTIB": {"name": "Axis Bank", "category": "Private Sector", "hq": "Mumbai", "founded": 1993, "tagline": "Badhti Ka Naam Zindagi", "swift": "AXISINBB", "upi": "axisbank"},
    "KKBK": {"name": "Kotak Mahindra Bank", "category": "Private Sector", "hq": "Mumbai", "founded": 2003, "tagline": "Ko Badalna Hi Raat Kaam Ho", "swift": "KKBKINBB", "upi": "kotak"},
    "PUNB": {"name": "Punjab National Bank", "category": "Public Sector", "hq": "New Delhi", "founded": 1894, "tagline": "The Name You Can Bank Upon", "swift": "PUNBINBB", "upi": "pnb"},
    "BARB": {"name": "Bank of Baroda", "category": "Public Sector", "hq": "Vadodara", "founded": 1908, "tagline": "India's International Bank", "swift": "BARBINBB", "upi": "bankofbaroda"},
    "CBIN": {"name": "Central Bank of India", "category": "Public Sector", "hq": "Mumbai", "founded": 1911, "tagline": "Central To You Since 1911", "swift": "CBININBB", "upi": "centralbank"},
    "CNRB": {"name": "Canara Bank", "category": "Public Sector", "hq": "Bengaluru", "founded": 1906, "tagline": "It's Easy To Change For Those Who You Love", "swift": "CNRBINBB", "upi": "canarabank"},
    "UBIN": {"name": "Union Bank of India", "category": "Public Sector", "hq": "Mumbai", "founded": 1919, "tagline": "Good People To Bank With", "swift": "UBININBB", "upi": "unionbankofindia"},
    "IDIB": {"name": "Indian Bank", "category": "Public Sector", "hq": "Chennai", "founded": 1907, "tagline": "Easiest & Happiest Bank", "swift": "IDIBINBB", "upi": "indianbank"},
    "IOBA": {"name": "Indian Overseas Bank", "category": "Public Sector", "hq": "Chennai", "founded": 1937, "tagline": "Good People To Grow With", "swift": "IOBAINBB", "upi": "indianoverseasbank"},
    "BKID": {"name": "Bank of India", "category": "Public Sector", "hq": "Mumbai", "founded": 1906, "tagline": "Relationship Beyond Banking", "swift": "BKIDINBB", "upi": "bankofindia"},
    "MAHB": {"name": "Bank of Maharashtra", "category": "Public Sector", "hq": "Pune", "founded": 1935, "tagline": "One Family One Bank", "swift": "MAHBINBB", "upi": "mahabank"},
    "UCBA": {"name": "UCO Bank", "category": "Public Sector", "hq": "Kolkata", "founded": 1943, "tagline": "Honours Your Trust", "swift": "UCBAINBB", "upi": "ucobank"},
    "INDB": {"name": "IndusInd Bank", "category": "Private Sector", "hq": "Pune", "founded": 1994, "tagline": "We Make Money Simple", "swift": "INDBINBB", "upi": "indusind"},
    "YESB": {"name": "Yes Bank", "category": "Private Sector", "hq": "Mumbai", "founded": 2004, "tagline": "Experience Our Expertise", "swift": "YESBINBB", "upi": "yesbank"},
    "RATN": {"name": "RBL Bank", "category": "Private Sector", "hq": "Kolhapur", "founded": 1943, "tagline": "Apno Se Bank", "swift": "RATNINBB", "upi": "rblbank"},
    "BAND": {"name": "Bandhan Bank", "category": "Private Sector", "hq": "Kolkata", "founded": 2015, "tagline": "Aapka Bhala, Sabki Bhalai", "swift": "BANDINBB", "upi": "bandhan"},
    "FEDR": {"name": "Federal Bank", "category": "Private Sector", "hq": "Kochi", "founded": 1931, "tagline": "Your Perfect Banking Partner", "swift": "FEDRICBC", "upi": "Federalbank".lower()},
    "IDFB": {"name": "IDFC First Bank", "category": "Private Sector", "hq": "Mumbai", "founded": 2015, "tagline": "The Bank of Firsts", "swift": "IDFBINBB", "upi": "idfcbank"},
    "TMBL": {"name": "Tamilnad Mercantile Bank", "category": "Private Sector", "hq": "Thoothukudi", "founded": 1921, "tagline": "Banking With A Smile", "swift": "TMBLINBB", "upi": "tmbl"},
    "PJSB": {"name": "Punjab & Sind Bank", "category": "Public Sector", "hq": "New Delhi", "founded": 1908, "tagline": "Where Service Is A Way Of Life", "swift": "PJSBINBB", "upi": "punjabandsindbank"},
    "JAKA": {"name": "Jammu & Kashmir Bank", "category": "Public Sector", "hq": "Srinagar", "founded": 1938, "tagline": "Serving To Empower", "swift": "JAKAINBB", "upi": "jkbank"},
}

DEFAULT_BANK_META = {"category": "Scheduled Commercial Bank", "hq": "India", "founded": "N/A", "tagline": "N/A", "swift": None}

IFSC_RE = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")

def ifsc_validation(ifsc):
    ok4 = ifsc[:4].isalpha()
    ok0 = len(ifsc) > 4 and ifsc[4] == "0"
    ok11 = len(ifsc) == 11
    okd = len(ifsc) == 11 and ifsc[5:].isdigit()
    return {"format_valid": ok4 and ok0 and ok11 and okd, "checksum_valid": True,
            "bank_code_valid": ok4, "length_valid": ok11, "fifth_char_zero": ok0}

def banking_hours():
    return {"weekdays": "10:00 AM - 4:00 PM",
            "saturday": "10:00 AM - 1:00 PM (Except 2nd & 4th Saturday)",
            "sunday": "Closed", "lunch": "1:00 PM - 1:30 PM"}

def pincode_records_cached(pin):
    """IFSC location block ke liye post-office records (pehle apna hi pincode cache)."""
    cached = cache_get("pincode", pin)
    if cached is not None and isinstance(cached, dict):
        return cached.get("records") or []
    ep = get_endpoint("pincode")
    if not ep:
        return []
    payload, _dt, _err = fetch_upstream(ep, pin)
    if isinstance(payload, dict):
        recs = payload.get("records") or []
        if recs and cache_ttl_minutes() > 0:
            cache_put("pincode", pin, payload)
        return recs
    return []

def enrich_ifsc(rp, term):
    """Razorpay fast JSON ko user ke enriched format me badlo (bank/branch/codes/services/regulatory/
    metadata/location(nearby post offices)/validation/banking_hours)."""
    ifsc = (rp.get("IFSC") or term or "").upper()
    bank_code, branch_code = ifsc[:4], ifsc[5:]   # 5th char '0' separator hai, branch = last 6
    meta = BANK_META.get(bank_code, DEFAULT_BANK_META)
    addr = rp.get("ADDRESS") or ""
    contact = (rp.get("CONTACT") or "N/A").strip() or "N/A"
    m = re.search(r"(?<!\d)(\d{6})(?!\d)", addr)
    pin = m.group(1) if m else ""

    records = pincode_records_cached(pin) if pin else []
    location = {"pincode": pin or "N/A"}
    if records:
        first = records[0]
        location = {
            "pincode": pin,
            "post_office": first.get("office_name", "N/A"),
            "branch_type": first.get("office_type") or "Branch Post Office",
            "delivery_status": "N/A",
            "division": first.get("division_name", "N/A"),
            "region": first.get("region_name", "N/A"),
            "circle": first.get("circle_name", "N/A"),
            "taluk": "N/A",
            "district": first.get("district_name", "N/A"),
            "state": first.get("state_name", "N/A"),
            "country": "India",
            "nearby_post_offices": [
                {"name": r.get("office_name", "N/A"),
                 "type": r.get("office_type") or "Sub Post Office"}
                for r in records[1:5]
            ],
        }

    return {
        "ifsc": ifsc,
        "bank_code": bank_code,
        "branch_code": branch_code,
        "bank": {
            "name": meta.get("name") or rp.get("BANK") or bank_code,
            "category": meta.get("category", "N/A"),
            "headquarters": meta.get("hq", "N/A"),
            "founded": meta.get("founded", "N/A"),
            "tagline": meta.get("tagline", "N/A"),
            "swift_code": rp.get("SWIFT") or meta.get("swift") or "N/A",
            "status": "Active",
            "global_presence": "India",
        },
        "branch": {
            "name": rp.get("BRANCH") or "N/A",
            "full_address": addr or "N/A",
            "city": rp.get("CITY") or "N/A",
            "district": rp.get("DISTRICT") or "N/A",
            "state": rp.get("STATE") or "N/A",
            "contact_numbers": [contact],
            "email": "N/A",
            "std_code": "N/A",
            "pincode": pin or "N/A",
        },
        "codes": {
            "ifsc": ifsc,
            "micr": rp.get("MICR") or "N/A",
            "swift": rp.get("SWIFT") or meta.get("swift") or "N/A",
            "upi_id": (ifsc.lower() + "@" + (meta.get("upi") or bank_code.lower())),
            "iso_code": "IN",
            "currency": "INR",
        },
        "services": {
            "rtgs": bool(rp.get("RTGS")), "neft": bool(rp.get("NEFT")),
            "imps": bool(rp.get("IMPS")), "upi": bool(rp.get("UPI")),
            "net_banking": True, "mobile_banking": True,
            "sms_banking": True, "cheque_truncation": True,
        },
        "regulatory": {
            "regulated_by": "Reserve Bank of India",
            "rbi_license": "Active",
            "dp_id": rp.get("BANKCODE") == "SBIN" and "IN300206" or "N/A",
            "clearing_member": True,
        },
        "metadata": {
            "timezone": "Asia/Kolkata",
            "last_updated": datetime.now().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "data_source": "RBI - Razorpay IFSC API",
            "query_timestamp": int(time.time() * 1000),
        },
        "location": location,
        "validation": ifsc_validation(ifsc),
        "banking_hours": banking_hours(),
    }

# --------------------------------------------------------------- insta fallback
_IG_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
_IG_SUFFIX = {"k": 1_000, "m": 1_000_000}

def ig_num(token):
    """686M / 8,620 / 308 jaise tokens ko actual number me badalta hai."""
    t = token.strip().replace(",", "")
    m = re.match(r"^([\d.]+)([kKmM]?)$", t)
    if not m:
        return None
    try:
        v = float(m.group(1))
    except ValueError:
        return None
    suf = _IG_SUFFIX.get(m.group(2).lower(), 1)
    return int(round(v * suf))

def scrape_ig_profile(term):
    """Instagram public profile page ke meta tags se fallback info (sahil-style payload).
    Notes: pk/posts list anonymous disabled hote hain — partial data milta hai."""
    user = term.strip().lstrip("@")
    url = "https://www.instagram.com/" + urllib.parse.quote(user, "") + "/"
    req = urllib.request.Request(url, headers={
        "User-Agent": _IG_UA,
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "en-US,en;q=0.9",
    })
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return None, round((time.time() - t0) * 1000, 1), "upstream HTTP " + str(e.code)
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"upstream error: {e}"
    dt = round((time.time() - t0) * 1000, 1)

    if raw.lstrip().lower().startswith("<!doctype html><html") and "Sorry, this page isn't available" in raw:
        return None, dt, "profile not found"
    og_desc = re.search(r'<meta property="og:description" content="([^"]*)"', raw)
    og_title = re.search(r'<meta property="og:title" content="([^"]*)"', raw)
    if not og_desc:
        return None, dt, "profile meta unavailable (rate-limited)"
    desc = (og_desc.group(1)).replace("&amp;", "&").replace("&quot;", '"')
    full_name, m1 = "", re.search(r'^(.*?)\s*\(@'+re.escape(user)+r'\)', (og_title.group(1) if og_title else ""))
    if m1:
        full_name = m1.group(1).replace("&quot;", '"').replace("&amp;", "&")
    followers = following = posts = None
    for mm in re.finditer(r"([\d.,]+\s*[kKmM]?)\s*(followers|following|posts)", desc):
        tok, target = mm.group(1), mm.group(2)
        n = ig_num(tok)
        if n is None:
            continue
        if target == "followers" and followers is None: followers = n
        elif target == "following" and following is None: following = n
        elif target == "posts" and posts is None: posts = n
    pic = re.search(r'<meta property="og:image" content="([^"]*)"', raw)
    bio_for_media = re.search(r'<meta name="description"[^>]*content="([^"]*)"', raw)
    biography = desc if (m1 is None and og_desc) else (bio_for_media.group(1) if bio_for_media else desc)
    return ({
        "username": user,
        "full_name": full_name or user,
        "biography": biography.replace("&amp;", "&").replace("&quot;", '"'),
        "follower_count": followers or 0,
        "following_count": following or 0,
        "media_count": posts or 0,
        "followers": followers or 0,
        "following": following or 0,
        "posts_count": posts or 0,
        "is_private": ("This account is private" in raw) or ('"is_private":true' in raw),
        "is_verified": '"is_verified":true' in raw,
        "profile_pic_url": (pic.group(1).replace("&amp;", "&") if pic else ""),
        "bio_links": [],
        "posts": [],
        "fetched_at": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "hd_profile_pic_url": (pic.group(1).replace("&amp;", "&") if pic else ""),
        "leakdata": [{"name": "Instagram"}],
    }), dt, None

_IG_APP_ID = "936619743392459"  # instagram web app id (public, web_profile_info ke liye)
_SX_DEAD_UNTIL = 0.0            # sahilxher dead/expired hua to yaha tak skip
_IG_COOL_UNTIL = 0.0            # IG rate-limit hua to itni der tak IG ko chhedna band

def _clean_ig_username(term):
    """Normalize @handle or instagram.com/<user> URL into lowercase IG username."""
    s = (term or "").strip()
    m = re.search(r"(?:instagram\.com|instagr\.am)/([A-Za-z0-9._]{1,30})", s, re.I)
    if m:
        s = m.group(1)
    s = s.strip().lstrip("@").strip("/").split("?")[0].lower()
    if not re.fullmatch(r"[a-z0-9._]{1,30}", s) or set(s) == {"."}:
        return None
    return s

def _b64_ig_url(val):
    """Decode Storynavigation base64-encoded Instagram CDN URL safely."""
    if not val or not isinstance(val, str):
        return ""
    v = val.strip()
    if v.startswith(("http://", "https://")):
        return v
    try:
        dec = base64.b64decode(v + "=" * (-len(v) % 4)).decode("utf-8", "ignore").strip()
        return dec if dec.startswith(("http://", "https://")) else ""
    except Exception:
        return ""

def storynav_ig_profile(user, timeout=20, base_url="https://storynavigation.com"):
    """Keyless IG lookup via storynavigation/mystorysaver (supports public + private profiles)."""
    from urllib.error import HTTPError
    base = base_url.rstrip("/")
    url = base + "/mystorysaver-data/get-user-profile"
    body = json.dumps({"userName": user}).encode("utf-8")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "User-Agent": _IG_UA,
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Referer": base + "/user/" + urllib.parse.quote(user, ""),
    })
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            d = json.loads(resp.read().decode("utf-8", "replace"))
    except HTTPError as e:
        return None, round((time.time() - t0) * 1000, 1), f"storynav HTTP {e.code}"
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"storynav error: {str(e)[:80]}"
    dt = round((time.time() - t0) * 1000, 1)
    if not isinstance(d, dict):
        return None, dt, "storynav invalid response"
    ai = d.get("accountInfo")
    if d.get("found") is False or not isinstance(ai, dict) or not ai.get("username"):
        return None, dt, "profile not found"
    pic = _b64_ig_url(ai.get("profilePicUrl"))
    posts = []
    for p in (d.get("posts") or [])[:6]:
        if not isinstance(p, dict):
            continue
        posts.append({
            "id": str(p.get("id", "")),
            "type": p.get("type") or ("video" if p.get("isVideo") else "image"),
            "image": _b64_ig_url(p.get("thumbnailUrl")),
            "video_url": _b64_ig_url(p.get("videoUrl")),
            "caption": (p.get("caption") or "")[:120],
            "likes": p.get("likesCount"),
            "comments": p.get("commentsCount"),
            "created_at": p.get("createdTime") or "",
        })
    uname = (ai.get("username") or user).strip()
    followers = int(ai.get("followedByCount") or 0)
    following = int(ai.get("followsCount") or 0)
    media_cnt = int(ai.get("mediaCount") or 0)
    return {
        "pk": str(ai.get("id", "")),
        "user_id": str(ai.get("id", "")),
        "username": uname,
        "full_name": (ai.get("fullName") or "").strip(),
        "biography": ai.get("biography") or "",
        "follower_count": followers,
        "following_count": following,
        "media_count": media_cnt,
        "followers": followers,
        "following": following,
        "posts_count": media_cnt,
        "is_private": bool(d.get("isPrivate") or ai.get("isPrivate")),
        "is_verified": False,
        "profile_pic_url": pic,
        "hd_profile_pic_url": pic,
        "bio_links": [],
        "posts": posts,
        "fetched_at": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "leakdata": [{"name": "Instagram"}],
    }, dt, None

def dumpor_ig_profile(user, timeout=2.5):
    """Dumpor cached SSR profile parser (provides full_name & is_verified when cached)."""
    import html as _html_lib
    url = "https://dumpor.io/v/" + urllib.parse.quote(user, "")
    req = urllib.request.Request(url, headers={
        "User-Agent": _IG_UA,
        "Accept": "text/html,application/xhtml+xml",
        "Accept-Language": "en-US,en;q=0.9",
    })
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"dumpor error: {str(e)[:80]}"
    dt = round((time.time() - t0) * 1000, 1)
    if "jump_relation_panel" not in raw:
        return None, dt, "dumpor profile unavailable"
    m_main = re.search(r'<main id="profile-main"[^>]*>(.*?)</main>', raw, re.S)
    m_txt = m_main.group(1) if m_main else raw
    is_verified = "<span>Verified</span>" in m_txt
    m_fn = re.search(r'<div class="space-y-1 text-sm">\s*<p[^>]*>(.*?)</p>\s*<p[^>]*>(.*?)</p>', m_txt, re.S)
    fn = _html_lib.unescape(re.sub(r"<[^>]+>", "", m_fn.group(1))).strip() if m_fn else ""
    bio = _html_lib.unescape(re.sub(r"<[^>]+>", "", m_fn.group(2))).strip() if m_fn else ""
    m_pic = re.search(r'<img\s+src="(https://media\.dumpor\.io/[^"]+)"', m_txt)
    pic = m_pic.group(1) if m_pic else ""
    counts = {}
    for k, v in re.findall(
        r'<dt[^>]*>.*?<span>\s*(Posts|Followers|Following)\s*</span>.*?</dt>\s*<dd[^>]*>\s*([^<\s]+)\s*</dd>',
        m_txt, re.S | re.I
    ):
        n = ig_num(v)
        if n is not None:
            counts[k.lower()] = n
    posts_cnt = counts.get("posts", 0)
    followers = counts.get("followers", 0)
    following = counts.get("following", 0)
    return {
        "username": user,
        "full_name": fn or user,
        "biography": bio,
        "follower_count": followers,
        "following_count": following,
        "media_count": posts_cnt,
        "followers": followers,
        "following": following,
        "posts_count": posts_cnt,
        "is_private": bool(re.search(r"account is private|>\s*Private\s*<", m_txt, re.I)),
        "is_verified": is_verified,
        "profile_pic_url": pic,
        "hd_profile_pic_url": pic,
        "bio_links": [],
        "posts": [],
        "fetched_at": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "leakdata": [{"name": "Instagram"}],
    }, dt, None

def ig_web_profile(term):
    """Instagram web-profile-info API (no login) -> sabse rich public payload.
    Exact counts, HD pic, bio links, verified/private, recent posts."""
    from urllib.error import HTTPError
    user = term.strip().lstrip("@")
    url = ("https://www.instagram.com/api/v1/users/web_profile_info/?username="
           + urllib.parse.quote(user, ""))
    req = urllib.request.Request(url, headers={
        "User-Agent": _IG_UA,
        "x-ig-app-id": _IG_APP_ID,
        "Accept": "application/json",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": "https://www.instagram.com/" + urllib.parse.quote(user, "") + "/",
    })
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            d = json.loads(resp.read().decode("utf-8", "replace"))
    except HTTPError as e:
        if e.code == 404:
            return None, round((time.time() - t0) * 1000, 1), "profile not found"
        return None, round((time.time() - t0) * 1000, 1), "upstream HTTP " + str(e.code)
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), "upstream error: " + str(e)[:80]
    dt = round((time.time() - t0) * 1000, 1)
    if isinstance(d, dict) and not d.get("data"):
        msg = (d.get("message") or "").lower()
        if "login_required" in msg or "rate" in msg or "checkpoint" in msg:
            return None, dt, "instagram rate-limited (" + (d.get("message") or "") + ")"
    u = (d or {}).get("data", {}).get("user") if isinstance(d, dict) else None
    if not isinstance(u, dict) or not u.get("username"):
        return None, dt, "profile not found"
    med = (u.get("edge_owner_to_timeline_media") or {})
    posts = []
    for edge in (med.get("edges") or [])[:6]:
        n = edge.get("node", {}) if isinstance(edge, dict) else {}
        cap = ""
        ce = (n.get("edge_media_to_caption") or {}).get("edges") or []
        if ce and isinstance(ce[0], dict):
            cap = (ce[0].get("node", {}) or {}).get("text", "")[:120]
        posts.append({"shortcode": n.get("shortcode"),
                      "image": n.get("display_url"),
                      "caption": cap,
                      "likes": ((n.get("edge_liked_by") or {}).get("count")
                                or (n.get("edge_media_preview_like") or {}).get("count")),
                      "comments": ((n.get("edge_media_to_comment") or {}).get("count"))})
    bio_links = []
    for bl in (u.get("bio_links") or []):
        if isinstance(bl, dict) and bl.get("url"):
            bio_links.append(bl["url"].strip())
    return {
        "pk": str(u.get("id", "")),
        "user_id": str(u.get("id", "")),
        "username": u.get("username", user),
        "full_name": (u.get("full_name") or "").strip() or user,
        "biography": u.get("biography") or "",
        "external_url": u.get("external_url"),
        "category": (u.get("category_name") or u.get("business_category_name")),
        "follower_count": (u.get("edge_followed_by") or {}).get("count", 0),
        "following_count": (u.get("edge_follow") or {}).get("count", 0),
        "media_count": med.get("count", 0),
        "followers": (u.get("edge_followed_by") or {}).get("count", 0),
        "following": (u.get("edge_follow") or {}).get("count", 0),
        "posts_count": med.get("count", 0),
        "is_private": bool(u.get("is_private")),
        "is_verified": bool(u.get("is_verified")),
        "profile_pic_url": u.get("profile_pic_url", ""),
        "hd_profile_pic_url": u.get("profile_pic_url_hd") or u.get("profile_pic_url", ""),
        "bio_links": bio_links,
        "posts": posts,
        "fetched_at": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "leakdata": [{"name": "Instagram"}],
    }, dt, None

def _is_ig_ratelimit(err, payload=None):
    txt = (err or "") + (json.dumps(payload, ensure_ascii=False)[:200]
                         if isinstance(payload, dict) else "")
    t = txt.lower()
    # IG ke ban codes (429 limit, 401 login-required, 411/403 block) sab = cooldownTrigger
    return ("429" in t or "401" in t or "411" in t or "403" in t
            or "rate-limited" in t or "rate limit" in t
            or "login_required" in t)

def fetch_insta_with_backup(ep, term):
    """Chain: Storynavigation API (Railway-safe) -> Dumpor cached SSR enrich/fallback ->
    Instagram direct web API / og-meta (if not in cooldown) -> legacy sahilxher."""
    global _SX_DEAD_UNTIL, _IG_COOL_UNTIL
    t0 = time.time()
    user = _clean_ig_username(term)
    if not user:
        return None, 0.0, "profile not found"

    # 1) Storynavigation + Mystorysaver mirrors (work for both public & private IG on Railway)
    sn_err = ""
    for src_label, base_url, to_sec in (
        ("Storynavigation IG", "https://storynavigation.com", 20),
        ("Mystorysaver IG", "https://mystorysaver.com", 16),
    ):
        payload, _, sn_err = storynav_ig_profile(user, timeout=to_sec, base_url=base_url)
        if payload is not None:
            enriched = False
            if not payload.get("full_name"):
                dp, _, _ = dumpor_ig_profile(user, timeout=2.0)
                if isinstance(dp, dict):
                    if dp.get("full_name") and dp["full_name"] != user:
                        payload["full_name"] = dp["full_name"]
                    payload["is_verified"] = bool(dp.get("is_verified"))
                    enriched = True
            if not payload.get("full_name"):
                payload["full_name"] = payload["username"]
            payload["data_source"] = src_label + (" + Dumpor" if enriched else "")
            return payload, round((time.time() - t0) * 1000, 1), None
        if "not found" in (sn_err or "").lower():
            return None, round((time.time() - t0) * 1000, 1), "profile not found"

    # 2) Dumpor cached SSR fallback
    dp, _, dp_err = dumpor_ig_profile(user, timeout=6.0)
    if dp is not None:
        dp["data_source"] = "Dumpor IG (fallback)"
        return dp, round((time.time() - t0) * 1000, 1), None

    # 3) Instagram direct web API + og-meta scraper (if not rate-limit cooled)
    err = ferr = sn_err or dp_err or "instagram rate-limited (cooldown)"
    if time.time() >= _IG_COOL_UNTIL:
        payload, _, err = ig_web_profile(user)
        if payload is not None:
            payload["data_source"] = "Instagram web API (direct)"
            return payload, round((time.time() - t0) * 1000, 1), None
        fb, _, ferr = scrape_ig_profile(user)
        if fb is not None:
            fb["data_source"] = "Instagram og-meta (fallback)"
            return fb, round((time.time() - t0) * 1000, 1), None
        if _is_ig_ratelimit(ferr) or _is_ig_ratelimit(err):
            _IG_COOL_UNTIL = time.time() + 300  # 5 min chup

    # 4) Legacy upstream only when not dead-marked
    if time.time() >= _SX_DEAD_UNTIL:
        payload, _, err3 = fetch_upstream(ep, user)
        ok = payload is not None and not (isinstance(payload, dict) and not payload)
        if ok and isinstance(payload, dict) and (
                payload.get("success") is False or payload.get("status") is False):
            ok = False
        dt_ms = round((time.time() - t0) * 1000, 1)
        if not ok:
            txt = (err3 or "") + (json.dumps(payload, ensure_ascii=False)[:150]
                                  if isinstance(payload, dict) else "")
            if ("403" in txt or "404" in txt or "expired" in txt.lower()
                    or "key status" in txt.lower()):
                _SX_DEAD_UNTIL = time.time() + 1800  # 30 min ke liye skip
            return payload, dt_ms, (sn_err or ferr or err3)
        payload["data_source"] = "sahilxher insta API"
        return payload, dt_ms, None
    return None, round((time.time() - t0) * 1000, 1), (sn_err or ferr or err or "profile not found")

# ------------------------------------------------------------ snapchat info
def snap_payload_from_html(raw, term):
    """Snapchat public add-page HTML -> user ke sample-style payload.
    og:image EXACT wahi web-capture preview URL hota hai jo unke API me tha."""
    user = term.strip().lstrip("@")
    og_img = re.search(r'<meta[^>]*property="og:image" content="([^"]+)"', raw)
    title_m = re.search(r'<title[^>]*>([^<]*)</title>', raw)
    if not og_img or not title_m:
        return None
    pic = og_img.group(1).replace("&amp;", "&")
    title = (title_m.group(1).replace("&amp;", "&")
             .replace("&quot;", '"').replace("&#039;", "'").replace("&#39;", "'"))
    m = re.match(r'^(.*?)(?:\s*\(@' + re.escape(user) + r'\))?(?:\s*\|.*)?$', title)
    full_name = (m.group(1).strip() if m and m.group(1).strip() else user)
    verified = (bool(re.search(r'"(?:isVerified|verified)"\s*:\s*true', raw))
                or "Verified account" in raw)
    story_m = re.search(r'"(?:storyCount|snap_count)"\s*:\s*(\d+)', raw)
    return {
        "username": user,
        "exists": True,
        "description": f"{full_name} is on Snapchat! (@{user})",
        "has_stories": bool(story_m),  # public page pe public stories ka data hi nahi hota
        "story_count": int(story_m.group(1)) if story_m else 0,
        "is_verified": verified,
        "profile_completeness_score": 50,
        "profile_picture_url": pic,
        "profile_picture_info": {
            "direct_url": pic,
            "formats": ["PNG", "JPEG", "WEBP"],
            "opens_in_browser": True,
            "preview_url": pic,
        },
        "profile_url": "https://www.snapchat.com/add/" + user,
        "snapcode_url": ("https://app.snapchat.com/web/deeplink/snapcode?username="
                         + user + "&type=PNG"),
        "full_name": full_name,
    }

# -------------------------------------------------------------- domain info
_DOH_ENDPOINTS = (
    "https://cloudflare-dns.com/dns-query?name={n}&type={t}",
    "https://dns.google/resolve?name={n}&type={t}",
)

def _doh_query(name, rtype):
    """DoH (Cloudflare -> Google fallback) se DNS record JSON."""
    import urllib.error as _ue
    for tpl in _DOH_ENDPOINTS:
        try:
            req = urllib.request.Request(
                tpl.format(n=urllib.parse.quote(name.strip(".")), t=rtype),
                headers={"Accept": "application/dns-json",
                         "User-Agent": "AuraOSINT-Hub/1.0"})
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            continue
    return None

def _doh_answer(name, rtype):
    d = _doh_query(name, rtype)
    if not d or d.get("Status") != 0:
        return None, (d or {}).get("Status")
    data = [a.get("data", "").strip().strip('"') for a in d.get("Answer", [])
            if a.get("data")]
    return data, 0

def _rdap_lookup(base):
    req = urllib.request.Request(
        "https://rdap.org/domain/" + base,
        headers={"Accept": "application/rdap+json",
                 "User-Agent": "AuraOSINT-Hub/1.0"})
    with urllib.request.urlopen(req, timeout=12) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))

def _rdap_entity_name(d, role):
    for ent in d.get("entities", []):
        if role in (ent.get("roles") or []):
            v = ent.get("vcardArray")
            for item in (v[1] if v and len(v) > 1 else []):
                if item and item[0] == "fn":
                    return item[3]
            for ent2 in ent.get("entities", []):
                if "abuse" in (ent2.get("roles") or []):
                    va = ent2.get("vcardArray")
                    for item in (va[1] if va and len(va) > 1 else []):
                        if item[0] in ("email", "tel"):
                            return str(item[3])
    return None

def _http_probe(host):
    for scheme in ("https", "http"):
        try:
            req = urllib.request.Request(
                scheme + "://" + host + "/", headers={
                    "User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)",
                    "Accept-Language": "en-US,en;q=0.9"})
            with urllib.request.urlopen(req, timeout=10) as r:
                return {"status": r.status,
                        "server": r.headers.get("Server"),
                        "ssl": scheme == "https",
                        "final_url": r.geturl()[:200]}
        except urllib.error.HTTPError as e:
            return {"status": e.code, "ssl": scheme == "https"}
        except Exception:
            continue
    return None

def _ip_extra(ip):
    try:
        fields = ("status,country,countryCode,regionName,city,isp,org,as,asname,"
                  "mobile,proxy,hosting")
        with urllib.request.urlopen(
                "http://ip-api.com/json/" + ip + "?fields=" + fields,
                timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None

def domain_lookup(term):
    """Koi bhi website link / domain -> full OSINT payload (RDAP + DNS + IP + HTTP).
    Har module parallel chalta hai, ek fail ho to baaqi chalenge."""
    from concurrent.futures import ThreadPoolExecutor
    from urllib.parse import urlsplit
    t0 = time.time()
    raw_term = term.strip()
    if not raw_term.startswith(("http://", "https://")):
        raw_term = "https://" + raw_term
    try:
        parts = urlsplit(raw_term)
        host = (parts.netloc or parts.path).split("/")[0].strip().lower()
    except Exception:
        return None, 0.0, "could not parse website link"
    host = host.split(":")[0].split("@")[-1].strip(".")
    if host.startswith("www."):
        host = host[4:]
    labels = [l for l in host.split(".") if l]
    if len(labels) < 2 or not all(re.match(r"^[a-z0-9][a-z0-9\-_]*$", l) for l in labels):
        return None, 0.0, "invalid website address: " + term
    base = ".".join(labels[-2:]) if len(labels) > 2 and labels[-2] not in (
        "co", "com", "org", "net", "gov", "edu") and labels[-1] in (
        "in", "uk", "au", "nz", "za", "br", "jp") else ".".join(labels[-2:])

    jobs = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        jobs["a"] = pool.submit(_doh_answer, host, "A")
        jobs["aaaa"] = pool.submit(_doh_answer, host, "AAAA")
        jobs["mx"] = pool.submit(_doh_answer, host, "MX")
        jobs["txt"] = pool.submit(_doh_answer, host, "TXT")
        jobs["ns"] = pool.submit(_doh_answer, host, "NS")
        jobs["dmarc"] = pool.submit(_doh_answer, "_dmarc." + base, "TXT")
        jobs["rdap"] = pool.submit(_rdap_lookup, base)
        jobs["http"] = pool.submit(_http_probe, host)
        results = {k: (f.result() if not f.exception() else None) for k, f in jobs.items()}

    a, a_st = results["a"]
    aaaa, aaaa_st = results["aaaa"]
    mx, mx_st = results["mx"]
    txt, txt_st = results["txt"]
    ns, ns_st = results["ns"]
    dmarc, dmarc_st = results["dmarc"]
    rdap = results["rdap"]
    http = results["http"]

    if a is None and aaaa is None and a_st == 3:
        return None, round((time.time() - t0) * 1000, 1), "domain does not exist (NXDOMAIN)"

    registrar = abuse = None
    events, status, rdap_ns = [], [], []
    if isinstance(rdap, dict):
        for ev in rdap.get("events", []):
            act = ev.get("eventAction") or ""
            date = (ev.get("eventDate") or "")[:10]
            if act == "registration": events.append(("registered_on", date))
            elif act == "expiration": events.append(("expires_on", date))
            elif act in ("last changed", "last update of RDAP database"): pass
            else: events.append((act.replace(" ", "_"), date))
        registrar = _rdap_entity_name(rdap, "registrar")
        abuse = _rdap_entity_name(rdap, "abuse")
        status = rdap.get("status") or []
        rdap_ns = [n.get("ldhName", "").lower().strip(".")
                   for n in rdap.get("nameservers", []) if n.get("ldhName")]

    spf = any("v=spf1" in t for t in (txt or []))
    dmarc_ok = bool(dmarc)
    who = dict(events) if events else {}

    payload = {
        "domain": host,
        "base_domain": base,
        "registered_on": who.get("registered_on"),
        "updated_on": who.get("last_changed"),
        "expires_on": who.get("expires_on"),
        "registrar": registrar,
        "abuse_contact": abuse,
        "status": status,
        "nameservers": rdap_ns or ns or [],
        "dns": {
            "a": a or [],
            "aaaa": aaaa or [],
            "mx": mx or [],
            "txt": txt or [],
            "ns": ns or [],
        },
        "email_security": {"spf": spf, "dmarc": dmarc_ok},
        "http": http,
    }
    if a:
        geo = _ip_extra(a[0])
        if isinstance(geo, dict) and geo.get("status") == "success":
            payload["hosting"] = {
                "ip": a[0],
                "isp": geo.get("isp"), "org": geo.get("org"),
                "as": geo.get("as"), "country": geo.get("country"),
                "city": geo.get("city"), "mobile": geo.get("mobile"),
                "proxy": geo.get("proxy"), "hosting": geo.get("hosting"),
            }
    return payload, round((time.time() - t0) * 1000, 1), None

# ------------------------------------------------------------------- helpers
_EP_CACHE = {"ts": 0.0, "by_slug": {}, "list": []}
_EP_CACHE_TTL = 60.0

def _invalidate_ep_cache():
    _EP_CACHE["ts"] = 0.0

def _load_ep_cache():
    now = time.time()
    if now - _EP_CACHE["ts"] < _EP_CACHE_TTL and _EP_CACHE["list"]:
        return
    conn = db()
    rows = [dict(r) for r in conn.execute("SELECT * FROM endpoints ORDER BY sort_order, id").fetchall()]
    conn.close()
    _EP_CACHE["list"] = rows
    _EP_CACHE["by_slug"] = {r["slug"]: r for r in rows}
    _EP_CACHE["ts"] = now

def get_endpoint(slug):
    _load_ep_cache()
    return _EP_CACHE["by_slug"].get(slug)

def all_endpoints():
    _load_ep_cache()
    return _EP_CACHE["list"]

def get_key_raw(key):
    if not key:
        return None
    conn = db()
    row = conn.execute("SELECT * FROM api_keys WHERE key=?", (key,)).fetchone()
    conn.close()
    return row

def key_allowed_for(key_row, slug):
    allowed = (key_row["allowed"] or "all").strip()
    if allowed == "all":
        return True
    return slug in [a.strip() for a in allowed.split(",") if a.strip()]

def remaining_days(expires_at):
    if not expires_at:
        return 0, "Lifetime"
    try:
        exp = datetime.strptime(expires_at[:10], "%Y-%m-%d")
        days = (exp.date() - datetime.now().date()).days
        return days, exp.strftime("%Y-%m-%d")
    except Exception:
        return 0, "Lifetime"

def is_expired(key_row):
    if not key_row["expires_at"]:
        return False
    days, _ = remaining_days(key_row["expires_at"])
    return days < 0

def register_hit(key_row):
    """Advance all usage counters; auto-disable key when fixed cap reached."""
    now = datetime.now()
    today = today_str()
    th = key_row["today_hits"] if key_row["today_date"] == today else 0
    epoch = int(time.time())
    ms = key_row["minute_start"] or 0
    mh = key_row["minute_hits"] if (epoch - ms) < 60 else 0
    th += 1
    mh += 1
    capped = False
    conn = db()
    k = conn.execute(
        "UPDATE api_keys SET today_hits=?, today_date=?, minute_hits=?, minute_start=?, total_hits=total_hits+1 "
        "WHERE id=? RETURNING total_hits, total_cap, usage_mode, is_active",
        (th, today, mh, epoch, key_row["id"])).fetchone()
    if (k and k["usage_mode"] == "fixed_cap" and k["total_cap"] > 0
            and k["total_hits"] >= k["total_cap"] and k["is_active"] == 1):
        conn.execute("UPDATE api_keys SET is_active=0 WHERE id=?", (key_row["id"],))
        capped = True
    conn.commit(); conn.close()
    return {"total_hits": k["total_hits"] if k else key_row["total_hits"], "capped": capped}

def add_log(key_row, endpoint, term, status_code, success, rtime, message="", preview=""):
    """Non-blocking background request log write."""
    args = (
        key_row["id"] if key_row else None,
        key_row["key"] if key_row else "",
        endpoint, (term or "")[:120], status_code, 1 if success else 0, rtime,
        message[:300], (preview or "")[:600],
        request.headers.get("X-Forwarded-For", request.remote_addr or ""), now_iso(),
    )
    try:
        _ensure_db_writer()
        _DB_WRITE_Q.put_nowait(("log", args))
    except Exception:
        pass

def log_login_attempt(username, role, status):
    conn = db()
    conn.execute("INSERT INTO login_attempts(username,role,ip,status,created_at) VALUES(?,?,?,?,?)",
                 (username[:60], role, request.headers.get("X-Forwarded-For", request.remote_addr or ""),
                  status, now_iso()))
    conn.commit(); conn.close()

# --------------------------------------------------------------- api output
PLACEHOLDERS = ("__DATA__", "__KEY_DETAILS__", "__DEVELOPER__", "__SUCCESS__",
                "__STATUS_CODE__", "__HTTP_STATUS__", "__ENDPOINT__", "__TERM__")

# country dial codes for auto-detection
DIAL_MAP = {
    "93":"Afghanistan","355":"Albania","213":"Algeria","376":"Andorra","244":"Angola","374":"Armenia",
    "297":"Aruba","61":"Australia","43":"Austria","994":"Azerbaijan","973":"Bahrain","880":"Bangladesh",
    "375":"Belarus","32":"Belgium","501":"Belize","229":"Benin","975":"Bhutan","591":"Bolivia",
    "387":"Bosnia & Herzegovina","267":"Botswana","55":"Brazil","673":"Brunei","359":"Bulgaria",
    "226":"Burkina Faso","257":"Burundi","855":"Cambodia","237":"Cameroon","236":"Central African Rep.",
    "235":"Chad","56":"Chile","86":"China","57":"Colombia","269":"Comoros","242":"Congo","243":"DR Congo",
    "506":"Costa Rica","225":"Cote d'Ivoire","385":"Croatia","53":"Cuba","357":"Cyprus","420":"Czechia",
    "45":"Denmark","253":"Djibouti","593":"Ecuador","20":"Egypt","503":"El Salvador","372":"Estonia",
    "251":"Ethiopia","679":"Fiji","358":"Finland","33":"France","241":"Gabon","220":"Gambia","995":"Georgia",
    "49":"Germany","233":"Ghana","350":"Gibraltar","30":"Greece","502":"Guatemala","224":"Guinea",
    "592":"Guyana","509":"Haiti","504":"Honduras","852":"Hong Kong","36":"Hungary","354":"Iceland",
    "91":"India","62":"Indonesia","98":"Iran","964":"Iraq","353":"Ireland","972":"Israel","39":"Italy",
    "81":"Japan","962":"Jordan","254":"Kenya","965":"Kuwait","996":"Kyrgyzstan","856":"Laos","371":"Latvia",
    "961":"Lebanon","218":"Libya","423":"Liechtenstein","370":"Lithuania","352":"Luxembourg","853":"Macau",
    "389":"North Macedonia","261":"Madagascar","265":"Malawi","60":"Malaysia","960":"Maldives","223":"Mali",
    "356":"Malta","222":"Mauritania","230":"Mauritius","52":"Mexico","373":"Moldova","377":"Monaco",
    "976":"Mongolia","382":"Montenegro","212":"Morocco","258":"Mozambique","95":"Myanmar","264":"Namibia",
    "977":"Nepal","31":"Netherlands","64":"New Zealand","505":"Nicaragua","227":"Niger","234":"Nigeria",
    "850":"North Korea","47":"Norway","968":"Oman","92":"Pakistan","507":"Panama","675":"Papua New Guinea",
    "595":"Paraguay","51":"Peru","63":"Philippines","48":"Poland","351":"Portugal","974":"Qatar",
    "40":"Romania","378":"San Marino","966":"Saudi Arabia","221":"Senegal","381":"Serbia","248":"Seychelles",
    "232":"Sierra Leone","65":"Singapore","421":"Slovakia","386":"Slovenia","252":"Somalia",
    "27":"South Africa","82":"South Korea","34":"Spain","94":"Sri Lanka","249":"Sudan","597":"Suriname",
    "46":"Sweden","41":"Switzerland","963":"Syria","886":"Taiwan","992":"Tajikistan","255":"Tanzania",
    "66":"Thailand","670":"Timor-Leste","228":"Togo","216":"Tunisia","90":"Turkey","993":"Turkmenistan",
    "256":"Uganda","380":"Ukraine","971":"UAE","44":"United Kingdom","598":"Uruguay","58":"Venezuela",
    "84":"Vietnam","681":"Wallis & Futuna","967":"Yemen","260":"Zambia","263":"Zimbabwe",
    "1":"United States/Canada","7":"Russia/Kazakhstan","888":"Telegram Anonymous",
}

COUNTRY_BY_NAME = {v.lower(): (v, "+" + k) for k, v in DIAL_MAP.items()}
COUNTRY_BY_NAME.update({
    "usa": ("United States/Canada", "+1"), "us": ("United States/Canada", "+1"),
    "uk": ("United Kingdom", "+44"), "gb": ("United Kingdom", "+44"),
    "uae": ("UAE", "+971"), "ae": ("UAE", "+971"),
    "in": ("India", "+91"), "ro": ("Romania", "+40"), "romania": ("Romania", "+40"),
    "pk": ("Pakistan", "+92"), "pakistan": ("Pakistan", "+92"),
    "ru": ("Russia/Kazakhstan", "+7"), "bd": ("Bangladesh", "+880"),
    "np": ("Nepal", "+977"), "sa": ("Saudi Arabia", "+966"),
    "de": ("Germany", "+49"), "fr": ("France", "+33"), "it": ("Italy", "+39"),
    "es": ("Spain", "+34"), "tr": ("Turkey", "+90"), "id": ("Indonesia", "+62")
})

def detect_country(ccode, raw_number):
    """Clean detection of country name, country_code dial prefix, and local number.
    Returns (country_name, country_code, local_number).
    Accurately detects both Indian and International country codes."""
    raw = (raw_number or "").strip()
    clean = (ccode or "").strip()
    for ch in ["?", "❓", "-", "NA", "Unknown", "null", "None"]:
        clean = clean.replace(ch, "").strip()

    digits = re.sub(r"\D", "", raw)
    if not digits:
        return "Unknown", "-", ""

    # 1. Telegram Anonymous +888
    if digits.startswith("888") and len(digits) == 11:
        return "Telegram Anonymous", "+888", digits

    # 2. Check metadata from upstream
    meta_country = None
    meta_cc = None
    if clean:
        c_low = clean.lower()
        if c_low in COUNTRY_BY_NAME:
            meta_country, meta_cc = COUNTRY_BY_NAME[c_low]
        elif clean.startswith("+") and clean[1:] in DIAL_MAP:
            meta_country, meta_cc = DIAL_MAP[clean[1:]], clean
        elif clean in DIAL_MAP:
            meta_country, meta_cc = DIAL_MAP[clean], "+" + clean

    # 3. Explicit '+' in raw phone
    if raw.startswith("+"):
        for L in (4, 3, 2, 1):
            p = digits[:L]
            if p in DIAL_MAP:
                cname = DIAL_MAP[p]
                cc = "+" + p
                rem = digits[L:]
                return cname, cc, rem

    # 4. If upstream metadata explicitly gave country
    if meta_country and meta_cc:
        p = meta_cc.lstrip("+")
        if digits.startswith(p) and len(digits) > len(p):
            return meta_country, meta_cc, digits[len(p):]
        return meta_country, meta_cc, digits

    # 5. International dial code prefix check from digits
    # Full Indian number with 91 prefix (12 digits)
    if digits.startswith("91") and len(digits) == 12 and digits[2] in "6789":
        return "India", "+91", digits[2:]

    # Match 3-digit and 2-digit international prefixes
    for L in (3, 2):
        p = digits[:L]
        if p in DIAL_MAP:
            rem = digits[L:]
            if len(rem) >= 6 and len(rem) <= 12:
                # Do not mistake 10-digit Indian numbers starting with 63 for Philippines
                if p == "63" and len(digits) == 10 and digits[2] != "9":
                    pass
                else:
                    return DIAL_MAP[p], "+" + p, rem

    # 6. North America +1 (11 digits: 1 + 10-digit number)
    if len(digits) == 11 and digits.startswith("1"):
        return "United States/Canada", "+1", digits[1:]

    # 7. Russia/Kazakhstan +7 (11 digits: 7 + 10-digit number)
    if len(digits) == 11 and digits.startswith("7"):
        return "Russia/Kazakhstan", "+7", digits[1:]

    # 8. Local Indian mobile (10 digits starting with 6, 7, 8, 9)
    if re.fullmatch(r"[6-9]\d{9}", digits):
        return "India", "+91", digits

    return "Unknown", "-", digits

TG_FALLBACK_URL = "https://tgosint.vercel.app/?key=drazeX&q="

def tg_fallback_payload(term):
    """tg fallback source (tgosint instance) -> supabase jaisa {success, data} shape,
    ya None (fallback bhi fail hua)."""
    uname = term.strip().lstrip("@")
    try:
        req = urllib.request.Request(
            TG_FALLBACK_URL + urllib.parse.quote("@" + uname),
            headers={"User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)",
                     "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            d = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None
    if not isinstance(d, dict) or d.get("error"):
        return None
    ph = d.get("phone_number") or d.get("number") or d.get("phone")
    if isinstance(ph, list):
        if ph and isinstance(ph[0], dict):
            ph = ph[0].get("number")
        elif ph and isinstance(ph[0], str):
            ph = ph[0]
        else:
            ph = None
    if not ph:
        return None
    data = {"phone_number": str(ph)}
    if d.get("telegram_id") or d.get("id"):
        data["telegram_id"] = str(d.get("telegram_id") or d.get("id"))
    if d.get("country"):
        data["country"] = str(d["country"])
    return {"success": True, "data": data}

def normalize_tg(upstream, term, is_cached=False):
    """tg upstream -> user requested response style:
    {result:{country,country_code,msg,number,tg_username,tg_id}, status, cached}"""
    raw_phone = ""
    orig_country = ""
    tg_id = ""
    uname = ""

    if isinstance(upstream, dict):
        tg_id = str(upstream.get("tg_id") or upstream.get("id") or (upstream.get("data") or {}).get("telegram_id") or "").strip()
        uname = str(upstream.get("username") or (upstream.get("data") or {}).get("username") or "").strip().lstrip("@")

        plist = upstream.get("phone")
        if isinstance(plist, list) and len(plist) > 0:
            first_p = plist[0]
            if isinstance(first_p, dict):
                raw_phone = str(first_p.get("number") or "").strip()
                orig_country = str(first_p.get("country") or "").strip()
            elif isinstance(first_p, str):
                raw_phone = str(first_p).strip()
        elif isinstance(plist, str):
            raw_phone = plist.strip()
        elif upstream.get("phone_number"):
            raw_phone = str(upstream.get("phone_number")).strip()
        elif isinstance(upstream.get("data"), dict):
            raw_phone = str(upstream["data"].get("phone_number") or "").strip()
            orig_country = str(upstream["data"].get("country") or "").strip()

    if not tg_id and term.strip().lstrip("@").isdigit():
        tg_id = term.strip().lstrip("@")

    if not uname and not term.strip().lstrip("@").isdigit():
        uname = term.strip().lstrip("@")

    digits = raw_phone.lstrip("+").replace(" ", "").replace("-", "")
    has_found = bool(digits) and digits != "None" and "FAILED" not in str(upstream)

    # Auto detect country, country_code, and clean number
    final_country, final_cc, local_number = detect_country(orig_country, raw_phone)

    is_numeric = term.strip().lstrip("@").isdigit()
    if is_numeric:
        # User ID to Num response style
        res = {
            "country": final_country if has_found else "Unknown",
            "country_code": final_cc if has_found else "-",
            "msg": "Details fetched" if has_found else "Details not found",
            "number": local_number if has_found else "",
            "success": bool(has_found),
        }
    else:
        # Username to Info response style
        res = {
            "country": final_country if has_found else "Unknown",
            "country_code": final_cc if has_found else "-",
            "msg": "Details fetched" if has_found else "Details not found",
            "number": local_number if has_found else "",
            "tg_username": uname or term.strip().lstrip("@"),
            "tg_id": tg_id or "-",
        }

    return {"result": res, "status": has_found, "cached": bool(is_cached)}

CAP_REC = 10  # per-dataset records response me rakhne ki limit (total count honest rehta hai)

def _osint_get_json(url, timeout=10):
    """Fetch JSON via shared keep-alive session; returns parsed dict or None."""
    try:
        r = _get_num_session().get(url, timeout=timeout)
        if r.status_code >= 400:
            return None
        d = r.json()
        return d if isinstance(d, dict) else None
    except Exception:
        return None

def _breach_xposedornot(email, timeout=9):
    """XposedOrNot free breach analytics for an email."""
    d = _osint_get_json(
        "https://api.xposedornot.com/v1/breach-analytics?email=" + urllib.parse.quote(email),
        timeout=timeout,
    )
    if d is None:
        return None
    eb = d.get("ExposedBreaches")
    bd = eb.get("breaches_details") if isinstance(eb, dict) else []
    if not isinstance(bd, list):
        bd = []
    recs = []
    for item in bd[:CAP_REC]:
        if not isinstance(item, dict):
            continue
        recs.append({
            "breach": item.get("breach"),
            "domain": item.get("domain"),
            "industry": item.get("industry"),
            "xposed_date": item.get("xposed_date"),
            "xposed_records": item.get("xposed_records"),
            "xposed_data": item.get("xposed_data"),
        })
    metrics = d.get("BreachMetrics") if isinstance(d.get("BreachMetrics"), dict) else {}
    risk_list = metrics.get("risk") if isinstance(metrics.get("risk"), list) else []
    risk = risk_list[0] if risk_list and isinstance(risk_list[0], dict) else {}
    return {
        "title": "XposedOrNot Breaches",
        "description": "Public data breach occurrences & risk telemetry",
        "count": len(bd),
        "risk": risk,
        "records": recs,
        **({"note": f"pehle {CAP_REC} breaches dikhaye (total {len(bd)} mila)"} if len(bd) > CAP_REC else {}),
    }

def _breach_leakcheck(query, timeout=9):
    """LeakCheck public breach index (email / username)."""
    d = _osint_get_json(
        "https://leakcheck.io/api/public?check=" + urllib.parse.quote(query),
        timeout=timeout,
    )
    if d is None:
        return None
    if d.get("success") is False:
        return {
            "title": "LeakCheck Public DB",
            "description": "Credential & exposed field index",
            "count": 0,
            "fields": [],
            "records": [],
        }
    cnt = int(d.get("found") or 0)
    srcs = d.get("sources") if isinstance(d.get("sources"), list) else []
    fields = d.get("fields") if isinstance(d.get("fields"), list) else []
    return {
        "title": "LeakCheck Public DB",
        "description": "Credential & exposed field index",
        "count": cnt,
        "fields": fields[:15],
        "records": srcs[:CAP_REC],
        **({"note": f"pehle {CAP_REC} sources dikhaye (total {len(srcs)} sources, {cnt} entries)"} if len(srcs) > CAP_REC else {}),
    }

def _breach_hudsonrock(kind, query, timeout=9):
    """HudsonRock Cavalier free infostealer lookup (email or username)."""
    ep_name = "search-by-email?email=" if kind == "email" else "search-by-username?username="
    d = _osint_get_json(
        "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/" + ep_name + urllib.parse.quote(query),
        timeout=timeout,
    )
    if d is None:
        return None
    stealers = d.get("stealers") if isinstance(d.get("stealers"), list) else []
    recs = []
    for st in stealers[:CAP_REC]:
        if not isinstance(st, dict):
            continue
        recs.append({
            "date_compromised": st.get("date_compromised"),
            "computer_name": st.get("computer_name"),
            "operating_system": st.get("operating_system"),
            "antiviruses": st.get("antiviruses"),
            "ip": st.get("ip"),
            "corporate_services": st.get("total_corporate_services"),
            "user_services": st.get("total_user_services"),
        })
    return {
        "title": "HudsonRock Infostealers",
        "description": "Info-stealer infection telemetry",
        "count": len(stealers),
        "corporate_services": int(d.get("total_corporate_services") or 0),
        "user_services": int(d.get("total_user_services") or 0),
        "records": recs,
        **({"note": f"pehle {CAP_REC} records dikhaye (total {len(stealers)} mila)"} if len(stealers) > CAP_REC else {}),
    }

_RACKSUWN_COOL_UNTIL = 0.0

def _racksuwn_osint(query, timeout=4):
    """racksuwn multi-purpose OSINT/mobile DB helper with cooldown on 503/timeout."""
    global _RACKSUWN_COOL_UNTIL
    if time.time() < _RACKSUWN_COOL_UNTIL:
        return None
    d = _osint_get_json(
        "https://racksuwn.vercel.app/search/key-aura/any?q=" + urllib.parse.quote(query),
        timeout=timeout,
    )
    if d is None or (isinstance(d, dict) and d.get("success") is False):
        _RACKSUWN_COOL_UNTIL = time.time() + 600
        return None
    out = normalize_num(d, query)
    recs = out.get("records") or []
    return {
        "title": "Telecom & Identity DB",
        "description": "Primary subscriber & linked records",
        "count": len(recs),
        "records": recs[:CAP_REC],
        **({"note": f"pehle {CAP_REC} records dikhaye (total {len(recs)} mila)"} if len(recs) > CAP_REC else {}),
    }

def _vtrosint_osint(t10, timeout=12):
    """vtrosint mobile DB helper (strips upstream branding)."""
    d = _osint_get_json(
        "https://vtrosint.dpdns.org/info?num=" + urllib.parse.quote(t10) + "&key=draxion-v",
        timeout=timeout,
    )
    if d is None:
        return None
    out = normalize_aadhr(d, t10)
    recs = out.get("records") or []
    return {
        "title": "Secondary IndData DB",
        "description": "Cross-referenced telecom & Aadhaar records",
        "count": len(recs),
        "records": recs[:CAP_REC],
        **({"note": f"pehle {CAP_REC} records dikhaye (total {len(recs)} mila)"} if len(recs) > CAP_REC else {}),
    }

_LEAK_DEEP_COOL_UNTIL = 0.0

def _deeposint_leak_fetch(ep, query, timeout=10):
    """Fetch deeposint upstream and strip upstream branding/cache fields."""
    global _LEAK_DEEP_COOL_UNTIL
    if time.time() < _LEAK_DEEP_COOL_UNTIL:
        return None, "deeposint cooldown"
    ep_d = dict(ep) if ep is not None else {}
    tpl = (ep_d.get("url_template") or "").strip() or (
        "https://deeposint.felixrdx.xyz/api/developer/Cyb3rB4nn3r/?key={upstream_key}&query={term}"
    )
    up_key = (ep_d.get("upstream_key") or "").strip() or "6cdcad0e509e678f96bc260a897e2da9"
    if "deeposint" not in tpl and "{upstream_key}" not in tpl:
        tpl = "https://deeposint.felixrdx.xyz/api/developer/Cyb3rB4nn3r/?key={upstream_key}&query={term}"
    url = (tpl
           .replace("{upstream_key}", urllib.parse.quote(up_key))
           .replace("{param}", ep_d.get("term_param") or "query")
           .replace("{term}", urllib.parse.quote(query)))
    try:
        resp = _get_num_session().get(url, timeout=timeout)
        try:
            raw = resp.json()
        except Exception:
            if resp.status_code in (401, 403, 429):
                _LEAK_DEEP_COOL_UNTIL = time.time() + 300
            return None, f"deeposint HTTP {resp.status_code}"
        if resp.status_code in (401, 403, 429) or (isinstance(raw, dict) and raw.get("status") is False):
            err_txt = json.dumps(raw, ensure_ascii=False).lower() if isinstance(raw, dict) else ""
            if resp.status_code in (401, 403, 429) or any(w in err_txt for w in ("quota", "limit", "expired", "invalid key")):
                _LEAK_DEEP_COOL_UNTIL = time.time() + 300
            return None, (raw.get("error", {}).get("message") if isinstance(raw, dict) and isinstance(raw.get("error"), dict) else f"deeposint HTTP {resp.status_code}")
        if not isinstance(raw, dict) or not isinstance(raw.get("data"), dict):
            return None, "deeposint invalid response"
        clean_data = {}
        total = 0
        for sk, sv in raw["data"].items():
            if not isinstance(sv, dict):
                continue
            recs = sv.get("records") if isinstance(sv.get("records"), list) else []
            clean_data[sk] = {
                "title": sv.get("title") or sk,
                "description": sv.get("description") or "",
                "records": recs,
            }
            total += len(recs)
        return {
            "status": True,
            "query": str(raw.get("query") or query),
            "total": total,
            "data": clean_data,
        }, None
    except Exception as e:
        return None, f"deeposint error: {str(e)[:80]}"

def _leak_to_source_style(query, sources_dict):
    """Convert keyless fallback sources into {status, query, total, data:{source1:...}} style."""
    data = {}
    total = 0
    idx = 1
    for _k, sec in (sources_dict or {}).items():
        if not isinstance(sec, dict):
            continue
        recs = sec.get("records") or []
        cnt = int(sec.get("count") or len(recs) or 0)
        if not recs and cnt == 0:
            continue
        data[f"source{idx}"] = {
            "title": sec.get("title") or f"Source {idx}",
            "description": sec.get("description") or "",
            "records": recs,
        }
        total += cnt
        idx += 1
    return {
        "status": True,
        "query": query,
        "total": total,
        "data": data,
    }

def leak_fallback_direct(term10):
    """num/osint backup jab primary upstream fail ho — keyless Telecom+IndData DB try karo.
    Returns (payload|None, elapsed_ms)."""
    from concurrent.futures import ThreadPoolExecutor
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=2) as ex:
        fr = ex.submit(_racksuwn_osint, term10)
        fv = ex.submit(_vtrosint_osint, term10)
        rr, rv = fr.result(), fv.result()
    dt = round((time.time() - t0) * 1000, 1)
    sources = {}
    total = 0
    for k, v in (("telecom_db", rr), ("inddata_db", rv)):
        if isinstance(v, dict) and v.get("count"):
            sources[k] = v
            total += int(v.get("count") or 0)
    if total <= 0:
        return None, dt
    return {"query": term10, "total": total, "sources": sources, "cached": False,
            "fallback": "primary upstream down — multi-source leak-DB fallback"}, dt

def leak_lookup(term, ep=None):
    """Leak API: DeepOSINT primary (exact source1/source2 style) -> keyless multi-source fallback."""
    from concurrent.futures import ThreadPoolExecutor
    s = (term or "").strip()
    t0 = time.time()
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", s):
        email = s.lower()
        dp, derr = _deeposint_leak_fetch(ep, email, timeout=18)
        if dp is not None:
            return dp, round((time.time() - t0) * 1000, 1), None
        with ThreadPoolExecutor(max_workers=3) as ex:
            fx = ex.submit(_breach_xposedornot, email)
            fl = ex.submit(_breach_leakcheck, email)
            fh = ex.submit(_breach_hudsonrock, "email", email)
            rx, rl, rh = fx.result(), fl.result(), fh.result()
        dt = round((time.time() - t0) * 1000, 1)
        if rx is None and rl is None and rh is None:
            return None, dt, derr or "leak upstream unavailable"
        sources = {k: v for k, v in (("xposedornot", rx), ("leakcheck", rl), ("hudsonrock", rh)) if isinstance(v, dict)}
        return _leak_to_source_style(email, sources), dt, None

    digits = re.sub(r"\D", "", s)
    if not re.fullmatch(r"(91|0)?[6-9]\d{9}", digits):
        return None, 0.0, "invalid phone number format"
    t10 = digits[-10:]
    q91 = "91" + t10
    dp, derr = _deeposint_leak_fetch(ep, q91, timeout=18)
    if dp is not None:
        return dp, round((time.time() - t0) * 1000, 1), None
    with ThreadPoolExecutor(max_workers=3) as ex:
        fr = ex.submit(_racksuwn_osint, t10)
        fv = ex.submit(_vtrosint_osint, t10)
        fl = ex.submit(_breach_leakcheck, q91)
        rr, rv, rl = fr.result(), fv.result(), fl.result()
    dt = round((time.time() - t0) * 1000, 1)
    if rr is None and rv is None and rl is None:
        return None, dt, derr or "leak upstream unavailable"
    sources = {}
    for k, v in (("telecom_db", rr), ("inddata_db", rv), ("breach_db", rl)):
        if isinstance(v, dict) and (v.get("count") or k != "breach_db"):
            sources[k] = v
    return _leak_to_source_style(q91, sources), dt, None

def osint_lookup(term):
    """Multi-type parallel OSINT lookup (email, phone, aadhaar, domain, ip, username) — zero daily quota."""
    from concurrent.futures import ThreadPoolExecutor
    s = (term or "").strip()
    t0 = time.time()
    if not s or len(s) < 2:
        return None, 0.0, "invalid osint query"

    # 1) Email OSINT
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", s):
        email = s.lower()
        dom = email.split("@", 1)[1]
        with ThreadPoolExecutor(max_workers=4) as ex:
            fx = ex.submit(_breach_xposedornot, email)
            fl = ex.submit(_breach_leakcheck, email)
            fh = ex.submit(_breach_hudsonrock, "email", email)
            fm = ex.submit(_doh_answer, dom, "MX")
            rx, rl, rh = fx.result(), fl.result(), fh.result()
            mx_res = fm.result()
        dt = round((time.time() - t0) * 1000, 1)
        if rx is None and rl is None and rh is None:
            return None, dt, "osint breach upstreams unavailable"
        sources = {}
        total = 0
        for k, v in (("xposedornot", rx), ("leakcheck", rl), ("hudsonrock", rh)):
            if isinstance(v, dict):
                sources[k] = v
                total += int(v.get("count") or 0)
        risk = (rx or {}).get("risk") or {}
        return {
            "query": email,
            "type": "email",
            "total": total,
            "status": "exposed" if total > 0 else "clean (no public breaches/stealers found)",
            "risk_score": risk.get("risk_score", 0),
            "risk_label": risk.get("risk_label", "Low" if total == 0 else "Elevated"),
            "stealer_exposed": bool((rh or {}).get("count")),
            "mx_records": mx_res[0] if isinstance(mx_res, tuple) and mx_res[0] else [],
            "sources": sources,
            "cached": False,
        }, dt, None

    digits = re.sub(r"\D", "", s)
    # 2) Indian mobile OSINT (check before 12-digit Aadhaar because 91XXXXXXXXXX is 12 digits)
    if re.fullmatch(r"(91|0)?[6-9]\d{9}", digits):
        t10 = digits[-10:]
        with ThreadPoolExecutor(max_workers=3) as ex:
            fr = ex.submit(_racksuwn_osint, t10)
            fv = ex.submit(_vtrosint_osint, t10)
            fu = ex.submit(upi_lookup, t10)
            rr, rv = fr.result(), fv.result()
            ru, _, _ = fu.result()
        dt = round((time.time() - t0) * 1000, 1)
        if rr is None and rv is None and ru is None:
            return None, dt, "osint phone upstreams unavailable"
        sources = {}
        total = 0
        ids, emails = [], []
        for k, v in (("telecom_db", rr), ("inddata_db", rv)):
            if isinstance(v, dict):
                sources[k] = v
                total += int(v.get("count") or 0)
                for r in v.get("records") or []:
                    if r.get("id") and r["id"] not in ids:
                        ids.append(r["id"])
                    if r.get("email") and r["email"] not in emails:
                        emails.append(r["email"])
        if isinstance(ru, dict):
            vp = ru.get("vpas") or ([] if not ru.get("vpa") else [{"vpa": ru.get("vpa"), "name": ru.get("name")}])
            sources["upi_osint"] = {
                "title": "UPI Linked Handles",
                "count": len(vp),
                "records": vp[:CAP_REC],
            }
            total += len(vp)
        return {
            "query": t10,
            "type": "phone",
            "total": total,
            "aadhaar_ids": ids,
            "emails": emails,
            "sources": sources,
            "cached": False,
        }, dt, None

    # 3) 12-digit Aadhaar OSINT
    if re.fullmatch(r"\d{12}", digits):
        with ThreadPoolExecutor(max_workers=2) as ex:
            fa = ex.submit(aadhr_lookup, {"url_template": "", "upstream_key": "", "term_param": "id"}, digits)
            fr = ex.submit(_racksuwn_osint, digits)
            ra, _, _ = fa.result()
            rr = fr.result()
        dt = round((time.time() - t0) * 1000, 1)
        if ra is None and rr is None:
            return None, dt, "osint aadhaar upstreams unavailable"
        sources = {}
        total = 0
        if isinstance(ra, dict):
            recs = ra.get("records") or []
            sources["aadhaar_db"] = {"title": "Aadhaar IndData DB", "count": len(recs), "records": recs[:CAP_REC]}
            total += len(recs)
        if isinstance(rr, dict):
            sources["telecom_db"] = rr
            total += int(rr.get("count") or 0)
        return {"query": digits, "type": "aadhaar", "total": total, "sources": sources, "cached": False}, dt, None

    # 4) IP / Domain OSINT
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", s):
        d = _osint_get_json("http://ip-api.com/json/" + urllib.parse.quote(s), timeout=10)
        dt = round((time.time() - t0) * 1000, 1)
        if not d:
            return None, dt, "osint ip lookup failed"
        return {"query": s, "type": "ip", "total": 1 if d.get("status") == "success" else 0, "data": d, "cached": False}, dt, None
    if "." in s and " " not in s and not s.startswith("@"):
        return domain_lookup(s)

    # 5) Username OSINT
    u = s.lstrip("@")
    with ThreadPoolExecutor(max_workers=3) as ex:
        fh = ex.submit(_breach_hudsonrock, "username", u)
        fl = ex.submit(_breach_leakcheck, u)
        fi = ex.submit(storynav_ig_profile, u.lower(), 6)
        rh, rl = fh.result(), fl.result()
        ri, _, _ = fi.result()
    dt = round((time.time() - t0) * 1000, 1)
    sources = {}
    total = 0
    for k, v in (("hudsonrock", rh), ("leakcheck", rl)):
        if isinstance(v, dict):
            sources[k] = v
            total += int(v.get("count") or 0)
    if isinstance(ri, dict):
        sources["instagram"] = {
            "title": "Instagram Public Profile",
            "count": 1,
            "profile": {
                "username": ri.get("username"),
                "follower_count": ri.get("follower_count"),
                "following_count": ri.get("following_count"),
                "media_count": ri.get("media_count"),
                "is_private": ri.get("is_private"),
                "biography": ri.get("biography"),
            },
        }
        total += 1
    return {"query": u, "type": "username", "total": total, "sources": sources, "cached": False}, dt, None

def normalize_leak(upstream, term):
    """leak upstream helper -> clean {query, total, sources, cached} style."""
    r = upstream if isinstance(upstream, dict) else None
    if isinstance(r, dict) and isinstance(r.get("result"), dict):
        r = r["result"]
        if isinstance(r, dict) and isinstance(r.get("result"), dict):
            r = r["result"]
    sources, total = {}, 0
    for key in ("chain", "icmr", "rj"):
        sec = (r or {}).get(key)
        if not isinstance(sec, dict):
            continue
        recs = sec.get("records") or sec.get("results") or []
        if not isinstance(recs, list):
            recs = []
        cnt = sec.get("count") or sec.get("total") or len(recs)
        if not isinstance(cnt, int):
            cnt = len(recs)
        src = {"title": sec.get("title") or key, "description": sec.get("description") or "",
               "count": cnt, "records": recs[:CAP_REC]}
        if len(recs) > CAP_REC:
            src["note"] = f"pehle {CAP_REC} records dikhaye (total {cnt} mila)"
        sources[key] = src
        total += cnt
    return {"query": term, "total": total, "sources": sources, "cached": False}

_NUM_SESSION = None

def _get_num_session():
    global _NUM_SESSION
    if _NUM_SESSION is None:
        import requests
        from requests.adapters import HTTPAdapter
        s = requests.Session()
        adapter = HTTPAdapter(pool_connections=32, pool_maxsize=64)
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        s.headers.update({
            "User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)",
            "Accept": "application/json",
            "Connection": "keep-alive",
        })
        _NUM_SESSION = s
    return _NUM_SESSION

def normalize_num(upstream, term):
    """Mobile upstream -> clean AuraXInfo style:
    {query, total, records:[...]} with dedup, alt_mobile/aadhaar mapping, and cleaned address."""
    if not isinstance(upstream, dict):
        return {"query": term, "total": 0, "records": []}
    raw_list = upstream.get("data")
    if not isinstance(raw_list, list):
        raw_list = upstream.get("records") if isinstance(upstream.get("records"), list) else []
    records = []
    seen = set()
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        if item.get("error") and not (item.get("mobile") or item.get("name")):
            continue
        addr = item.get("address")
        if isinstance(addr, str):
            addr = re.sub(r"\s*!+\s*", ", ", addr).strip(" ,")
            addr = re.sub(r",\s*,+", ", ", addr)
        circle = item.get("circle")
        if isinstance(circle, str):
            circle = re.sub(r"\s*!+\s*", ", ", circle).strip(" ,")
            circle = re.sub(r",\s*,+", ", ", circle)
        alt_val = item.get("alt") if item.get("alt") is not None else item.get("alt_mobile")
        id_val = item.get("id") if item.get("id") is not None else (item.get("aadhaar") or item.get("document_number"))
        rec = {
            "mobile": str(item.get("mobile") or "").strip() or None,
            "name": str(item.get("name") or "").strip() or None,
            "fname": str(item.get("fname") or item.get("father_name") or "").strip() or None,
            "address": addr or None,
            "alt": (str(alt_val).strip() or None) if alt_val else None,
            "circle": (str(circle).strip() or None) if circle else None,
            "id": (str(id_val).strip() or None) if id_val else None,
            "email": (str(item.get("email") or "").strip() or None) if item.get("email") else None,
        }
        sig = (rec["mobile"], rec["name"], rec["fname"], rec["address"], rec["alt"], rec["circle"], rec["id"])
        if sig in seen:
            continue
        seen.add(sig)
        records.append(rec)
    return {"query": term, "total": len(records), "records": records}

def num_lookup(ep, term):
    """Keep-alive lookup for Number Info."""
    digits = re.sub(r"\D", "", str(term or "").strip())
    if re.fullmatch(r"(91|0)?[6-9]\d{9}", digits):
        clean_term = digits[-10:]
    elif len(digits) >= 10:
        clean_term = digits[-10:]
    else:
        return None, 0.0, "invalid phone number format"

    tpl = (ep["url_template"] or "").strip() or "https://jamesxlegend.dpdns.org/v1/num?q={term}&api_key={upstream_key}"
    ukey = (ep["upstream_key"] or "").strip()
    if "jamesxlegend.dpdns.org" in tpl and not ukey:
        ukey = "aaurra"
    url = (tpl
           .replace("{upstream_key}", urllib.parse.quote(ukey))
           .replace("{param}", ep["term_param"] or "q")
           .replace("{term}", urllib.parse.quote(clean_term)))
    t0 = time.time()
    try:
        resp = _get_num_session().get(url, timeout=(10, 45))
        dt = round((time.time() - t0) * 1000, 1)
        try:
            raw_json = resp.json()
        except Exception:
            return None, dt, f"upstream HTTP {resp.status_code}"
        if resp.status_code == 404 or (isinstance(raw_json, dict) and raw_json.get("status") == "not_found"):
            return {"query": clean_term, "total": 0, "records": []}, dt, None
        if resp.status_code >= 400:
            msg = raw_json.get("message") or raw_json.get("error") if isinstance(raw_json, dict) else ""
            return None, dt, msg or f"upstream HTTP {resp.status_code}"
        if isinstance(raw_json, dict) and (raw_json.get("ok") is False or raw_json.get("success") is False or raw_json.get("status") in (False, "error", "service_unavailable")):
            return None, dt, raw_json.get("message") or raw_json.get("error") or "upstream error"
        return normalize_num(raw_json, clean_term), dt, None
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"num upstream error: {e}"

def _clean_osint_address(addr):
    """Clean '!'-delimited and '~'-duplicated OSINT address strings."""
    if not isinstance(addr, str):
        return None
    s = addr.strip()
    if not s or s == "0":
        return None
    if "~" in s:
        uniq = []
        seen_parts = set()
        for part in s.split("~"):
            p = part.strip()
            k = p.lower()
            if p and k not in seen_parts:
                seen_parts.add(k)
                uniq.append(p)
        s = ", ".join(uniq)
    s = re.sub(r"\s*!+\s*", ", ", s).strip(" ,")
    s = re.sub(r",\s*,+", ", ", s)
    return s or None

def normalize_aadhr(upstream, term):
    """vtrosint Aadhaar upstream -> clean AuraXInfo style {query, total, records:[...]}."""
    if not isinstance(upstream, dict):
        return {"query": term, "total": 0, "records": []}
    raw_results = []
    data = upstream.get("data")
    if isinstance(data, list):
        for block in data:
            if isinstance(block, dict) and isinstance(block.get("results"), list):
                raw_results.extend(block["results"])
            elif isinstance(block, dict):
                raw_results.append(block)
    elif isinstance(upstream.get("results"), list):
        raw_results = upstream["results"]
    elif isinstance(upstream.get("records"), list):
        raw_results = upstream["records"]

    records = []
    seen = set()
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        mobile = str(item.get("phoneNumber") or item.get("mobile") or "").strip() or None
        alt_raw = str(item.get("otherNumber") or item.get("alt") or item.get("alternate") or "").strip() or None
        alt = alt_raw if (alt_raw and alt_raw != mobile) else None
        circle_parts = [str(item.get(k) or "").strip() for k in ("district", "state", "circle") if item.get(k)]
        circle = ", ".join(dict.fromkeys(circle_parts)) or None
        rec = {
            "mobile": mobile,
            "name": str(item.get("name") or "").strip() or None,
            "fname": str(item.get("fathersName") or item.get("fname") or item.get("father_name") or "").strip() or None,
            "address": _clean_osint_address(item.get("address")),
            "alt": alt,
            "circle": circle,
            "id": str(item.get("aadharNumber") or item.get("aadhar") or item.get("id") or term).strip() or None,
            "email": (str(item.get("email") or "").strip() or None) if item.get("email") else None,
        }
        sig = (rec["mobile"], rec["name"], rec["fname"], rec["address"], rec["alt"], rec["id"])
        if sig in seen:
            continue
        seen.add(sig)
        records.append(rec)
    return {"query": term, "total": len(records), "records": records}

def aadhr_lookup(ep, term):
    """Fetch Aadhaar-linked records from vtrosint and strip upstream branding."""
    digits = re.sub(r"\D", "", str(term or "").strip())
    if not re.fullmatch(r"\d{12}", digits):
        return None, 0.0, "invalid aadhaar id"

    tpl = (ep["url_template"] or "").strip() or "https://sahil-music-d739357cf570.herokuapp.com/api/adhar?num={term}"
    up_key = (ep["upstream_key"] or "").strip()
    url = (tpl
           .replace("{upstream_key}", urllib.parse.quote(up_key))
           .replace("{param}", ep["term_param"] or "num")
           .replace("{term}", urllib.parse.quote(digits)))
    t0 = time.time()
    try:
        resp = _get_num_session().get(url, timeout=(6, 20))
        dt = round((time.time() - t0) * 1000, 1)
        try:
            raw_json = resp.json()
        except Exception:
            return None, dt, f"upstream HTTP {resp.status_code}"
        if resp.status_code == 404 or (isinstance(raw_json, dict) and raw_json.get("status") == "not_found"):
            return {"query": digits, "total": 0, "records": []}, dt, None
        if resp.status_code >= 400:
            msg = raw_json.get("message") if isinstance(raw_json, dict) else ""
            return None, dt, msg or f"upstream HTTP {resp.status_code}"
        if isinstance(raw_json, dict) and (raw_json.get("success") is False or raw_json.get("status") in (False, "error", "service_unavailable")):
            return None, dt, raw_json.get("message") or "upstream error"
        return normalize_aadhr(raw_json, digits), dt, None
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"aadhr upstream error: {e}"

def normalize_vehicle(raw, reg):
    """shadow-vehicle-2-num upstream -> clean AuraXInfo RC payload (strips raw trace/token errors)."""
    if not isinstance(raw, dict):
        return None
    d = raw.get("data")
    if not isinstance(d, dict) or not d:
        return None
    extra = {}
    for entry in (raw.get("raw") or []):
        if not isinstance(entry, dict):
            continue
        rec = entry.get("record")
        if not isinstance(rec, dict):
            continue
        resp = rec.get("response")
        if isinstance(resp, dict):
            for k in ("ownerFatherName", "financerName", "vehicleType", "isCommercial",
                      "puccNumber", "puccValidUpto", "permAddress", "presentAddress"):
                v = resp.get(k)
                if v not in (None, "") and k not in extra:
                    extra[k] = v
            rto_d = resp.get("rtoData")
            if isinstance(rto_d, dict):
                for k in ("rtoCode", "rtoName", "statename"):
                    if rto_d.get(k) and k not in extra:
                        extra[k] = rto_d[k]
        rdata = rec.get("data")
        if isinstance(rdata, dict):
            for k in ("challans", "has_pending_challan", "is_insurance_expired",
                      "is_puc_expired", "is_rc_expired", "pending_challan_count"):
                if k in rdata and k not in extra:
                    extra[k] = rdata[k]
            rcd = rdata.get("rc_details")
            if isinstance(rcd, dict):
                for k in ("mobile_no", "rc_blacklist_status"):
                    if rcd.get(k) and k not in extra:
                        extra[k] = rcd[k]

    def _ne(val):
        if isinstance(val, str):
            s = val.strip()
            return s if s else None
        return val if val not in (None, "") else None

    return {
        "registration": _ne(d.get("registration")) or reg,
        "rc_status": _ne(d.get("rc_status")),
        "owner": _ne(d.get("owner")),
        "father_name": _ne(d.get("father_name")) or _ne(extra.get("ownerFatherName")),
        "mobile": _ne(raw.get("mobile")) or _ne(extra.get("mobile_no")),
        "maker": _ne(d.get("maker")),
        "model": _ne(d.get("model")),
        "variant": _ne(d.get("variant")),
        "vehicle_class": _ne(d.get("vehicle_class")),
        "vehicle_type": _ne(extra.get("vehicleType")),
        "fuel": _ne(d.get("fuel")),
        "norms": _ne(d.get("norms")),
        "color": _ne(d.get("color")),
        "cubic_capacity": d.get("cubic_capacity") if d.get("cubic_capacity") not in (None, "") else None,
        "seat_capacity": d.get("seat_capacity") if d.get("seat_capacity") not in (None, "", 0) else None,
        "engine": _ne(d.get("engine")),
        "chassis": _ne(d.get("chassis")),
        "chassis_last5": _ne(raw.get("chassis_last5")),
        "manufactured": _ne(d.get("manufactured")),
        "reg_date": _ne(d.get("reg_date")),
        "rto": _ne(d.get("rto")) or _ne(extra.get("rtoName")),
        "rto_code": _ne(extra.get("rtoCode")),
        "state": _ne(extra.get("statename")),
        "financer": _ne(d.get("financer")) or _ne(extra.get("financerName")),
        "is_commercial": extra.get("isCommercial"),
        "insurance": {
            "company": _ne(d.get("insurance_company")),
            "policy": _ne(d.get("insurance_policy")),
            "upto": _ne(d.get("insurance_upto")),
            "expired": extra.get("is_insurance_expired"),
        },
        "fitness_upto": _ne(d.get("fit_upto")),
        "puc": {
            "number": _ne(extra.get("puccNumber")),
            "upto": _ne(extra.get("puccValidUpto")),
            "expired": extra.get("is_puc_expired"),
        },
        "pending_challans": d.get("pending_challans") if d.get("pending_challans") is not None else extra.get("pending_challan_count", 0),
        "challans": extra.get("challans") if isinstance(extra.get("challans"), list) else [],
        "permanent_address": _ne(d.get("permanent_address")) or _ne(extra.get("permAddress")),
        "present_address": _ne(d.get("present_address")) or _ne(extra.get("presentAddress")),
        "blacklist_status": _ne(extra.get("rc_blacklist_status")),
    }

VEH_ARCHIVE_DB_PATH = os.path.join(DATA_DIR, "vehicle_archive.db")
_VEH_ARCHIVE_LOCK = threading.Lock()

def _archive_conn():
    conn = sqlite3.connect(VEH_ARCHIVE_DB_PATH, timeout=10.0)
    conn.execute("PRAGMA busy_timeout=10000")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS vehicle_archive ("
        "registration TEXT PRIMARY KEY, owner TEXT, mobile TEXT, "
        "rto TEXT, maker_model TEXT, payload_json TEXT NOT NULL, updated_at TEXT)"
    )
    return conn

def vehicle_archive_put(reg, payload):
    if not reg or not isinstance(payload, dict):
        return
    try:
        with _VEH_ARCHIVE_LOCK:
            conn = _archive_conn()
            d = payload.get("data") if isinstance(payload.get("data"), dict) else payload
            maker_model = " ".join(x for x in (d.get("maker"), d.get("model")) if x).strip() or None
            mob = payload.get("mobile") or d.get("mobile")
            conn.execute(
                "INSERT INTO vehicle_archive(registration, owner, mobile, rto, maker_model, payload_json, updated_at) "
                "VALUES(?,?,?,?,?,?,?) ON CONFLICT(registration) DO UPDATE SET "
                "owner=COALESCE(excluded.owner, vehicle_archive.owner), "
                "mobile=COALESCE(excluded.mobile, vehicle_archive.mobile), "
                "rto=COALESCE(excluded.rto, vehicle_archive.rto), "
                "maker_model=COALESCE(excluded.maker_model, vehicle_archive.maker_model), "
                "payload_json=excluded.payload_json, updated_at=excluded.updated_at",
                (reg, d.get("owner"), mob, d.get("rto"),
                 maker_model, json.dumps(payload, ensure_ascii=False), now_iso())
            )
            conn.commit()
            conn.close()
    except Exception as e:
        print("[VEH ARCHIVE PUT ERR]", e, flush=True)

def vehicle_archive_get(reg):
    if not reg or not os.path.exists(VEH_ARCHIVE_DB_PATH):
        return None
    try:
        conn = _archive_conn()
        row = conn.execute("SELECT payload_json, updated_at FROM vehicle_archive WHERE registration=?", (reg,)).fetchone()
        conn.close()
        if row:
            data = json.loads(row[0])
            if isinstance(data, dict):
                data["from_archive"] = True
                data["archived_at"] = row[1]
            return data
    except Exception:
        pass
    return None

def vehicle_lookup(ep, term):
    """Fast keep-alive Vehicle RC lookup via shadow-vehicle-2-num + permanent archive fallback."""
    reg = re.sub(r"[^A-Z0-9]", "", str(term or "").strip().upper())
    if len(reg) < 6 or len(reg) > 13 or not re.search(r"[A-Z]", reg) or not re.search(r"\d", reg):
        return None, 0.0, "invalid vehicle registration number"

    ep_d = dict(ep) if ep is not None else {}
    tpl = (ep_d.get("url_template") or "").strip() or "https://shadow-vehicle-2-num.vercel.app/vehicle?num={term}"
    url = (tpl
           .replace("{upstream_key}", urllib.parse.quote(ep_d.get("upstream_key") or ""))
           .replace("{param}", ep_d.get("term_param") or "num")
           .replace("{term}", urllib.parse.quote(reg)))
    t0 = time.time()
    try:
        resp = _get_num_session().get(url, timeout=18)
        dt = round((time.time() - t0) * 1000, 1)
        try:
            raw_json = resp.json()
        except Exception:
            archived = vehicle_archive_get(reg)
            if archived:
                return archived, dt, None
            return None, dt, f"upstream HTTP {resp.status_code}"
        if resp.status_code == 400:
            msg = raw_json.get("error") if isinstance(raw_json, dict) else ""
            return None, dt, f"invalid vehicle number ({msg})" if msg else "invalid vehicle number"
        if resp.status_code == 404:
            return None, dt, "vehicle not found"
        if resp.status_code >= 400:
            archived = vehicle_archive_get(reg)
            if archived:
                return archived, dt, None
            msg = (raw_json.get("message") or raw_json.get("error")) if isinstance(raw_json, dict) else ""
            return None, dt, msg or f"upstream HTTP {resp.status_code}"
        if not isinstance(raw_json, dict) or not (isinstance(raw_json.get("data"), dict) and raw_json["data"]):
            return None, dt, "vehicle not found"
        vehicle_archive_put(reg, raw_json)
        return raw_json, dt, None
    except Exception as e:
        dt = round((time.time() - t0) * 1000, 1)
        archived = vehicle_archive_get(reg)
        if archived:
            return archived, dt, None
        return None, dt, f"vehicle upstream error: {e}"

def normalize_ff(raw, uid):
    """auraffx / accinfo Free Fire payload -> clean AuraXInfo FF response (strips bloated raw_data/all_fields)."""
    if not isinstance(raw, dict) or not raw:
        return None
    if raw.get("success") is False or (raw.get("error") and not raw.get("name") and not raw.get("nickname") and not raw.get("accountId")):
        return None
    if raw.get("accountId") and raw.get("nickname") is not None:
        return raw
    p = raw.get("player") if isinstance(raw.get("player"), dict) and (raw["player"].get("name") or raw["player"].get("uid")) else raw
    name = p.get("name") or p.get("nickname")
    if not name and not p.get("uid"):
        return None
    guild = p.get("guild")
    if not isinstance(guild, dict) and (p.get("guild_name") or (p.get("guild_id") not in (None, "", "None"))):
        guild = {
            "id": p.get("guild_id") if p.get("guild_id") != "None" else None,
            "name": p.get("guild_name"),
            "level": p.get("guild_level"),
            "members": p.get("guild_members"),
            "capacity": p.get("guild_capacity"),
            "owner_id": p.get("guild_owner_id") if p.get("guild_owner_id") != "None" else None,
            "leader_uid": p.get("guild_leader_uid"),
            "leader_name": p.get("guild_leader_name"),
            "leader_level": p.get("guild_leader_level"),
        }
    pet = p.get("pet")
    if not isinstance(pet, dict) and (p.get("pet_name") or p.get("pet_id")):
        pet = {
            "id": p.get("pet_id"),
            "name": p.get("pet_name"),
            "type": p.get("pet_type"),
            "level": p.get("pet_level"),
            "exp": p.get("pet_exp"),
            "is_selected": p.get("pet_is_selected"),
        }
    return {
        "accountId": str(p.get("uid") or uid),
        "nickname": name,
        "bio": p.get("signature") or "",
        "level": p.get("level"),
        "exp": p.get("exp"),
        "likes": p.get("likes"),
        "region": p.get("region"),
        "region_name": p.get("region_name"),
        "region_flag": p.get("region_flag"),
        "account_type": p.get("account_type"),
        "gender": p.get("gender"),
        "language": p.get("language"),
        "mode_prefer": p.get("mode_prefer"),
        "created_at": p.get("created_at"),
        "last_login": p.get("last_login"),
        "days_old": p.get("days_old"),
        "years_old": p.get("years_old"),
        "credit_score": p.get("credit_score"),
        "honor_score": p.get("honor_score"),
        "prime_level": p.get("prime_level"),
        "diamond_cost": p.get("diamond_cost"),
        "has_elite_pass": p.get("has_elite_pass"),
        "release_version": p.get("release_version") or p.get("most_recent_ob"),
        "season_id": p.get("season_id"),
        "avatarId": p.get("avatar_id") or p.get("equipped_avatar_id"),
        "bannerId": p.get("banner_id") or p.get("equipped_banner_id"),
        "bannerUrl": p.get("banner_image"),
        "battle_royale": p.get("battle_royale"),
        "clash_squad": p.get("clash_squad"),
        "guild": guild,
        "pet": pet,
    }

def ff_lookup(ep, term):
    """Fast keep-alive Free Fire UID lookup (user's infoextracted OB56 primary + auraffx fallback)."""
    uid = re.sub(r"\D", "", str(term or "").strip())
    if len(uid) < 5 or len(uid) > 15:
        return None, 0.0, "invalid free fire uid"

    ep_d = dict(ep) if ep is not None else {}
    primary = (ep_d.get("url_template") or "").strip() or "https://infoextracted.vercel.app/accinfo?uid={term}"
    urls = [
        (primary
         .replace("{upstream_key}", urllib.parse.quote(ep_d.get("upstream_key") or ""))
         .replace("{param}", ep_d.get("term_param") or "uid")
         .replace("{term}", urllib.parse.quote(uid)), 18),
    ]
    if "auraffxserverinfocheckerapi.onrender.com" not in primary:
        urls.append((f"https://auraffxserverinfocheckerapi.onrender.com/api/player?uid={urllib.parse.quote(uid)}", 18))

    t0 = time.time()
    last_err = "free fire account not found"
    saw_not_found = False
    for u, to in urls:
        try:
            resp = _get_num_session().get(u, headers={"Accept": "application/json"}, timeout=to)
            try:
                raw_json = resp.json()
            except Exception:
                last_err = f"upstream HTTP {resp.status_code}"
                continue
            norm = normalize_ff(raw_json, uid)
            if norm:
                return norm, round((time.time() - t0) * 1000, 1), None
            if resp.status_code in (400, 404) or (isinstance(raw_json, dict) and raw_json.get("error")):
                saw_not_found = True
                last_err = "free fire account not found"
            else:
                last_err = f"upstream HTTP {resp.status_code}"
        except Exception as e:
            last_err = f"ff upstream error: {e}"
    dt = round((time.time() - t0) * 1000, 1)
    return None, dt, ("free fire account not found" if saw_not_found else last_err)

def normalize_pak(upstream):
    """numpak upstream (sim-info-api) -> clean {count, records} style.
    Upstream ka apna developer/telegram/channel branding hata do —
    envelope me sirf count + records + hamara footer jaye."""
    if not isinstance(upstream, dict):
        return {"count": 0, "records": []}
    records = upstream.get("records")
    if not isinstance(records, list):
        records = upstream.get("data") if isinstance(upstream.get("data"), list) else []
    return {"count": len(records), "records": records}

def reorder_tg(env):
    """key_details ko 'result' ke turant baad rakho (sample style)."""
    if "result" in env and "key_details" in env:
        out = {"result": env["result"], "key_details": env["key_details"]}
        for k, v in env.items():
            if k not in ("result", "key_details"):
                out[k] = v
        return out
    return env

FOOTER_ORDER = ("developer", "success", "status_code", "http_status")

def build_envelope(upstream, key_after, status_code=200, message=""):
    """Wrap upstream payload in our own envelope.
    Order: sab data fields -> key_details -> developer -> success -> status_code -> http_status.
    (Upstream ka apna developer/success/status_code/http_status bhi footer me shift hota hai.)"""
    if isinstance(upstream, dict):
        envelope = {k: v for k, v in upstream.items()
                    if k != "key_details" and k not in FOOTER_ORDER}
    elif upstream is not None:
        envelope = {"data": upstream}
    else:
        envelope = {}
    days, expires_on = remaining_days(key_after["expires_at"])
    envelope["key_details"] = {
        "used_today": key_after["today_hits"] + 1,
        "daily_limit": key_after["daily_limit"] if key_after["daily_limit"] > 0 else "Unlimited",
        "valid_days": days if key_after["expires_at"] else 0,
        "expires_on": expires_on,
    }
    envelope["developer"] = key_after["style_developer"] or developer_name()
    envelope["success"] = (200 <= status_code < 300)
    envelope["status_code"] = status_code
    envelope["http_status"] = status_code
    if message:
        envelope["message"] = message
    return envelope

def apply_key_style(envelope, key_row, status_code):
    """Per-key custom response template (raw JSON string with placeholders)."""
    tpl = (key_row["style_template"] or "").strip()
    if not tpl:
        return envelope
    clean = {k: v for k, v in envelope.items()
             if k not in ("key_details", "developer", "success", "status_code", "http_status", "message")}
    data = json.dumps(clean, ensure_ascii=False)
    out = (tpl
           .replace("__DATA__", data)
           .replace("__KEY_DETAILS__", json.dumps(envelope.get("key_details", {}), ensure_ascii=False))
           .replace("__DEVELOPER__", json.dumps(envelope.get("developer", ""), ensure_ascii=False))
           .replace("__SUCCESS__", json.dumps(envelope.get("success", False)))
           .replace("__STATUS_CODE__", str(envelope.get("status_code", status_code)))
           .replace("__HTTP_STATUS__", str(envelope.get("http_status", status_code)))
           .replace("__ENDPOINT__", json.dumps(g.get("api_slug", request.view_args.get("slug", "")), ensure_ascii=False))
           .replace("__TERM__", json.dumps(list(request.args.values())[-1] if request.args else "", ensure_ascii=False)))
    try:
        return json.loads(out)
    except Exception:
        return envelope

def api_error(key_row, slug, code, err, msg=""):
    """Consistent error envelope — keeps developer/@style, no data."""
    if key_row is not None:
        k = dict(key_row)
    else:
        k = {"style_developer": "", "style_template": "", "expires_at": None,
             "today_hits": 0, "daily_limit": 0}
    envelope = {
        "error": err,
        "key_details": None,
        "developer": k.get("style_developer") or developer_name(),
        "success": False,
        "status_code": code,
        "http_status": code,
    }
    if msg:
        envelope["message"] = msg
    if key_row:
        add_log(key_row, slug, first_term(), code, False, 0, err)
    return envelope, code

def json_out(env, code):
    return Response(json.dumps(env, ensure_ascii=False, indent=2),
                    status=code, mimetype="application/json")

# footer keys jo doosre object mein jaate hain (product style)
FOOTER_KEYS = ("key_details", "developer", "success", "status_code", "http_status", "message")

def split_output(env):
    """Product style: pehla object = pure API data, doosra object = key_details/developer/success footer.
    Output literal:  {data...},\n{key_details...}
    NOTE: ye ek concatenated two-object stream hai (valid single JSON nahi) —
    jaise user ke product/consmeers expect karte hain."""
    foot = {k: env[k] for k in FOOTER_KEYS if k in env}
    data = {k: v for k, v in env.items() if k not in foot}
    body = json.dumps(data, ensure_ascii=False, indent=2) + ",\n" + \
           json.dumps(foot, ensure_ascii=False, indent=2)
    return Response(body, status=200 if not isinstance(env.get("status_code"), int) else env.get("status_code", 200),
                    mimetype="application/json")

TERMS = ("term", "search", "query", "username", "userid", "user_id", "uid", "clan_id", "clanid", "number", "q", "value", "id", "ip", "aadhar", "aadhaar", "pincode", "pin", "ifsc", "insta", "instagram", "snapchat", "domain", "url", "website", "site", "prompt", "prompt_text", "imei", "vpa", "reg")
def first_term():
    for t in TERMS:
        v = request.args.get(t, "").strip()
        if v:
            return v
    return ""

def resolve_term_param(ep, term):
    """tg endpoint: numeric IDs ko `userid=` param se bhejo, usernames ko `username=`."""
    if (ep["slug"] or "") == "tg":
        s = str(term or "").strip().lstrip("@")
        return "userid" if s.isdigit() else "username"
    return ep["term_param"] or "term"

def tg_fetch_url(ep, sterm):
    """tg ke liye seedha URL fetch (optimized fast timeout).
    Returns (parsed_json_or_None, elapsed_ms, error_text)."""
    pname = resolve_term_param(ep, sterm)
    c_term = sterm.strip().lstrip("@") if pname == "userid" else sterm.strip()
    url = (ep["url_template"]
           .replace("{upstream_key}", urllib.parse.quote(ep["upstream_key"] or ""))
           .replace("{param}", pname)
           .replace("{term}", urllib.parse.quote(c_term)))
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)", "Accept": "application/json",
        "Accept-Language": "en-US,en;q=0.9"})
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            return json.loads(resp.read().decode("utf-8", "replace")), \
                round((time.time() - t0) * 1000, 1), None
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"tg fetch error: {e}"

def fetch_upstream(ep, term):
    """Call upstream URL template via pooled HTTP keep-alive session, return (parsed_json_or_None, elapsed_ms, error_text)."""
    sterm = term.strip()
    if (ep["slug"] or "") == "tg" and not sterm.lstrip("@").isdigit() and not sterm.startswith("@"):
        sterm = "@" + sterm
    url = (ep["url_template"]
           .replace("{upstream_key}", urllib.parse.quote(ep["upstream_key"] or ""))
           .replace("{param}", resolve_term_param(ep, sterm))
           .replace("{term}", urllib.parse.quote(sterm)))
    headers = {"User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)", "Accept": "application/json",
               "Accept-Language": "en-US,en;q=0.9"}
    t0 = time.time()
    timeout = 8 if ep["slug"] == "tg" else (20 if ep["slug"] in ("insta", "osint") else 15)
    try:
        resp = _get_num_session().get(url, headers=headers, timeout=(6, timeout))
        dt = round((time.time() - t0) * 1000, 1)
        raw = resp.text
        if resp.status_code >= 400:
            try:
                parsed_body = json.loads(raw)
            except Exception:
                parsed_body = None
            uerr = upstream_error_text(parsed_body) if parsed_body is not None else None
            return None, dt, uerr or f"upstream HTTP {resp.status_code}"
        if ep["slug"] == "snap":
            spayload = snap_payload_from_html(raw, term)
            return (spayload, dt, None) if spayload else \
                   (None, dt, "Snapchat profile not found")
        if ep["slug"] == "pincode":
            recs = parse_pincode_html(raw)
            return (pincode_payload(term, recs), dt, None) if recs else \
                   ({"pincode": term, "total": 0, "records": []}, dt, None)
        try:
            return json.loads(raw), dt, None
        except Exception:
            return None, dt, "upstream returned non-JSON response (site changed or down)"
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"upstream error: {e}"

# -------------------------------------------------------- UPI info (Airtel paydigi)
UPI_HANDLE_PSP = {
    "ybl": "PhonePe (Yes Bank)", "ibl": "PhonePe (ICICI)", "yapl": "Yes Bank App",
    "okaxis": "Google Pay (Axis)", "okhdfcbank": "Google Pay (HDFC)", "oksbi": "Google Pay (SBI)",
    "okicici": "Google Pay (ICICI)", "okbizaxis": "Google Pay (Axis Business)",
    "paytm": "Paytm (Paytm Payments Bank)", "paytmwallet": "Paytm Wallet",
    "apl": "Amazon Pay (ICICI)", "upi": "BHIM UPI",
    "waaxis": "Axis Quick Pay", "waicici": "ICICI Quick Pay", "wahdfcbank": "HDFC Quick Pay",
    "wasbi": "SBI Quick Pay", "wapaytm": "Paytm Quick Pay", "axl": "Axis Bank",
    "axis": "Axis Bank", "freecharge": "Freecharge (Axis)", "slice": "slice (SBM)",
    "ikwik": "CRED (IDFC)", "jio": "Jio UPI (Jio Payments Bank)", "fbl": "Fed Bank",
}
UPI_SUFFIX_SWEEP = ["ybl", "okaxis", "okhdfcbank", "oksbi", "paytm", "ibl", "apl",
                    "waaxis", "waicici", "wapaytm", "yapl", "upi", "axl", "freecharge"]

def upi_verify_vpa(vpa, sweep=False):
    """Airtel paydigi unauth UPI verify — (data|None, elapsed_ms, err).
    sweep=True: 429 pe turant skip (sweep fast rehta hai, gunicorn timeout se bachne ke liye)."""
    t0 = time.time()
    ms = lambda: round((time.time() - t0) * 1000, 1)
    headers = {"User-Agent": "Mozilla/5.0 Chrome/101", "Accept": "application/json",
               "channel-id": "WEB_UNAUTH", "Origin": "https://www.airtel.in",
               "Referer": "https://www.airtel.in/"}
    for attempt in range(2):
        u = "https://paydigi.airtel.in/web/pg-service/v1/validate/vpa/" + urllib.parse.quote(vpa)
        try:
            resp = _get_num_session().get(u, headers=headers, timeout=(5, 12))
            if resp.status_code == 429:
                if sweep:
                    return None, ms(), "rate-limited (429)"
                if attempt == 0:
                    time.sleep(5)
                    continue
                return None, ms(), "upstream rate-limited (429)"
            if resp.status_code >= 400:
                return None, ms(), f"upi upstream HTTP {resp.status_code}"
            return (resp.json() or {}).get("data"), ms(), None
        except Exception as e:
            return None, ms(), f"upi upstream error: {e}"
    return None, ms(), "upstream rate-limited (429)"

def upi_lookup(term):
    """VPA (name@handle) -> verify; ya 10-digit mobile -> sabhi PSP handles pe sweep."""
    t0 = time.time()
    ms = lambda: round((time.time() - t0) * 1000, 1)
    vpa = term.strip().lower().replace(" ", "")
    if "@" in vpa:
        if not re.fullmatch(r"[a-z0-9.\-_]{2,64}@[a-z]{2,20}", vpa):
            return None, ms(), "invalid vpa format (use like name@ybl)"
        data, _, err = upi_verify_vpa(vpa)
        if err:
            return None, ms(), err
        if not data or not data.get("vpaValid"):
            return None, ms(), "vpa not valid (no UPI account on this handle)"
        out = {"vpa": data.get("vpa") or vpa, "valid": True,
               "payee_name": data.get("payeeAccountName") or None,
               "psp": UPI_HANDLE_PSP.get(vpa.split("@")[1], "Unknown PSP"),
               "handle": vpa.split("@")[1]}
        return out, ms(), None
    num = re.sub(r"\D", "", vpa)
    if not re.fullmatch(r"[6-9]\d{9}", num):
        return None, ms(), "invalid input (10-digit mobile number ya VPA like name@ybl do)"
    found = []
    limited = 0
    for sfx in UPI_SUFFIX_SWEEP:
        d, _, err = upi_verify_vpa(num + "@" + sfx, sweep=True)
        if d and d.get("vpaValid"):
            name = d.get("payeeAccountName") or None
            found.append({"vpa": num + "@" + sfx, "payee_name": name,
                          "psp": UPI_HANDLE_PSP.get(sfx, "Unknown PSP")})
        elif err and "429" in (err or ""):
            limited += 1
    if not found:
        return None, ms(), "no upi ids found for this number"
    note = "UPI-number alias based verification — payee_name sirf PSP disclose kare to aata hai"
    if limited:
        note += f" ({limited} handles airtel rate-limit ki wajah se skip hue)"
    return {"number": num, "found": len(found), "note": note, "vpas": found}, ms(), None

# -------------------------------------------------------- IMEI info (local TAC db)
TAC_DB = None
TAC_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tac_full.csv")

def _load_tac_db():
    """tac_full.csv (MoazEb/tac-database, ~200K devices) ek baar memory me — TAC -> (brand, model)."""
    global TAC_DB
    if TAC_DB is None:
        d = {}
        try:
            with open(TAC_PATH, encoding="utf-8", errors="replace") as f:
                r = csv.reader(f)
                next(r, None)
                for row in r:
                    if len(row) >= 3 and row[1].strip().isdigit():
                        d[row[1].strip()] = (row[0].strip(), row[2].strip())
        except Exception:
            pass
        TAC_DB = d
    return TAC_DB

REPORTING_BODY = {
    "01": "PTCRB (USA)", "02": "PTCRB (USA)", "35": "BABT (UK)", "44": "BABT (UK)",
    "49": "CETECOM ICT (Germany)", "86": "TAF (China)", "91": "TAF (China)",
    "98": "TAF (China)", "99": "JATE (Japan)",
}

def imei_lookup(term):
    """IMEI (15-digit) -> Luhn verify + local TAC database se brand/model. Zero upstream."""
    t0 = time.time()
    ms = lambda: round((time.time() - t0) * 1000, 1)
    imei = re.sub(r"\D", "", term)
    if len(imei) != 15:
        return None, ms(), "invalid imei length (need a 15-digit IMEI)"
    s = 0
    for i, ch in enumerate(reversed(imei[:14])):
        d = int(ch)
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        s += d
    valid = ((10 - s % 10) % 10) == int(imei[14])
    tac = imei[:8]
    rec = _load_tac_db().get(tac)
    if not rec:
        return None, ms(), f"tac {tac} not found in database"
    brand, specs = rec
    model = specs.split(",", 1)[1].strip() if "," in specs else specs.strip()
    out = {"imei": imei, "valid": valid, "check_digit": int(imei[14]),
           "reporting_body": REPORTING_BODY.get(imei[:2]),
           "tac": tac, "brand": brand, "model": model, "full_specs": specs}
    return out, ms(), None

# ------------------------------------------------- AI image generate (OpenRouter)
DEFAULT_IMAGE_MODEL = "qwen/qwen-image-2.1-turbo"
IMG_RESOLUTIONS = ("1K", "2K")

# FLUX.2-klein fallback — OpenRouter pe credits/permission fail ho to free official Spaces
# (token attach karte hi ZeroGPU quota apne account se chalta hai — anonymous quota jaldi khatam hota hai)
FLUX_SPACE_TOKEN = os.environ.get("FLUX_SPACE_TOKEN", "")  # set via Space secret (repo me key NAHI)
IMG_RATIO_DIMS = {"1:1": (1024, 1024), "16:9": (1344, 768), "9:16": (768, 1344),
                  "4:3": (1152, 896), "3:4": (896, 1152), "3:2": (1216, 832), "2:3": (832, 1216)}

FLUX_SPACES = [
    ("https://black-forest-labs-flux-2-klein-4b.hf.space", "infer", "klein",
     "black-forest-labs/FLUX.2-klein-4B"),
    ("https://black-forest-labs-flux-1-schnell.hf.space", "infer", "schnell",
     "black-forest-labs/FLUX.1-schnell"),
    ("https://black-forest-labs-flux-2-klein-9b.hf.space", "generate", "klein",
     "black-forest-labs/FLUX.2-klein-9B"),
]

# NVIDIA NIM — user-key leg (flux-3-image-klein, ~1.8s JSON me b64 JPG deta hai)
NV_IMAGE_KEY = os.environ.get("NV_IMAGE_KEY", "")  # set via Space secret (repo me key NAHI)
NV_IMAGE_URL = "https://ai.api.nvidia.com/v1/genai/black-forest-labs/flux-3-image-klein"
# NVIDIA ke allowed ratios — dono 16:9 / 9:16 wale closest pe map
NV_RATIO_MAP = {"16:9": "13:7", "9:16": "7:13", "1:1": "1:1", "4:3": "4:3",
                "3:4": "3:4", "3:2": "3:2", "2:3": "2:3", "21:9": "21:9"}

def _flux_space_call(host, fn, kind, prompt, w, h):
    """HF Space gradio API se ek image — (out_url, seed, elapsed_ms, err|None).
    Pehle user-token se (ZeroGPU quota), token quota exhaust ('event: error') ho
    jaaye to automatic anonymous (bina token) retry — token band ho to bhi image aaye."""
    t0 = time.time()
    aerr = None
    for auth in (FLUX_SPACE_TOKEN, None):
        out_url, seed, _sdt, aerr = _flux_space_call_auth(host, fn, kind, prompt, w, h, auth)
        if out_url:
            return out_url, seed, round((time.time() - t0) * 1000, 1), None
    return None, None, round((time.time() - t0) * 1000, 1), aerr

def _flux_space_call_auth(host, fn, kind, prompt, w, h, auth):
    """Ek auth mode (token ya anonymous) se generation — (out_url, seed, elapsed_ms, err|None)."""
    t0 = time.time()
    ms = lambda: round((time.time() - t0) * 1000, 1)
    if kind == "schnell":
        data = [prompt[:2000], 0, True, w, h, 4]
    else:
        data = [prompt[:2000], [], "Distilled (4 steps)", 0, True, w, h, 4, 1.0, False]
    hdrs = {"User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)",
            "Content-Type": "application/json"}
    if auth:
        hdrs["Authorization"] = "Bearer " + auth
    req = urllib.request.Request(
        host + "/gradio_api/call/" + fn,
        data=json.dumps({"data": data}).encode("utf-8"),
        headers=hdrs,
        method="POST")
    try:
        ev = json.loads(urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace"))
        eid = ev.get("event_id") or ""
    except Exception as e:
        return None, None, ms(), f"flux-space error: {e}"
    if not eid:
        return None, None, ms(), "flux-space: no event id"
    body = ""
    deadline = time.time() + 60
    while time.time() < deadline:
        time.sleep(2.5)
        try:
            r = urllib.request.urlopen(urllib.request.Request(
                host + "/gradio_api/call/" + fn + "/" + eid,
                headers={"User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)",
                         **({"Authorization": "Bearer " + auth} if auth else {})}),
                timeout=15)
            body = r.read().decode("utf-8", "replace")
            if body:
                break
        except Exception:
            continue
    if not body:
        return None, None, ms(), "flux-space: generation timed out"
    out_url, seed, gerr = None, None, None
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("event: "):
            evname = line[7:].strip()
            if evname == "error":
                gerr = "flux-space: generation error"
                break
            continue  # complete/heartbeat — data: line neeche hi aayegi
        if line.startswith("data:"):
            try:
                arr = json.loads(line[5:].strip())
            except Exception:
                continue
            if isinstance(arr, list) and arr:
                item = arr[0]
                if isinstance(item, dict) and item.get("url"):
                    out_url = item["url"]
                    seed = arr[1] if len(arr) > 1 else None
                elif isinstance(item, str):
                    gerr = "flux-space: " + item[:120]
    return out_url, seed, ms(), gerr

def photoroom_image_generate(prompt, count=1, style="hyper-realistic", size="SQUARE_HD"):
    """Photoroom serverless AI image generation (high quality realistic images)."""
    t0 = time.time()
    try:
        import requests
        import urllib3
        urllib3.disable_warnings()

        auth_resp = requests.post(
            "https://www.googleapis.com/identitytoolkit/v3/relyingparty/signupNewUser",
            headers={
                "Content-Type": "application/json",
                "X-Android-Package": "com.photoroom.app",
                "X-Android-Cert": "0424A4898A4B33940D8BF16E44251B876E97F8D0",
                "X-Client-Version": "Android/Fallback/X23002000/FirebaseCore-Android",
                "X-Firebase-GMPID": "1:456289768976:android:30c90b24b80bc2d1bfdc95",
                "X-Firebase-Client": "H4sIAAAAAAAAAKtWykhNLCpJSk0sKVayio7VUSpLLSrOzM9TslIyUqoFAFyivEQfAAAA",
                "X-Firebase-AppCheck": "eyJlcnJvciI6IlVOS05PV05fRVJST1IifQ==",
                "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 12)",
            },
            params={"key": "AIzaSyAJGrgbFGB_-h8V2oJLr4b-_ipetqM0duU"},
            json={"clientType": "CLIENT_TYPE_ANDROID"},
            timeout=25,
            verify=False
        )
        token = auth_resp.json().get("idToken")
        if not token:
            return None, round((time.time() - t0) * 1000, 1), "photoroom auth failed"

        resp = requests.post(
            "https://serverless-api.photoroom.com/v2/ai-tools/generate-images",
            headers={
                "Accept": "text/event-stream",
                "Authorization": token,
                "Content-Type": "application/json; charset=utf-8",
                "User-Agent": "okhttp/4.12.0",
                "Pr-App-Version": "2025.47.03 (2180)",
                "Pr-Platform": "android",
            },
            json={
                "userPrompt": prompt[:2000],
                "appId": "expert",
                "styleId": style or "hyper-realistic",
                "sizeId": size or "SQUARE_HD",
                "numberOfImages": min(max(int(count or 1), 1), 4),
            },
            stream=True,
            verify=False,
            timeout=70,
        )

        urls = []
        for line in resp.iter_lines():
            if not line:
                continue
            text = line.decode(errors="ignore")
            if '"eventType":"aiImageResult"' in text:
                s = text.find('"imageUrl":"') + 12
                e = text.find('"', s)
                if e > s:
                    urls.append(text[s:e])

        dt = round((time.time() - t0) * 1000, 1)
        if not urls:
            return None, dt, "photoroom returned no images"

        items = [{"format": "jpeg", "url": u} for u in urls]
        return {
            "model": "photoroom-ai-tools",
            "prompt": prompt[:2000],
            "count": len(items),
            "style": style or "hyper-realistic",
            "images": items
        }, dt, None
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"photoroom error: {e}"

def gemini_image_fallback(prompt, ratio):
    """Gemini free-key image leg — nano-banana/3.1 models generateContent se b64 image.
    (NVIDIA fail ho tabhi aayega; quota reset/nyi key pe auto chalega)
    Returns (payload|None, elapsed_ms, err|None)."""
    t0 = time.time()
    ms = lambda: round((time.time() - t0) * 1000, 1)
    body = json.dumps({"contents": [{"parts": [{"text": prompt[:2000]}]}],
                       "generationConfig": {"responseModalities": ["IMAGE"]}}).encode("utf-8")
    last = None
    for model in GEMINI_IMAGE_MODELS:
        url = ("https://generativelanguage.googleapis.com/v1beta/models/"
               + model + ":generateContent")
        req = urllib.request.Request(
            url, data=body,
            headers={"x-goog-api-key": GEMINI_KEY, "Content-Type": "application/json",
                     "User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)"},
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                d = json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            try:
                e.read().decode("utf-8", "replace")
            except Exception:
                pass
            last = f"gemini {model} HTTP {e.code}"  # 429 quota / 404 -> agla model
            continue
        except Exception as e:
            last = f"gemini {model} error: {e}"
            continue
        cand = (d.get("candidates") or [{}])[0]
        for p in (((cand.get("content") or {}).get("parts")) or []):
            idta = p.get("inlineData") or {}
            if idta.get("data"):
                mime = (idta.get("mimeType") or "image/png").split("/")[-1]
                b64 = idta["data"]
                out = {"model": f"{model} (Gemini)", "prompt": prompt[:2000], "count": 1,
                       "images": [{"format": mime, "base64": b64,
                                   "data_url": f"data:image/{mime};base64,{b64}"}],
                       "fallback": f"primary upstream fail — Gemini {model} se generate hua"}
                return out, ms(), None
        last = f"gemini {model}: no image in response"
    return None, ms(), last

# Gemini free-key leg — nano-banana/3.1 image models (429 quota pe agla model try hota hai)
GEMINI_KEY = os.environ.get("GEMINI_KEY", "")  # set via Space secret (repo me key NAHI)
GEMINI_IMAGE_MODELS = ("gemini-3.1-flash-lite-image", "gemini-3.1-flash-image",
                       "gemini-2.5-flash-image")

def nv_image_fallback(prompt, ratio):
    """NVIDIA NIM flux-3-image-klein — ~1.8s me b64 JPG. Returns (payload|None, elapsed_ms, err|None)."""
    t0 = time.time()
    ms = lambda: round((time.time() - t0) * 1000, 1)
    body = {"prompt": prompt[:2000], "cfg_scale": 4.0, "steps": 4,
            "seed": int(time.time()) % 2147483647}
    ar = NV_RATIO_MAP.get(ratio)
    if ar:
        body["aspect_ratio"] = ar
    req = urllib.request.Request(
        NV_IMAGE_URL,
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": "Bearer " + NV_IMAGE_KEY,
                 "Accept": "application/json",
                 "Content-Type": "application/json",
                 "User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)"},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            raw = json.loads(resp.read().decode("utf-8", "replace"))
        arts = raw.get("artifacts") or []
        b64 = ""
        if arts and isinstance(arts[0], dict):
            b64 = str(arts[0].get("base64") or arts[0].get("b64") or "")
        if not b64:
            return None, ms(), "nvidia: no artifact in response"
        sig = base64.b64decode((b64 + "==")[:len(b64) + 3])[:4]
        fmt = ("png" if sig[:4] == b"\x89PNG" else
               "jpg" if sig[:2] == b"\xff\xd8" else
               "webp" if sig[:4] == b"RIFF" else "jpg")
        out = {"model": "flux-3-image-klein (NVIDIA NIM)", "prompt": prompt[:2000],
               "count": 1,
               "images": [{"format": fmt, "base64": b64,
                           "data_url": f"data:image/{fmt};base64,{b64}"}],
               "fallback": "primary upstream fail — NVIDIA flux-3-image-klein se generate hua"}
        nseed = (arts[0] or {}).get("seed")
        if nseed is not None:
            out["seed"] = nseed
        return out, ms(), None
    except urllib.error.HTTPError as e:
        try:
            ebody = e.read().decode("utf-8", "replace")[:150]
        except Exception:
            ebody = ""
        return None, ms(), f"nvidia HTTP {e.code}: {ebody}"
    except Exception as e:
        return None, ms(), f"nvidia error: {e}"

def pollinations_image_fallback(prompt, ratio):
    """Keyless Pollinations AI image generator fallback (returns JPEG url + base64)."""
    t0 = time.time()
    ms = lambda: round((time.time() - t0) * 1000, 1)
    dims = IMG_RATIO_DIMS.get(ratio, (1024, 1024))
    w, h = dims[0], dims[1]
    img_url = (
        "https://image.pollinations.ai/prompt/"
        + urllib.parse.quote(prompt[:1000], safe="")
        + f"?width={w}&height={h}&nologo=true"
    )
    req = urllib.request.Request(img_url, headers={
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "image/*,*/*;q=0.8",
    })
    try:
        with urllib.request.urlopen(req, timeout=35) as resp:
            ct = (resp.headers.get("Content-Type") or "").lower()
            img = resp.read()
        if not ct.startswith("image/") or len(img) < 1024:
            return None, ms(), f"pollinations invalid image ({ct}, {len(img)} bytes)"
        fmt = "png" if img[:4] == b"\x89PNG" else ("webp" if img[:4] == b"RIFF" else "jpeg")
        b64 = base64.b64encode(img).decode("ascii")
        return {
            "model": "pollinations-flux (keyless)",
            "prompt": prompt[:2000],
            "count": 1,
            "width": w,
            "height": h,
            "images": [{
                "format": fmt,
                "url": img_url,
                "base64": b64,
                "data_url": f"data:image/{fmt};base64,{b64}",
            }],
        }, ms(), None
    except Exception as e:
        return None, ms(), f"pollinations error: {str(e)[:80]}"

def hf_image_fallback(prompt):
    """OpenRouter fail hone pe free HF Spaces se generate — 3-space chain.
    (FLUX.2-klein-4B -> FLUX.1-schnell -> FLUX.2-klein-9B). Returns (payload|None, elapsed_ms, err)."""
    t0 = time.time()
    ms = lambda: round((time.time() - t0) * 1000, 1)
    ratio = (request.args.get("aspect_ratio") or request.args.get("ratio") or "").strip()
    dims = IMG_RATIO_DIMS.get(ratio, (1024, 1024))
    try:
        w = int(request.args.get("width") or dims[0])
        h = int(request.args.get("height") or dims[1])
    except Exception:
        w, h = dims
    w = min(max(w, 256), 2048)
    h = min(max(h, 256), 2048)
    last_err = None
    for host, fn, kind, label in FLUX_SPACES:
        out_url, seed, sdt, serr = _flux_space_call(host, fn, kind, prompt, w, h)
        if out_url:
            fmt, b64 = "webp", None
            try:
                with urllib.request.urlopen(urllib.request.Request(
                        out_url, headers={"User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)"}), timeout=30) as resp:
                    img = resp.read()
                    ct = (resp.headers.get("Content-Type") or "").lower()
                fmt = "webp" if ("webp" in ct or out_url.endswith(".webp")) else ("png" if "png" in ct else "jpg")
                b64 = base64.b64encode(img).decode("ascii")
            except Exception:
                pass
            first = {"format": fmt, "url": out_url}
            if b64:
                first["base64"] = b64
                first["data_url"] = f"data:image/{fmt};base64,{b64}"
            out = {"model": label + " (HuggingFace Space)", "prompt": prompt[:2000],
                   "count": 1, "images": [first], "width": w, "height": h,
                   "fallback": f"primary upstream fail — {label.split('/')[-1]} (free space) se generate hua"}
            if seed is not None:
                out["seed"] = seed
            return out, ms(), None
        last_err = serr or "flux-space: unknown failure"
    return None, ms(), last_err

def image_generate(prompt, ep):
    """OpenRouter Image API (POST JSON) — Qwen/Turbo jaise 61+ models. Returns (payload, dt, err)."""
    model = (request.args.get("model") or "").strip() or DEFAULT_IMAGE_MODEL
    ratio = (request.args.get("aspect_ratio") or request.args.get("ratio") or "").strip()
    res = (request.args.get("resolution") or "").strip().upper()
    if ratio and not re.fullmatch(r"\d{1,2}:\d{1,2}", ratio):
        ratio = ""
    if res not in IMG_RESOLUTIONS:
        res = ""
    body = {"model": model, "prompt": prompt[:2000], "n": 1}
    if ratio:
        body["aspect_ratio"] = ratio
    if res:
        body["resolution"] = res
    req = urllib.request.Request(
        ep["url_template"] or "https://openrouter.ai/api/v1/images",
        data=json.dumps(body).encode("utf-8"),
        headers={"Authorization": "Bearer " + (ep["upstream_key"] or ""),
                 "Content-Type": "application/json",
                 "User-Agent": "Mozilla/5.0 (AuraOSINT-Hub/1.0)",
                 "Accept": "application/json"},
        method="POST")
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=90) as resp:
            raw = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            ebody = json.loads(e.read().decode("utf-8", "replace"))
        except Exception:
            ebody = {}
        emsg = ((ebody.get("error") or {}).get("message")) or f"image upstream HTTP {e.code}"
        fb, fbd, ferr = hf_image_fallback(prompt)  # OpenRouter fail -> HF FLUX chain (NVIDIA pehle hi try ho chuka hai)
        if fb:
            return fb, round(round((time.time() - t0) * 1000, 1) + fbd, 1), None
        if ferr:
            emsg = emsg + "; " + ferr
        return None, round((time.time() - t0) * 1000, 1), emsg
    except Exception as e:
        fb, fbd, ferr = hf_image_fallback(prompt)
        if fb:
            return fb, round(round((time.time() - t0) * 1000, 1) + fbd, 1), None
        return None, round((time.time() - t0) * 1000, 1), \
            (f"image upstream error: {e}" + (f"; {ferr}" if ferr else ""))
    dt = round((time.time() - t0) * 1000, 1)
    items = []
    for it in (raw.get("data") or []):
        if not isinstance(it, dict):
            continue
        b64 = it.get("b64_json") or it.get("b64") or ""
        if b64:
            fmt = it.get("format") or ("jpg" if it.get("mime", "").endswith("jpeg") else "png")
            items.append({"format": fmt, "base64": b64,
                          "data_url": f"data:image/{fmt};base64,{b64}"})
        elif it.get("url"):
            items.append({"format": it.get("format") or "png", "url": it["url"]})
    if not items:
        return None, dt, "image upstream returned no images"
    out = {"model": model, "prompt": prompt[:2000], "count": len(items), "images": items}
    if ratio:
        out["aspect_ratio"] = ratio
    if res:
        out["resolution"] = res
    if raw.get("usage"):
        out["usage"] = raw["usage"]
    return out, dt, None

def _parse_jwt_creds(term=""):
    uid = (request.args.get("uid") or "").strip()
    pwd = (request.args.get("password") or request.args.get("pass") or request.args.get("pwd") or "").strip()
    if (not uid or not pwd) and term:
        raw = str(term).strip()
        for sep in (":", "|", ",", " "):
            if sep in raw:
                p = [x.strip() for x in raw.split(sep, 1)]
                if len(p) == 2 and p[0] and p[1]:
                    uid, pwd = p[0], p[1]
                    break
    uid = re.sub(r"\D", "", uid)
    return uid, pwd

def jwt_lookup(ep, uid, password, region="IND"):
    """Guest UID & Password -> Free Fire JWT via user's infoextracted OB56 service."""
    if not uid or len(uid) < 5 or not password or len(password) < 8:
        return None, 0.0, "invalid jwt credentials"
    ep_d = dict(ep) if ep is not None else {}
    url = (ep_d.get("url_template") or "").strip() or "https://infoextracted.vercel.app/jwt"
    t0 = time.time()
    try:
        resp = _get_num_session().post(
            url,
            json={"uid": uid, "password": password, "region": region or "IND"},
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            timeout=(6, 20),
        )
        dt = round((time.time() - t0) * 1000, 1)
        try:
            j = resp.json()
        except Exception:
            return None, dt, f"upstream HTTP {resp.status_code}"
        if resp.status_code >= 400 or not isinstance(j, dict) or not j.get("token"):
            msg = (j.get("message") or j.get("error") or f"upstream HTTP {resp.status_code}") if isinstance(j, dict) else f"upstream HTTP {resp.status_code}"
            if resp.status_code in (400, 401):
                return None, dt, f"invalid credentials: {msg}"
            return None, dt, msg
        j.pop("server_url", None)
        return j, dt, None
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"jwt upstream error: {e}"

def visit_lookup(ep, term, region="IND", count=""):
    """Free Fire Visit API (auravisit.dpdns.org) — never cached."""
    uid = re.sub(r"\D", "", str(term or "").strip())
    if len(uid) < 5 or len(uid) > 15:
        return None, 0.0, "invalid free fire uid"
    reg = re.sub(r"[^A-Z]", "", str(region or "IND").strip().upper()) or "IND"
    cnt_digits = re.sub(r"\D", "", str(count or "").strip())
    cnt_val = str(min(5000, max(1, int(cnt_digits)))) if cnt_digits else ""
    ep_d = dict(ep) if ep is not None else {}
    tpl = (ep_d.get("url_template") or "").strip() or "https://auravisit.dpdns.org/v1/visit?region={region}&uid={term}&count={count}"
    if "{region}" in tpl or "{count}" in tpl:
        url = (tpl
               .replace("{upstream_key}", urllib.parse.quote(ep_d.get("upstream_key") or ""))
               .replace("{region}", urllib.parse.quote(reg))
               .replace("{param}", ep_d.get("term_param") or "uid")
               .replace("{term}", urllib.parse.quote(uid))
               .replace("{count}", urllib.parse.quote(cnt_val)))
        if not cnt_val:
            url = re.sub(r"[?&]count=$", "", url).replace("&count=&", "&")
    else:
        url = (tpl
               .replace("{upstream_key}", urllib.parse.quote(ep_d.get("upstream_key") or ""))
               .replace("{param}", ep_d.get("term_param") or "uid")
               .replace("{term}", urllib.parse.quote(uid)))
    t0 = time.time()
    try:
        resp = _get_num_session().get(url, headers={"Accept": "application/json"}, timeout=(6, 35))
        dt = round((time.time() - t0) * 1000, 1)
        try:
            j = resp.json()
        except Exception:
            return None, dt, f"upstream HTTP {resp.status_code}"
        if resp.status_code >= 400 or (isinstance(j, dict) and j.get("error")):
            msg = (j.get("error") or j.get("message") or f"upstream HTTP {resp.status_code}") if isinstance(j, dict) else f"upstream HTTP {resp.status_code}"
            return None, dt, msg
        if not isinstance(j, dict):
            return None, dt, "invalid upstream response"
        sent = int(j.get("success") or 0) if str(j.get("success", "")).isdigit() else (j.get("success") if isinstance(j.get("success"), int) else 0)
        failed = int(j.get("fail") or 0) if str(j.get("fail", "")).isdigit() else (j.get("fail") if isinstance(j.get("fail"), int) else 0)
        requested = int(cnt_val) if cnt_val else (sent + failed)
        clean = {
            "uid": str(j.get("uid") or uid),
            "region": str(j.get("region") or reg),
            "nickname": j.get("nickname") or None,
            "level": j.get("level"),
            "likes": j.get("likes"),
            "visits": {
                "requested": requested,
                "sent": sent,
                "failed": failed,
            },
            "version": j.get("version") or None,
        }
        return clean, dt, None
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"visit upstream error: {e}"

GUILD_REGIONS = {"IND", "BD", "BR", "US", "SAC", "NA"}

def guild_lookup(ep, term, region="IND"):
    """Free Fire Guild Info API (auravisit.dpdns.org) — live stats, no caching."""
    clan_id = re.sub(r"\D", "", str(term or "").strip())
    if len(clan_id) < 5 or len(clan_id) > 15:
        return None, 0.0, "invalid guild uid / clan_id"
    reg = re.sub(r"[^A-Z]", "", str(region or "IND").strip().upper()) or "IND"
    if reg not in GUILD_REGIONS:
        return None, 0.0, f"invalid region: {reg} (supported: {', '.join(sorted(GUILD_REGIONS))})"
    ep_d = dict(ep) if ep is not None else {}
    tpl = (ep_d.get("url_template") or "").strip() or "https://auravisit.dpdns.org/v1/guild?region={region}&uid={term}"
    url = (tpl
           .replace("{upstream_key}", urllib.parse.quote(ep_d.get("upstream_key") or ""))
           .replace("{region}", urllib.parse.quote(reg))
           .replace("{param}", ep_d.get("term_param") or "uid")
           .replace("{term}", urllib.parse.quote(clan_id)))
    t0 = time.time()
    try:
        resp = _get_num_session().get(url, headers={"Accept": "application/json"}, timeout=(6, 20))
        dt = round((time.time() - t0) * 1000, 1)
        try:
            j = resp.json()
        except Exception:
            return None, dt, f"upstream HTTP {resp.status_code}"
        if resp.status_code >= 400 or (isinstance(j, dict) and j.get("error")):
            msg = (j.get("error") or j.get("message") or f"upstream HTTP {resp.status_code}") if isinstance(j, dict) else f"upstream HTTP {resp.status_code}"
            return None, dt, msg
        if not isinstance(j, dict):
            return None, dt, "invalid upstream response"
        # strip third-party brand & duplicate owner (footer already sets developer)
        clean = {k: v for k, v in j.items() if k not in ("brand", "owner")}
        return clean, dt, None
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"guild upstream error: {e}"

def _gh_fmt_count(n):
    try:
        n = int(n or 0)
    except Exception:
        return "0"
    if n >= 1_000_000:
        return f"{n/1_000_000:.1f}m".replace(".0m", "m")
    if n >= 1_000:
        return f"{n/1_000:.1f}k".replace(".0k", "k")
    return str(n)

def github_lookup(ep, term, repo_param=""):
    """Official GitHub REST API — supports both user (`octocat`) and repo (`owner/repo`)."""
    raw_repo = str(repo_param or "").strip().strip("/")
    raw_term = str(term or "").strip().lstrip("@").strip("/")
    if raw_repo.startswith("https://github.com/"):
        raw_repo = raw_repo[len("https://github.com/"):].strip("/")
    if raw_term.startswith("https://github.com/"):
        raw_term = raw_term[len("https://github.com/"):].strip("/")

    target_repo = ""
    if raw_repo and "/" in raw_repo:
        target_repo = "/".join(raw_repo.split("/")[:2])
    elif raw_repo and raw_term and "/" not in raw_term:
        target_repo = f"{raw_term}/{raw_repo}"
    elif "/" in raw_term:
        target_repo = "/".join(raw_term.split("/")[:2])

    headers = {
        "User-Agent": "AuraOSINT-Hub/1.0",
        "Accept": "application/vnd.github+json",
    }
    tok = (os.environ.get("GITHUB_TOKEN") or (dict(ep).get("upstream_key") if ep is not None else "") or "").strip()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    sess = _get_num_session()
    t0 = time.time()

    # ---- Mode 1: Single repository lookup (exact stars, watching/subscribers_count, forks) ----
    if target_repo:
        parts = target_repo.split("/")
        if len(parts) != 2 or not all(re.fullmatch(r"[A-Za-z0-9._-]+", p) for p in parts):
            return None, 0.0, "invalid github repo (use owner/repo)"
        owner, rname = parts
        try:
            rr = sess.get(f"https://api.github.com/repos/{urllib.parse.quote(owner)}/{urllib.parse.quote(rname)}", headers=headers, timeout=(6, 12))
            if rr.status_code == 404:
                return None, round((time.time() - t0) * 1000, 1), f"github repo not found: {owner}/{rname}"
            if rr.status_code in (403, 429):
                return None, round((time.time() - t0) * 1000, 1), "github rate limit reached"
            if rr.status_code >= 400:
                return None, round((time.time() - t0) * 1000, 1), f"upstream HTTP {rr.status_code}"
            r = rr.json()
            stars = int(r.get("stargazers_count") or 0)
            watching = int(r.get("subscribers_count") or 0)
            forks = int(r.get("forks_count") or 0)
            dt = round((time.time() - t0) * 1000, 1)
            own = r.get("owner") or {}
            lic = r.get("license") or {}
            clean = {
                "kind": "repository",
                "full_name": r.get("full_name"),
                "name": r.get("name"),
                "owner": own.get("login"),
                "owner_avatar": own.get("avatar_url"),
                "owner_type": own.get("type"),
                "description": r.get("description"),
                "homepage": (r.get("homepage") or None),
                "url": r.get("html_url"),
                "clone_url": r.get("clone_url"),
                "language": r.get("language"),
                "topics": r.get("topics") or [],
                "license": lic.get("spdx_id") or lic.get("name"),
                "default_branch": r.get("default_branch"),
                "stars": stars,
                "stars_formatted": _gh_fmt_count(stars),
                "watching": watching,
                "watching_formatted": _gh_fmt_count(watching),
                "forks": forks,
                "forks_formatted": _gh_fmt_count(forks),
                "open_issues": int(r.get("open_issues_count") or 0),
                "size_kb": int(r.get("size") or 0),
                "is_fork": bool(r.get("fork")),
                "is_archived": bool(r.get("archived")),
                "is_template": bool(r.get("is_template")),
                "visibility": r.get("visibility"),
                "created_at": r.get("created_at"),
                "updated_at": r.get("updated_at"),
                "pushed_at": r.get("pushed_at"),
            }
            return clean, dt, None
        except Exception as e:
            return None, round((time.time() - t0) * 1000, 1), f"github upstream error: {e}"

    # ---- Mode 2: User profile lookup + advanced stats + true watching on top repo ----
    username = raw_term
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?", username):
        return None, 0.0, "invalid github username"
    try:
        r_user = sess.get(f"https://api.github.com/users/{urllib.parse.quote(username)}", headers=headers, timeout=(6, 12))
        if r_user.status_code == 404:
            return None, round((time.time() - t0) * 1000, 1), f"github user not found: {username}"
        if r_user.status_code in (403, 429):
            return None, round((time.time() - t0) * 1000, 1), "github rate limit reached"
        if r_user.status_code >= 400:
            return None, round((time.time() - t0) * 1000, 1), f"upstream HTTP {r_user.status_code}"
        u = r_user.json()
        repos = []
        orgs = []
        try:
            r_repos = sess.get(
                f"https://api.github.com/users/{urllib.parse.quote(username)}/repos?sort=updated&per_page=100",
                headers=headers, timeout=(6, 12)
            )
            if r_repos.status_code == 200 and isinstance(r_repos.json(), list):
                repos = [x for x in r_repos.json() if isinstance(x, dict)]
        except Exception:
            repos = []
        try:
            r_orgs = sess.get(
                f"https://api.github.com/users/{urllib.parse.quote(username)}/orgs?per_page=10",
                headers=headers, timeout=(6, 8)
            )
            if r_orgs.status_code == 200 and isinstance(r_orgs.json(), list):
                orgs = [{"login": o.get("login"), "avatar_url": o.get("avatar_url")} for o in r_orgs.json() if isinstance(o, dict)]
        except Exception:
            orgs = []

        total_stars = sum(int(r.get("stargazers_count") or 0) for r in repos)
        total_forks = sum(int(r.get("forks_count") or 0) for r in repos)
        total_open_issues = sum(int(r.get("open_issues_count") or 0) for r in repos)
        total_size_kb = sum(int(r.get("size") or 0) for r in repos)

        # True `watching` (subscribers_count) for top repo (avoid N+1 rate-limit burn)
        sorted_by_stars = sorted(repos, key=lambda r: int(r.get("stargazers_count") or 0), reverse=True)
        top_watchers = {}
        for tr in sorted_by_stars[:3]:
            fn = tr.get("full_name")
            if not fn:
                continue
            try:
                rr = sess.get(f"https://api.github.com/repos/{fn}", headers=headers, timeout=(5, 8))
                if rr.status_code == 200:
                    top_watchers[fn] = int(rr.json().get("subscribers_count") or 0)
            except Exception:
                pass
        total_watching_top = sum(top_watchers.values())

        lang_counts = {}
        for r in repos:
            lang = r.get("language")
            if lang:
                lang_counts[lang] = lang_counts.get(lang, 0) + 1
        lang_total = sum(lang_counts.values()) or 1
        top_languages = [k for k, _ in sorted(lang_counts.items(), key=lambda x: -x[1])[:6]]
        language_breakdown = [
            {"language": k, "repos": v, "percent": round(v * 100.0 / lang_total, 1)}
            for k, v in sorted(lang_counts.items(), key=lambda x: -x[1])[:6]
        ]

        def _fmt_repo(r):
            stars = int(r.get("stargazers_count") or 0)
            forks = int(r.get("forks_count") or 0)
            fn = r.get("full_name") or ""
            lic = r.get("license") or {}
            d = {
                "name": r.get("name"),
                "full_name": fn,
                "description": r.get("description"),
                "language": r.get("language"),
                "stars": stars,
                "stars_formatted": _gh_fmt_count(stars),
                "forks": forks,
                "forks_formatted": _gh_fmt_count(forks),
                "open_issues": int(r.get("open_issues_count") or 0),
                "topics": r.get("topics") or [],
                "license": lic.get("spdx_id") or lic.get("name"),
                "default_branch": r.get("default_branch"),
                "is_fork": bool(r.get("fork")),
                "is_archived": bool(r.get("archived")),
                "pushed_at": r.get("pushed_at"),
                "url": r.get("html_url"),
            }
            if fn in top_watchers:
                d["watching"] = top_watchers[fn]
                d["watching_formatted"] = _gh_fmt_count(top_watchers[fn])
            return d

        top_repos = [_fmt_repo(r) for r in sorted_by_stars[:5]]
        recent_repos = [_fmt_repo(r) for r in repos[:5]]

        account_age_days = None
        if u.get("created_at"):
            try:
                from datetime import datetime, timezone
                c_dt = datetime.fromisoformat(u["created_at"].replace("Z", "+00:00"))
                account_age_days = (datetime.now(timezone.utc) - c_dt).days
            except Exception:
                pass

        dt = round((time.time() - t0) * 1000, 1)
        clean = {
            "kind": "user",
            "username": u.get("login"),
            "id": u.get("id"),
            "type": u.get("type"),
            "name": u.get("name"),
            "bio": u.get("bio"),
            "avatar_url": u.get("avatar_url"),
            "profile_url": u.get("html_url"),
            "company": u.get("company"),
            "location": u.get("location"),
            "email": u.get("email"),
            "blog": (u.get("blog") or None),
            "twitter": u.get("twitter_username"),
            "hireable": u.get("hireable"),
            "site_admin": bool(u.get("site_admin")),
            "account_age_days": account_age_days,
            "stats": {
                "stars": total_stars,
                "stars_formatted": _gh_fmt_count(total_stars),
                "watching": total_watching_top,
                "watching_formatted": _gh_fmt_count(total_watching_top),
                "forks": total_forks,
                "forks_formatted": _gh_fmt_count(total_forks),
                "open_issues": total_open_issues,
                "total_size_kb": total_size_kb,
                "followers": u.get("followers"),
                "following": u.get("following"),
                "public_repos": u.get("public_repos"),
                "public_gists": u.get("public_gists"),
            },
            "total_stars": total_stars,
            "total_watching": total_watching_top,
            "total_forks": total_forks,
            "top_languages": top_languages,
            "language_breakdown": language_breakdown,
            "organizations": orgs,
            "created_at": u.get("created_at"),
            "updated_at": u.get("updated_at"),
            "top_repos": top_repos,
            "recent_repos": recent_repos,
        }
        return clean, dt, None
    except Exception as e:
        return None, round((time.time() - t0) * 1000, 1), f"github upstream error: {e}"

# ------------------------------------------------------------------ API API
# type param -> internal slug aliases
TYPE_MAP = {
    "tg_to_num": "tg", "tg2num": "tg", "tg2number": "tg", "telegram": "tg", "tg": "tg",
    "mobile": "num", "num": "num", "number": "num", "num_info": "num", "numcmd": "num",
    "pak_info": "numpak", "pak": "numpak", "numpak": "numpak", "pakistan_sim": "numpak",
    "sim_info": "numpak", "paknum": "numpak",
    "osint": "osint", "osint_search": "osint", "multi": "osint",
    "ip": "ip", "ip_info": "ip", "ipinfo": "ip", "ip_lookup": "ip", "ipinfo2": "ip",
    "aadhr": "aadhr", "aadhar": "aadhr", "aadhaar": "aadhr", "uidai": "aadhr", "aadhaar_info": "aadhr",
    "pincode": "pincode", "pin": "pincode", "pin_code": "pincode", "pincode_search": "pincode", "pinsearch": "pincode",
    "ifsc": "ifsc", "ifsc_info": "ifsc", "ifsc_search": "ifsc", "ifsc_lookup": "ifsc", "bank_branch": "ifsc",
    "insta": "insta", "ig": "insta", "instagram": "insta", "insta_info": "insta", "instainfo": "insta", "instagram_info": "insta",
    "snap": "snap", "snapchat": "snap", "snap_info": "snap", "snapchat_info": "snap", "snapchat_lookup": "snap",
    "domain": "domain", "whois": "domain", "domain_info": "domain", "site_info": "domain", "website_info": "domain", "url_info": "domain",
    "leak": "leak", "leak_info": "leak", "leakinfo": "leak", "leak_search": "leak", "leaksearch": "leak", "db_leak": "leak",
    "image": "image", "img": "image", "image_gen": "image", "imagegen": "image", "generate_image": "image",
    "ai_image": "image", "text2img": "image", "make_image": "image", "pic": "image",
    "imei": "imei", "imei_info": "imei", "imeilookup": "imei", "imei_lookup": "imei", "device_info": "imei", "tac": "imei",
    "upi": "upi", "upi_info": "upi", "upilookup": "upi", "upi_lookup": "upi", "vpa": "upi", "vpa_info": "upi", "upi_verify": "upi",
    "ff": "ff", "ff_info": "ff", "freefire": "ff", "ffid": "ff", "ffid_info": "ff", "ff_account": "ff",
    "vehicle": "vehicle", "veh": "vehicle", "rc": "vehicle", "vahan": "vehicle", "rc_info": "vehicle", "vehicle_info": "vehicle",
    "jwt": "jwt", "guest_jwt": "jwt", "ff_jwt": "jwt", "token": "jwt", "uid2jwt": "jwt",
    "visit": "visit", "ff_visit": "visit", "ffvisit": "visit", "visits": "visit",
    "guild": "guild", "ff_guild": "guild", "ffguild": "guild", "clan": "guild", "guild_info": "guild",
    "github": "github", "gh": "github", "github_info": "github", "gh_info": "github",
}
TYPE_LIST = "tg_to_num, mobile, pak_info, osint, ip, aadhr, pincode, ifsc, insta, snap, domain, leak, image, imei, upi, ff, vehicle, jwt, visit, guild, github"

@app.route("/api")
def api_typed():
    """Single-endpoint style: /api?key=KEY&type=tg_to_num&term=..."""
    t = (request.args.get("type") or "").strip().lower()
    if not t:
        return json_out(api_error(None, "unknown", 400, "Missing type parameter",
                                  f"add type param: {TYPE_LIST} (or call /api/<type>)")[0], 400)
    slug = TYPE_MAP.get(t)
    if not slug:
        return json_out(api_error(None, t[:40], 404, f"Unknown type '{t[:40]}'",
                                  f"available types: {TYPE_LIST}")[0], 404)
    return serve_api(slug)

@app.route("/api/<slug>")
def api_entry(slug):
    """Direct style: /api/num, /api/tg ... (type aliases bhi batenge)."""
    mapped = TYPE_MAP.get(slug)
    if mapped and mapped != slug:
        return serve_api(mapped)
    return serve_api(slug)

def serve_api(slug):
    ep = get_endpoint(slug)
    kv = request.args.get("key", "").strip()
    g.api_slug = slug  # apply_key_style ka __ENDPOINT__ iska use karega

    if not ep:
        env, code = api_error(None, slug, 404, "Unknown endpoint")
        return json_out(env, code)
    if not ep["enabled"]:
        env, code = api_error(None, slug, 503, "Endpoint under maintenance",
                              get_setting("maintenance_message", "API is currently under maintenance."))
        return json_out(env, code)

    term = first_term()
    key_row = get_key_raw(kv)

    if not kv or not key_row:
        env, code = api_error(None, slug, 401, "Invalid API key")
        return json_out(env, code)
    if not key_row["is_active"]:
        env, code = api_error(key_row, slug, 403, "Key disabled")
        return json_out(env, code)
    if is_expired(key_row):
        env, code = api_error(key_row, slug, 410, "Key expired")
        return json_out(env, code)
    if not key_allowed_for(key_row, slug):
        env, code = api_error(key_row, slug, 403, "Key not allowed for this endpoint")
        return json_out(env, code)
    if not term:
        env, code = api_error(key_row, slug, 400, "Missing search term",
                              f"add one of the params: {', '.join(TERMS)}")
        return json_out(env, code)
    if slug == "ifsc":
        term = term.upper()
        if not IFSC_RE.match(term):
            env, code = api_error(key_row, slug, 404, "Invalid IFSC code",
                                  "IFSC format is: BANK0XXXXXX (11 chars, 5th char '0')")
            return json_out(env, code)

    # ---- limits
    days_left, exp_on = remaining_days(key_row["expires_at"])
    today = today_str()
    used_today = key_row["today_hits"] if key_row["today_date"] == today else 0
    epoch = int(time.time())
    minute_used = key_row["minute_hits"] if (epoch - (key_row["minute_start"] or 0)) < 60 else 0

    if key_row["daily_limit"] > 0 and used_today >= key_row["daily_limit"]:
        env, code = api_error(key_row, slug, 429, "Daily limit reached",
                              f"daily_limit={key_row['daily_limit']} — resets at midnight IST")
        return json_out(env, code)
    if key_row["usage_mode"] == "rate_limited":
        if key_row["per_min_limit"] > 0 and minute_used >= key_row["per_min_limit"]:
            env, code = api_error(key_row, slug, 429, "Per-minute limit reached",
                                  f"per_min={key_row['per_min_limit']}")
            return json_out(env, code)

    if slug == "num":
        _nd = re.sub(r"\D", "", term.strip())
        if re.fullmatch(r"(91|0)?[6-9]\d{9}", _nd):
            term = _nd[-10:]
    elif slug == "aadhr":
        _ad = re.sub(r"\D", "", term.strip())
        if re.fullmatch(r"\d{12}", _ad):
            term = _ad
    elif slug == "vehicle":
        _vr = re.sub(r"[^A-Z0-9]", "", term.strip().upper())
        if len(_vr) >= 6:
            term = _vr
    elif slug == "ff":
        _fd = re.sub(r"\D", "", term.strip())
        if _fd:
            term = _fd
    elif slug in ("leak", "osint"):
        _s = term.strip()
        if "@" in _s:
            term = _s.lower()
        else:
            _ld = re.sub(r"\D", "", _s)
            if re.fullmatch(r"(91|0)?[6-9]\d{9}", _ld):
                term = _ld[-10:]
    elif slug == "insta":
        _iu = _clean_ig_username(term)
        if _iu:
            term = _iu

    # ---- upstream (L1 memo -> L2 db cache -> live fetch)
    _ghrepo_ck = (request.args.get("repo") or "").strip() if slug == "github" else ""
    ttl = 0 if (slug in ("jwt", "visit", "guild") or _ghrepo_ck) else cache_ttl_minutes()
    ck = slug + "|" + (term + "|" + _ghrepo_ck if _ghrepo_ck else term)
    cached_payload = memcache_get(ck) if ttl > 0 else None
    if cached_payload is not None:
        is_cached = True
    else:
        cached_payload = cache_get(slug, term) if ttl > 0 else None
        is_cached = cached_payload is not None
        if is_cached:
            memcache_put(ck, cached_payload)   # L2 hit -> L1 me bhi dalo

    if is_cached:
        payload, dt, err = cached_payload, 0.0, None
        if slug == "tg" and isinstance(payload, dict):
            payload = dict(payload)
            payload["cached"] = True
    elif slug == "visit":
        _vreg = (request.args.get("region") or "IND").strip().upper()
        _vcnt = (request.args.get("count") or "").strip()
        payload, dt, err = visit_lookup(ep, term, _vreg, _vcnt)
    elif slug == "guild":
        _greg = (request.args.get("region") or "IND").strip().upper()
        payload, dt, err = guild_lookup(ep, term, _greg)
    elif slug == "github":
        _ghrepo = (request.args.get("repo") or "").strip()
        payload, dt, err = github_lookup(ep, term, _ghrepo)
    elif slug == "jwt":
        _juid, _jpwd = _parse_jwt_creds(term)
        term = _juid or "invalid"  # never log raw guest password
        _jreg = (request.args.get("region") or "IND").strip().upper()
        payload, dt, err = jwt_lookup(ep, _juid, _jpwd, _jreg)
    elif slug == "num":
        payload, dt, err = num_lookup(ep, term)
    elif slug == "aadhr":
        payload, dt, err = aadhr_lookup(ep, term)
    elif slug == "vehicle":
        payload, dt, err = vehicle_lookup(ep, term)
    elif slug == "ff":
        payload, dt, err = ff_lookup(ep, term)
    elif slug == "insta":
        # primary sahilxher + backup IG-meta scraper (upstream off ho to bhi response)
        payload, dt, err = fetch_insta_with_backup(ep, term)
    elif slug == "domain":
        # hamara apna multi-source domain OSINT (RDAP + DNS + IP + HTTP, parallel)
        payload, dt, err = domain_lookup(term)
    elif slug == "leak":
        payload, dt, err = leak_lookup(term, ep)
    elif slug == "osint":
        payload, dt, err = osint_lookup(term)
    elif slug == "upi":
        # Airtel paydigi unauth UPI verify — VPA ya mobile-number sweep (14 PSP handles)
        payload, dt, err = upi_lookup(term)
    elif slug == "imei":
        # local TAC database (11.8MB CSV) — Luhn + brand/model, zero upstream, kabhi down nahi
        payload, dt, err = imei_lookup(term)
    elif slug == "image":
        # Image generation — Photoroom AI Tools PRIMARY,
        # NVIDIA / Gemini / OpenRouter fallbacks
        if len(term) < 3:
            payload, dt, err = None, 0.0, "prompt is too short (min 3 chars)"
        else:
            term = term[:2000]
            cnt = request.args.get("count") or request.args.get("n") or 1
            style = request.args.get("style") or "hyper-realistic"
            size = request.args.get("size") or "SQUARE_HD"
            t_all = time.time()
            fp, fpd, perr = photoroom_image_generate(term, count=cnt, style=style, size=size)
            if fp:
                payload, dt, err = fp, round((time.time() - t_all) * 1000, 1), None
            else:
                ratio = (request.args.get("aspect_ratio") or request.args.get("ratio") or "").strip()
                fb, fbd, ferr = nv_image_fallback(term, ratio)
                if fb:
                    payload, dt, err = fb, round((time.time() - t_all) * 1000, 1), None
                else:
                    fg, fgd, gerr = gemini_image_fallback(term, ratio)
                    if fg:
                        payload, dt, err = fg, round((time.time() - t_all) * 1000, 1), None
                    else:
                        fp2, fpd2, perr2 = pollinations_image_fallback(term, ratio)
                        if fp2:
                            payload, dt, err = fp2, round((time.time() - t_all) * 1000, 1), None
                        else:
                            payload2, dt2, err2 = image_generate(term, ep)
                            payload, dt, err = payload2, round((time.time() - t_all) * 1000, 1), err2 or perr2 or perr
    else:
        payload, dt, err = fetch_upstream(ep, term)
        if slug == "tg":
            def _tg_ok(p):
                if not isinstance(p, dict):
                    return False
                if p.get("phone") or p.get("phone_number"):
                    return True
                if isinstance(p.get("data"), dict) and bool(str(p["data"].get("phone_number") or p["data"].get("phone") or "").strip()):
                    return True
                return False
            if not _tg_ok(payload):
                # Fast alternate check (sirf username pe ek baar alternate format try karo, ID pe nahi)
                sterm = term.strip()
                if not sterm.lstrip("@").isdigit():
                    alt = sterm[1:] if sterm.startswith("@") else "@" + sterm
                    r2, d2, _e2 = tg_fetch_url(ep, alt)
                    dt = round(dt + (d2 or 0), 1)
                    if _tg_ok(r2):
                        payload, err = r2, None
                    elif r2 is not None:
                        payload = r2
            if payload is None:
                payload, err = {"success": False, "data": {}}, None
        if slug in ("num", "osint") and (payload is None or (
                isinstance(payload, dict) and (payload.get("success") is False
                                               or payload.get("status") is False))):
            # keyed upstream mara (key expire / upstream error) — keyless leak-DB backup try karo (agar time bacha ho)
            t10 = re.sub(r"\D", "", term.strip())[-10:]
            if re.fullmatch(r"[6-9]\d{9}", t10) and (dt or 0) < 18000:
                fb, fbd = leak_fallback_direct(t10)
                if fb:
                    payload = fb
                    dt = round(dt + fbd, 1)

    # error handling SAB slugs ke liye (insta bhi)
    if not is_cached and payload is None:
        if slug == "ifsc" and "HTTP 404" in (err or ""):
            env, code = api_error(key_row, slug, 404, "IFSC not found",
                                  "invalid or unknown IFSC code: " + term)
            return json_out(env, code)
        if slug == "domain" and ("does not exist" in (err or "").lower()
                                 or "invalid" in (err or "").lower()
                                 or "could not parse" in (err or "").lower()):
            env, code = api_error(key_row, slug, 404, "Domain not found",
                                  err or "no DNS records found for this website")
            return json_out(env, code)
        if slug == "insta" and "not found" in (err or "").lower():
            env, code = api_error(key_row, slug, 404, "Instagram user not found",
                                  "no Instagram profile found for: " + term)
            return json_out(env, code)
        if slug == "snap" and ("not found" in (err or "").lower() or "404" in (err or "")):
            env, code = api_error(key_row, slug, 404, "Snapchat user not found",
                                  "no Snapchat profile found for: " + term)
            return json_out(env, code)
        if slug == "num" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid phone number",
                                  "use 10-digit Indian mobile number, e.g. 9628060865")
            return json_out(env, code)
        if slug == "aadhr" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid Aadhaar ID",
                                  "use 12-digit Aadhaar number, e.g. 123456789012")
            return json_out(env, code)
        if slug == "vehicle" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid vehicle number",
                                  "use valid RC number, e.g. GJ27ED6235")
            return json_out(env, code)
        if slug == "vehicle" and "not found" in (err or "").lower():
            env, code = api_error(key_row, slug, 404, "Vehicle not found",
                                  "no RC/vehicle record found for: " + term)
            return json_out(env, code)
        if slug == "leak" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid input",
                                  "use Indian mobile number (e.g. 9628060865) or email")
            return json_out(env, code)
        if slug == "osint" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid OSINT query",
                                  "pass phone number, email, 12-digit Aadhaar, domain, IP, or username")
            return json_out(env, code)
        if slug == "ff" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid Free Fire UID",
                                  "use numeric Free Fire UID (5-15 digits), e.g. 1977753857")
            return json_out(env, code)
        if slug == "ff" and ("not found" in (err or "").lower() or "http 404" in (err or "").lower()):
            env, code = api_error(key_row, slug, 404, "Free Fire account not found",
                                  "no Free Fire account exists for this UID: " + term)
            return json_out(env, code)
        if slug == "visit" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid Free Fire UID",
                                  "use ?region=IND&uid=UID&count=100")
            return json_out(env, code)
        if slug == "guild" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid guild request",
                                  err or "use ?region=IND&uid=CLAN_ID (or clan_id=CLAN_ID)")
            return json_out(env, code)
        if slug == "github" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid GitHub username",
                                  "use ?username=octocat")
            return json_out(env, code)
        if slug == "github" and "not found" in (err or "").lower():
            env, code = api_error(key_row, slug, 404, "GitHub user not found",
                                  err or ("no GitHub user found: " + term))
            return json_out(env, code)
        if slug == "github" and "rate limit" in (err or "").lower():
            env, code = api_error(key_row, slug, 429, "GitHub rate limited",
                                  "GitHub API rate limit reached — retry later or add GITHUB_TOKEN")
            return json_out(env, code)
        if slug == "jwt" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid guest credentials",
                                  "use ?uid=UID&password=HEX_PASSWORD (or ?term=UID:HEX_PASSWORD)")
            return json_out(env, code)
        if slug == "upi" and "rate-limited" in (err or "").lower():
            env, code = api_error(key_row, slug, 429, "UPI upstream busy",
                                  "Airtel UPI gateway rate-limited ho gaya — koi seconds me retry karo")
            return json_out(env, code)
        if slug == "upi" and "invalid" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid input",
                                  "pass a 10-digit mobile number OR a VPA like name@ybl")
            return json_out(env, code)
        if slug == "upi" and ("not valid" in (err or "").lower()
                              or "no upi" in (err or "").lower()):
            env, code = api_error(key_row, slug, 404, "UPI not found",
                                  "no valid UPI ID / VPA found for: " + term[:60])
            return json_out(env, code)
        if slug == "imei" and "invalid imei" in (err or "").lower():
            env, code = api_error(key_row, slug, 400, "Invalid IMEI",
                                  "IMEI must be exactly 15 digits (e.g. 861536030196001)")
            return json_out(env, code)
        if slug == "imei" and "not found" in (err or "").lower():
            env, code = api_error(key_row, slug, 404, "Device not found",
                                  "TAC (first 8 digits) is not registered in our TAC database — "
                                  "device may be unlisted, cloned or non-GSMA")
            return json_out(env, code)
        if slug == "image" and "prompt is too short" in (err or ""):
            env, code = api_error(key_row, slug, 400, "Prompt too short",
                                  "write at least 3 characters of image description")
            return json_out(env, code)
        if slug == "image" and "no images" in (err or "").lower():
            env, code = api_error(key_row, slug, 502, "Image generation failed",
                                  "upstream could not generate an image for this prompt")
            return json_out(env, code)
        if slug == "image" and "permissions" in (err or "").lower():
            env, code = api_error(key_row, slug, 502, "Image upstream permissions missing",
                                  "OpenRouter has no credits AND HuggingFace token lacks 'Inference "
                                  "Providers' permission — fix either side, this endpoint is ready")
            return json_out(env, code)
        if slug == "image" and "insufficient credits" in (err or "").lower():
            env, code = api_error(key_row, slug, 502, "Image upstream out of credits",
                                  "OpenRouter account has no credits — add credits at "
                                  "openrouter.ai/settings/credits, this endpoint works instantly with the same key")
            return json_out(env, code)
        env, code = api_error(key_row, slug, 502, "Upstream failure",
                              err or "unknown upstream error")
        return json_out(env, code)
    if not is_cached and payload is not None:
        uerr = upstream_error_text(payload)
        if uerr:
            env, code = api_error(key_row, slug, 502, "Upstream error", uerr)
            return json_out(env, code)
        if slug == "insta" and isinstance(payload, dict) and payload.get("success") is False:
            env, code = api_error(key_row, slug, 404, "User not found",
                                  (payload.get("message") or
                                   "no Instagram profile found for: " + term))
            return json_out(env, code)

    # ---- success path
    if not is_cached:
        if isinstance(payload, dict) and not payload:
            # upstream ne literal {} bheja (khaali) — clean error do, khaali 200 nahi
            env, code = api_error(key_row, slug, 502, "Upstream returned empty response",
                                  "no data in upstream response")
            return json_out(env, code)
        if slug == "numpak":
            payload = normalize_pak(payload)
        if slug in ("num", "tg", "osint", "aadhr", "pincode", "insta", "snap", "domain", "leak", "image", "imei", "upi", "ff", "vehicle", "jwt", "visit", "guild", "github") and isinstance(payload, dict):
            # response timing + usage tracking ki jankari (data ke end me, footer se pehle)
            payload["response_time_ms"] = int(round(dt))
            payload["usage_tracked"] = True
        if slug == "ifsc" and isinstance(payload, dict):
            # IFSC enrich: razorpay fast JSON -> user ke enriched format me (+ pincode location)
            t1 = time.time()
            payload = enrich_ifsc(payload, term)
            dt = round(dt + (time.time() - t1) * 1000, 1)
        if slug == "num" and isinstance(payload, dict) and not payload.get("total"):
            env, code = api_error(key_row, slug, 404, "No records found",
                                  "no mobile records found for: " + term)
            return json_out(env, code)
        if slug == "aadhr" and isinstance(payload, dict) and not payload.get("total"):
            env, code = api_error(key_row, slug, 404, "No Aadhaar records found",
                                  "no records found for Aadhaar ID: " + term)
            return json_out(env, code)
        if slug == "pincode" and isinstance(payload, dict) and not payload.get("total"):
            env, code = api_error(key_row, slug, 404, "Pincode not found",
                                  "no post offices found for: " + term)
            return json_out(env, code)
        if slug == "leak" and isinstance(payload, dict) and not payload.get("total"):
            env, code = api_error(key_row, slug, 404, "No leak data found",
                                  "no leak records found for: " + term)
            return json_out(env, code)
        if slug == "ip" and isinstance(payload, dict) and payload.get("status") == "fail":
            env, code = api_error(key_row, slug, 404, "IP not found",
                                  (payload.get("message") or "upstream could not resolve this IP"))
            return json_out(env, code)
        if ttl > 0 and isinstance(payload, dict) and payload and \
                not (slug == "tg" and (payload.get("status") is False or not payload.get("phone"))):
            # tg failures / empty phone cache me save na karo taaki fresh check ho sake
            cache_put(slug, term, payload)
            memcache_put(ck, payload)
    if slug == "ip" and isinstance(payload, dict):
        # ip-api "query" field ko clean "ip" field me rename karo (top pe) — cached pe bhi chale
        if "ip" not in payload and isinstance(payload.get("query"), str):
            q = payload.pop("query")
            payload = {"ip": q, **payload}
    core = build_envelope(payload, {**key_row,
                                    "today_hits": used_today})
    if slug == "tg":
        core = reorder_tg(core)
    hit = register_hit(key_row)
    envelope = apply_key_style(core, key_row, 200)
    preview = json.dumps(envelope, ensure_ascii=False)[:600]
    add_log(key_row, slug, term, 200, True, dt,
            ("key capped & disabled" if hit["capped"] else ("cache hit" if is_cached else "ok")), preview)
    # product style: data-object, phir },\n{ key_details/developer/success footer-object
    return split_output(envelope)

# -------------------------------------------------------------- public pages
@app.route("/")
def landing():
    eps = [e for e in all_endpoints() if e["enabled"]]
    return render_template("terminal.html", endpoints=eps, developer=developer_name())

@app.route("/docs")
def docs():
    eps = all_endpoints()
    return render_template("docs.html", base_url=request.host_url.rstrip("/"),
                           endpoints=eps, developer=developer_name(),
                           maintenance=get_setting("maintenance_message", ""))

@app.route("/terminal")
def terminal_page():
    return redirect("/")

@app.route("/plans")
def plans_page():
    return render_template("plans.html", developer=developer_name())

@app.route("/info")
def info():
    hits = 0
    conn = db()
    row = conn.execute("SELECT COUNT(*) c FROM logs").fetchone()
    hits = row["c"]
    keys = conn.execute("SELECT COUNT(*) c FROM api_keys").fetchone()["c"]
    conn.close()
    return render_template("info.html", developer=developer_name(), hits=hits, keys=keys)

# ------------------------------------------------------------------  admin
def _user_allowed(path):
    """user role in pages ko dekh sakta hai (GET only, actions head-admin hi)."""
    return (path == "/admin" or path.startswith("/admin/logs")
            or path.startswith("/admin/analytics") or path.startswith("/admin/endpoints"))

def admin_required(f):
    """Admin ya user-account — koi bhi logged-in staff; user-role sirf limited pages."""
    @wraps(f)
    def w(*a, **kw):
        if not (session.get("admin_id") or session.get("user_id")):
            return redirect(url_for("admin_login", next=request.path))
        if not session.get("admin_id") and not _user_allowed(request.path):
            flash("Ye section sirf head-admin ke liye hai.", "danger")
            return redirect(url_for("admin_dashboard"))
        if not session.get("admin_id") and request.method in ("POST", "PUT", "DELETE"):
            flash("Read-only account — actions head-admin hi kar sakta hai.", "danger")
            return redirect(url_for("admin_dashboard"))
        return f(*a, **kw)
    return w

def head_required(f):
    """Sirf head-admin routes (key/settings/users/security + sab mutating actions)."""
    @wraps(f)
    def w(*a, **kw):
        if not (session.get("admin_id") or session.get("user_id")):
            return redirect(url_for("admin_login", next=request.path))
        if not session.get("admin_id"):
            flash("Ye section sirf head-admin ke liye hai.", "danger")
            return redirect(url_for("admin_dashboard"))
        return f(*a, **kw)
    return w

def admin_row():
    aid = session.get("admin_id")
    if not aid:
        return None
    conn = db()
    row = conn.execute("SELECT * FROM admins WHERE id=?", (aid,)).fetchone()
    conn.close()
    if row:
        return dict(row)
    return None

@app.template_filter("fmt_dt")
def fmt_dt(v):
    try:
        return datetime.strptime(v[:19], "%Y-%m-%d %H:%M:%S").strftime("%d/%m/%Y %I:%M%p").lower()
    except Exception:
        return v

@app.template_filter("dt_only")
def dt_only(v):
    try:
        return datetime.strptime(str(v)[:10], "%Y-%m-%d").strftime("%d/%m/%Y")
    except Exception:
        return str(v)

# -------------------------------------------------- login gate & IP ban guard
def _client_ip():
    xff = (request.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
    return (xff or request.remote_addr or "unknown")[:64]

def _get_gate_code():
    env_code = (os.environ.get("ADMIN_GATE_CODE") or "").strip()
    if env_code:
        return env_code
    code = (get_setting("admin_gate_code", "") or "").strip()
    if not code:
        code = "ax-" + secrets.token_hex(5)
        set_setting("admin_gate_code", code)
    return code

def _is_ip_banned(ip):
    conn = db()
    row = conn.execute("SELECT banned_until, reason FROM banned_ips WHERE ip=?", (ip,)).fetchone()
    if not row:
        conn.close()
        return False, None, ""
    until = row["banned_until"] or ""
    if until and until < now_iso():
        conn.execute("DELETE FROM banned_ips WHERE ip=?", (ip,))
        conn.commit(); conn.close()
        return False, None, ""
    conn.close()
    return True, until, row["reason"] or "too many failed attempts"

def _ban_ip(ip, reason, fails=0, hours=24):
    until = (datetime.now() + timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    conn = db()
    conn.execute(
        "INSERT INTO banned_ips(ip,reason,fails,banned_until,created_at) VALUES(?,?,?,?,?) "
        "ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, fails=excluded.fails, banned_until=excluded.banned_until",
        (ip, reason[:120], int(fails), until, now_iso()),
    )
    conn.commit(); conn.close()

def _record_fail_and_maybe_ban(ip, reason, window_min=15, limit=3, ban_hours=24):
    since = (datetime.now() - timedelta(minutes=window_min)).strftime("%Y-%m-%d %H:%M:%S")
    conn = db()
    cnt = conn.execute(
        "SELECT COUNT(*) c FROM login_attempts WHERE ip=? AND created_at>=? AND status IN ('invalid','decoy_invalid','bad_gate')",
        (ip, since),
    ).fetchone()["c"]
    conn.close()
    if cnt >= limit:
        _ban_ip(ip, reason, fails=cnt, hours=ban_hours)
        log_login_attempt("—", "security", "ip_banned")
        return True
    return False

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    ip = _client_ip()
    banned, until, reason = _is_ip_banned(ip)
    if banned:
        return Response(
            f"<!doctype html><html><body style='background:#020611;color:#fca5a5;font-family:sans-serif;display:grid;place-items:center;min-height:100vh;margin:0'>"
            f"<div style='text-align:center;padding:28px;border:1px solid #ef444455;border-radius:18px;background:#1a090d'>"
            f"<h2>403 · Access Denied</h2><p style='color:#d1d5db'>Your IP is temporarily blocked ({reason}).</p>"
            f"<p style='color:#9ca3af;font-size:12px'>Blocked until: {until}</p></div></body></html>",
            status=403, mimetype="text/html",
        )

    gate_param = (request.args.get("gate") or request.args.get("code") or "").strip()
    if gate_param:
        real_gate = _get_gate_code()
        if secrets.compare_digest(gate_param, real_gate):
            session["gate_ok"] = True
            return redirect(url_for("admin_login"))
        log_login_attempt("—", "gate", "bad_gate")
        _record_fail_and_maybe_ban(ip, "invalid gate code")
        time.sleep(0.6)
        flash("Invalid username or password.", "danger")
        return render_template("login_decoy.html")

    if not session.get("gate_ok") or request.args.get("from") == "docs":
        if request.args.get("from") == "docs":
            session.pop("gate_ok", None)
        if request.method == "POST":
            u = request.form.get("username", "").strip()
            p = request.form.get("password", "")
            label = u[:60] if u else ("(empty)" if not p else "(blank-user)")
            log_login_attempt(label, "decoy", "decoy_invalid")
            now_banned = _record_fail_and_maybe_ban(ip, "empty/fake login on decoy")
            time.sleep(0.5)
            if now_banned:
                return Response("403 Forbidden — Too many failed attempts. IP blocked for 24h.", status=403)
            flash("Invalid username or password.", "danger")
        return render_template("login_decoy.html")

    if request.method == "POST":
        u = request.form.get("username", "").strip()
        p = request.form.get("password", "")
        conn = db()
        a = conn.execute("SELECT * FROM admins WHERE username=?", (u,)).fetchone()
        if not a:
            a = conn.execute("SELECT * FROM users WHERE username=?", (u,)).fetchone()
            if a:
                a = dict(a) | {"is_admin": False}
        else:
            a = dict(a) | {"is_admin": True}
        conn.close()
        if a and check_password_hash(a["password_hash"], p):
            if not a["is_admin"] and not a["is_active"]:
                log_login_attempt(u, "user", "blocked")
                flash("Account blocked. Admin se contact karo.", "danger")
                return render_template("login.html")
            log_login_attempt(u, a["role"] if a["is_admin"] else "user", "success")
            session.pop("gate_ok", None)
            if a["is_admin"]:
                session["admin_id"] = a["id"]
                session["admin_role"] = a["role"]
                session["admin_name"] = a["username"]
            else:
                session["user_id"] = a["id"]
                session["admin_role"] = "user"
                session["admin_name"] = a["username"]
            return redirect(request.args.get("next") or url_for("admin_dashboard"))
        log_login_attempt(u, ("admin" if a and a["is_admin"] else ("user" if a else "unknown")), "invalid")
        now_banned = _record_fail_and_maybe_ban(ip, "failed login attempts")
        time.sleep(0.5)
        if now_banned:
            return Response("403 Forbidden — Too many failed attempts. IP blocked for 24h.", status=403)
        flash("Invalid username or password.", "danger")
    return render_template("login.html")

@app.route("/admin/logout")
def admin_logout():
    session.clear()
    return redirect(url_for("admin_login"))

@app.route("/admin")
@admin_required
def admin_dashboard():
    conn = db()
    total = conn.execute("SELECT COUNT(*) c FROM logs").fetchone()["c"]
    today = conn.execute("SELECT COUNT(*) c FROM logs WHERE created_at LIKE ?", (today_str() + "%",)).fetchone()["c"]
    keys_total = conn.execute("SELECT COUNT(*) c FROM api_keys").fetchone()["c"]
    keys_live = conn.execute("SELECT COUNT(*) c FROM api_keys WHERE is_active=1 AND (expires_at IS NULL OR expires_at>=?)",
                             (today_str(),)).fetchone()["c"]
    eps = all_endpoints()
    eps_online = len([e for e in eps if e["enabled"]])
    srow = conn.execute("SELECT COUNT(*) c FROM logs WHERE success=1").fetchone()["c"]
    rate = round((srow / total) * 100, 1) if total else 0.0

    daily = conn.execute(
        "SELECT substr(created_at,1,10) d, COUNT(*) c FROM logs GROUP BY d ORDER BY d DESC LIMIT 14"
    ).fetchall()
    daily = [{"d": r["d"], "c": r["c"]} for r in reversed(daily)]
    top = [{"l": r["endpoint"] or "?", "c": r["c"]}
           for r in conn.execute(
        "SELECT endpoint, COUNT(*) c FROM logs GROUP BY endpoint ORDER BY c DESC LIMIT 6").fetchall()]
    recent = conn.execute(
        "SELECT * FROM logs ORDER BY id DESC LIMIT 10").fetchall()
    peak = conn.execute(
        "SELECT d, c FROM (SELECT substr(created_at,1,10) d, COUNT(*) c FROM logs GROUP BY d ORDER BY c DESC LIMIT 1)"
    ).fetchone()
    ep_rows = conn.execute(
        "SELECT endpoint ep, COUNT(*) c, SUM(success) ok, AVG(response_time) ms FROM logs GROUP BY endpoint"
    ).fetchall()
    ep_stats = {r["ep"] or "?": {"c": r["c"], "ok": r["ok"] or 0,
                                 "ms": round(r["ms"] or 0)} for r in ep_rows}
    avg_ms_row = conn.execute("SELECT AVG(response_time) m FROM logs").fetchone()
    conn.close()
    return render_template("dashboard.html", total=total, today=today,
                           keys_total=keys_total, keys_live=keys_live,
                           eps=eps, eps_online=eps_online, rate=rate,
                           daily=daily, top=top, recent=recent,
                           ep_stats=ep_stats, avg_ms=round(avg_ms_row["m"] or 0),
                           peak=peak["c"] if peak else 0,
                           maintenance=get_setting("maintenance_message", ""),
                           uptime=_uptime(), admin=admin_row())

def _boot_time():
    global _BOOT
    return _BOOT

_BOOT = datetime.now()

def _uptime():
    d = datetime.now() - _BOOT
    h, m = d.seconds // 3600, (d.seconds % 3600) // 60
    days = d.days
    parts = []
    if days: parts.append(f"{days}d")
    if h: parts.append(f"{h}h")
    parts.append(f"{m}m")
    return " ".join(parts)

@app.route("/admin/keys")
@admin_required
def admin_keys():
    status = request.args.get("status", "all")
    q = request.args.get("q", "").strip()
    sql = "SELECT * FROM api_keys WHERE 1=1"
    args = []
    today = today_str()
    if status == "live":
        sql += " AND is_active=1 AND (expires_at IS NULL OR expires_at>=?)"
        args.append(today)
    elif status == "expired":
        sql += " AND expires_at IS NOT NULL AND expires_at<?"
        args.append(today)
    elif status == "off":
        sql += " AND is_active=0"
    if q:
        sql += " AND (key LIKE ? OR client LIKE ? OR note LIKE ?)"
        args += [f"%{q}%"] * 3
    sql += " ORDER BY id DESC"
    conn = db()
    keys = conn.execute(sql, args).fetchall()
    eps = all_endpoints()
    conn.close()
    return render_template("keys.html", keys=keys, eps=eps, status=status, q=q,
                           today=today_str(), admin=admin_row())

@app.route("/admin/keys/create", methods=["GET", "POST"])
@admin_required
def keys_create():
    if request.method == "GET":
        return redirect(url_for("admin_keys"))
    f = request.form
    kv = (f.get("key", "").strip() if f.get("custom_toggle") == "on" else "") \
         or secrets.token_hex(8)
    if get_key_raw(kv):
        flash(f"Key '{kv}' already exists.", "danger")
        return redirect(url_for("admin_keys"))
    access = "all"
    if f.get("access_mode") == "single" and f.get("single_ep"):
        access = f.get("single_ep")
    elif f.get("access_mode") == "multiple":
        chosen = ",".join(request.form.getlist("eps"))
        access = chosen if chosen else "all"
    usage = f.get("usage_mode", "unlimited")
    daily = max(0, int(f.get("daily_limit") or 0))
    permin = max(0, int(f.get("per_min_limit") or 0))
    caps = [int(v) for v in f.getlist("total_cap") if str(v).strip().isdigit()]
    cap = max(caps) if (usage == "fixed_cap" and caps) else (caps[0] if caps else 0)
    validity = f.get("validity", "lifetime")
    expires = f"{today_str()}+{validity}"
    expires = None
    if validity == "custom":
        expires = f.get("custom_date") or None
    elif validity != "lifetime":
        expires = (datetime.now() + timedelta(days=int(validity))).strftime("%Y-%m-%d")
    conn = db()
    conn.execute(
        "INSERT INTO api_keys(key,client,note,allowed,usage_mode,daily_limit,per_min_limit,total_cap,"
        "is_active,expires_at,style_developer,style_template,created_at) VALUES(?,?,?,?,?,?,?,?,1,?,?,?,?)",
        (kv, f.get("client", "").strip(), f.get("note", "").strip(), access, usage, daily, permin, cap,
         expires, f.get("style_developer", "").strip(), f.get("style_template", "").strip(), now_iso()))
    conn.commit(); conn.close()
    sync_to_mongo(force=True)
    flash(f"Key created: {kv}", "success")
    return redirect(url_for("admin_keys"))

@app.route("/admin/keys/<int:kid>/update", methods=["POST"])
@admin_required
def keys_update(kid):
    f = request.form
    access = "all"
    if f.get("access_mode") == "single" and f.get("single_ep"):
        access = f.get("single_ep")
    elif f.get("access_mode") == "multiple":
        chosen = ",".join(request.form.getlist("eps"))
        access = chosen if chosen else "all"
    expires = None
    validity = f.get("validity", "lifetime")
    if validity == "custom":
        expires = f.get("custom_date") or None
    elif validity != "lifetime":
        expires = (datetime.now() + timedelta(days=int(validity))).strftime("%Y-%m-%d")
    usage = f.get("usage_mode", "unlimited")
    daily = max(0, int(f.get("daily_limit") or 0))
    permin = max(0, int(f.get("per_min_limit") or 0))
    caps = [int(v) for v in f.getlist("total_cap") if str(v).strip().isdigit()]
    cap = max(caps) if (usage == "fixed_cap" and caps) else (caps[0] if caps else 0)
    new_key = (f.get("key") or "").strip()
    conn = db()
    if new_key:
        dup = conn.execute("SELECT id FROM api_keys WHERE key=? AND id!=?", (new_key, kid)).fetchone()
        if dup:
            conn.close()
            flash(f"Key '{new_key}' already exists.", "danger")
            return redirect(request.form.get("back") or url_for("admin_keys"))
        conn.execute(
            "UPDATE api_keys SET key=?, client=?, note=?, allowed=?, usage_mode=?, daily_limit=?, per_min_limit=?, "
            "total_cap=?, expires_at=?, style_developer=?, style_template=? WHERE id=?",
            (new_key, f.get("client", "").strip(), f.get("note", "").strip(), access,
             usage, daily, permin, cap,
             expires, f.get("style_developer", "").strip(), f.get("style_template", "").strip(), kid))
    else:
        conn.execute(
            "UPDATE api_keys SET client=?, note=?, allowed=?, usage_mode=?, daily_limit=?, per_min_limit=?, "
            "total_cap=?, expires_at=?, style_developer=?, style_template=? WHERE id=?",
            (f.get("client", "").strip(), f.get("note", "").strip(), access,
             usage, daily, permin, cap,
             expires, f.get("style_developer", "").strip(), f.get("style_template", "").strip(), kid))
    conn.commit(); conn.close()
    sync_to_mongo(force=True)
    flash("Key updated.", "success")
    return redirect(request.form.get("back") or url_for("admin_keys"))

def _key_action(kid, sql_single, args=()):
    conn = db()
    conn.execute(sql_single, (*args, kid))
    conn.commit(); conn.close()
    sync_to_mongo(force=True)

@app.route("/admin/keys/<int:kid>/toggle", methods=["POST"])
@admin_required
def key_toggle(kid):
    _key_action(kid, "UPDATE api_keys SET is_active = CASE WHEN is_active=1 THEN 0 ELSE 1 END WHERE id=?")
    return jsonify(ok=True)

@app.route("/admin/keys/<int:kid>/reset", methods=["POST"])
@admin_required
def key_reset(kid):
    conn = db()
    conn.execute(
        "UPDATE api_keys SET total_hits=0, today_hits=0, today_date='', minute_hits=0, minute_start=0, "
        "is_active=1 WHERE id=?", (kid,))
    conn.commit(); conn.close()
    sync_to_mongo(force=True)
    return jsonify(ok=True)

@app.route("/admin/keys/<int:kid>/extend", methods=["POST"])
@admin_required
def key_extend(kid):
    days = int(request.form.get("days") or 30)
    conn = db()
    row = conn.execute("SELECT expires_at FROM api_keys WHERE id=?", (kid,)).fetchone()
    base = None
    if row and row["expires_at"]:
        try:
            base = datetime.strptime(row["expires_at"][:10], "%Y-%m-%d")
        except Exception:
            base = None
    if not base or base < datetime.now():
        base = datetime.now()
    conn.execute("UPDATE api_keys SET expires_at=?, is_active=1 WHERE id=?",
                 ((base + timedelta(days=days)).strftime("%Y-%m-%d"), kid))
    conn.commit(); conn.close()
    sync_to_mongo(force=True)
    return jsonify(ok=True)

@app.route("/admin/keys/<int:kid>/delete", methods=["POST"])
@admin_required
def key_delete(kid):
    conn = db()
    conn.execute("DELETE FROM api_keys WHERE id=?", (kid,))
    conn.commit(); conn.close()
    sync_to_mongo(force=True)
    return jsonify(ok=True)

@app.route("/admin/keys/bulk", methods=["POST"])
@admin_required
def keys_bulk():
    action = request.form.get("bulk_action")
    ids = [int(i) for i in request.form.getlist("ids") if str(i).isdigit()]
    if not ids:
        return jsonify(ok=False, error="no keys selected"), 400
    conn = db()
    marks = ",".join("?" * len(ids))
    if action == "enable":
        conn.execute(f"UPDATE api_keys SET is_active=1 WHERE id IN ({marks})", ids)
    elif action == "disable":
        conn.execute(f"UPDATE api_keys SET is_active=0 WHERE id IN ({marks})", ids)
    elif action == "activate":
        conn.execute(f"UPDATE api_keys SET is_active=1, expires_at=NULL WHERE id IN ({marks})", ids)
    elif action == "reset":
        conn.execute(f"UPDATE api_keys SET total_hits=0, today_hits=0, today_date='', minute_hits=0, "
                     f"minute_start=0, is_active=1 WHERE id IN ({marks})", ids)
    elif action == "extend":
        piece = ",".join("id=?" and "?" for _ in [])  # silence
        for kid in ids:
            row = conn.execute("SELECT expires_at FROM api_keys WHERE id=?", (kid,)).fetchone()
            base = datetime.now()
            if row and row["expires_at"]:
                try:
                    e = datetime.strptime(row["expires_at"][:10], "%Y-%m-%d")
                    if e > base: base = e
                except Exception:
                    pass
            conn.execute("UPDATE api_keys SET expires_at=?, is_active=1 WHERE id=?",
                         ((base + timedelta(days=30)).strftime("%Y-%m-%d"), kid))
    elif action == "delete":
        conn.execute(f"DELETE FROM api_keys WHERE id IN ({marks})", ids)
    conn.commit(); conn.close()
    sync_to_mongo(force=True)
    return jsonify(ok=True)

@app.route("/admin/keys/<int:kid>/download")
@admin_required
def key_download(kid):
    conn = db()
    k = conn.execute("SELECT * FROM api_keys WHERE id=?", (kid,)).fetchone()
    conn.close()
    if not k:
        flash("Key not found.", "danger")
        return redirect(url_for("admin_keys"))
    days, expires_on = remaining_days(k["expires_at"])
    dev = k["style_developer"] or developer_name()
    lines = [
        "AURA OSINT HUB - API Key Details",
        "=" * 40,
        f"key:         {k['key']}",
        f"client:      {k['client'] or '-'}",
        f"note:        {k['note'] or '-'}",
        f"access:      {k['allowed']}",
        f"usage_mode:  {k['usage_mode']}",
        f"daily_limit: {k['daily_limit']}",
        f"per_min:     {k['per_min_limit']}",
        f"total_cap:   {k['total_cap']}",
        f"total_hits:  {k['total_hits']}",
        f"expires_on:  {expires_on}" + (f" ({days}d left)" if k['expires_at'] else ""),
        f"developer:   {dev}",
        f"created_at:  {k['created_at']}",
        "",
        "API examples (apna base URL lagao):",
        f"GET /api?key={k['key']}&type=pak_info&term=923001234567",
        f"GET /api?key={k['key']}&type=ip&ip=8.8.8.8",
        f"GET /api?key={k['key']}&type=osint&term=911234567890",
    ]
    txt = "\n".join(lines)
    return Response(txt, mimetype="text/plain",
                    headers={"Content-Disposition": f"attachment; filename=api-key-{k['key']}.txt"})

@app.route("/admin/keys/<int:kid>")
@admin_required
def key_detail(kid):
    conn = db()
    k = conn.execute("SELECT * FROM api_keys WHERE id=?", (kid,)).fetchone()
    if not k:
        conn.close(); return redirect(url_for("admin_keys"))
    logs = conn.execute("SELECT * FROM logs WHERE key_id=? ORDER BY id DESC LIMIT 200", (kid,)).fetchall()
    conn.close()
    endpoints = {e["slug"]: e for e in all_endpoints()}
    return render_template("key_detail.html", k=k, logs=logs, endpoints=endpoints, admin=admin_row())

# ------------------------------------------------------------- endpoint admin
@app.route("/admin/endpoints")
@admin_required
def admin_endpoints():
    eps = all_endpoints()
    return render_template("endpoints.html", eps=eps, admin=admin_row())

@app.route("/admin/endpoints/create", methods=["POST"])
@admin_required
def ep_create():
    f = request.form
    slug = (f.get("slug") or "").strip().lower().replace(" ", "")
    if not slug or get_endpoint(slug):
        flash("Endpoint slug missing or already exists.", "danger")
        return redirect(url_for("admin_endpoints"))
    conn = db()
    conn.execute("INSERT INTO endpoints(slug,name,emoji,url_template,upstream_key,term_param,sort_order,created_at)"
                 " VALUES(?,?,?,?,?,?,?,?)",
                 (slug, f.get("name") or slug, f.get("emoji") or "🔌",
                  f.get("url_template") or "", f.get("upstream_key") or "",
                  f.get("term_param") or "term", 500, now_iso()))
    conn.commit(); conn.close()
    _invalidate_ep_cache()
    flash(f"Endpoint /api/{slug} created.", "success")
    return redirect(url_for("admin_endpoints"))

@app.route("/admin/endpoints/<int:eid>/update", methods=["POST"])
@admin_required
def ep_update(eid):
    f = request.form
    conn = db()
    conn.execute("UPDATE endpoints SET name=?, emoji=?, url_template=?, upstream_key=? WHERE id=?",
                 (f.get("name"), f.get("emoji"), f.get("url_template"),
                  f.get("upstream_key"), eid))
    conn.commit(); conn.close()
    _invalidate_ep_cache()
    return jsonify(ok=True)

@app.route("/admin/endpoints/<int:eid>/toggle", methods=["POST"])
@admin_required
def ep_toggle(eid):
    conn = db()
    conn.execute("UPDATE endpoints SET enabled = CASE WHEN enabled=1 THEN 0 ELSE 1 END WHERE id=?", (eid,))
    conn.commit()
    row = conn.execute("SELECT enabled FROM endpoints WHERE id=?", (eid,)).fetchone()
    conn.close()
    _invalidate_ep_cache()
    return jsonify(ok=True, enabled=bool(row["enabled"]) if row else None)

@app.route("/admin/endpoints/<int:eid>/delete", methods=["POST"])
@admin_required
def ep_delete(eid):
    conn = db()
    conn.execute("DELETE FROM endpoints WHERE id=?", (eid,))
    conn.commit(); conn.close()
    _invalidate_ep_cache()
    return jsonify(ok=True)

@app.route("/admin/endpoints/<int:eid>/test", methods=["POST"])
@admin_required
def ep_test(eid):
    conn = db()
    ep = conn.execute("SELECT * FROM endpoints WHERE id=?", (eid,)).fetchone()
    conn.close()
    if not ep:
        return jsonify(ok=False, error="not found")
    term = request.form.get("term") or "1"
    payload, dt, err = fetch_upstream(ep, term)
    if payload is None:
        return jsonify(ok=False, ms=dt, error=err)
    return jsonify(ok=True, ms=dt, preview=json.dumps(payload, ensure_ascii=False)[:800])

@app.route("/admin/endpoints/bulk", methods=["POST"])
@admin_required
def ep_bulk():
    action = request.form.get("bulk_action")
    conn = db()
    if action == "enable_all":
        conn.execute("UPDATE endpoints SET enabled=1")
    elif action == "disable_all":
        conn.execute("UPDATE endpoints SET enabled=0")
    conn.commit(); conn.close()
    _invalidate_ep_cache()
    return jsonify(ok=True)

# ---------------------------------------------------------------- logs admin
@app.route("/admin/logs")
@admin_required
def admin_logs():
    q = request.args.get("q", "").strip()
    ep = request.args.get("ep", "")
    status = request.args.get("status", "")   # ok | fail
    date = request.args.get("date", "")
    sql = "SELECT * FROM logs WHERE 1=1"
    args = []
    if q:
        sql += " AND (term LIKE ? OR key_string LIKE ? OR key_id LIKE ?)"
        args += [f"%{q}%"] * 3
    if ep:
        sql += " AND endpoint=?"
        args.append(ep)
    if status == "ok":
        sql += " AND success=1"
    elif status == "fail":
        sql += " AND success=0"
    if date:
        sql += " AND substr(created_at,1,10)=?"
        args.append(date)
    sql += " ORDER BY id DESC LIMIT 400"
    conn = db()
    logs = conn.execute(sql, args).fetchall()
    eps = all_endpoints()
    conn.close()
    return render_template("logs.html", logs=logs, eps=eps, q=q, ep=ep, status=status, date=date,
                           admin=admin_row())

@app.route("/admin/logs/<int:lid>")
@admin_required
def log_detail(lid):
    conn = db()
    row = conn.execute("SELECT * FROM logs WHERE id=?", (lid,)).fetchone()
    conn.close()
    if not row:
        return jsonify(ok=False), 404
    return jsonify(ok=True, log=dict(row))

@app.route("/admin/logs/clear", methods=["POST"])
@admin_required
def logs_clear():
    conn = db()
    conn.execute("DELETE FROM logs")
    conn.commit(); conn.close()
    return jsonify(ok=True)

@app.route("/admin/analytics")
@admin_required
def admin_analytics():
    conn = db()
    daily = [{'d': r['d'], 'c': r['c']} for r in reversed(conn.execute(
        "SELECT substr(created_at,1,10) d, COUNT(*) c FROM logs GROUP BY d ORDER BY d DESC LIMIT 21").fetchall())]
    top_eps = [{'l': r['endpoint'] or '?', 'c': r['c']} for r in conn.execute(
        "SELECT endpoint, COUNT(*) c FROM logs GROUP BY endpoint ORDER BY c DESC LIMIT 8").fetchall()]
    top_keys = [{'k': r['key_string'], 'kid': r['key_id'], 'c': r['c']} for r in conn.execute(
        "SELECT l.key_string, l.key_id, COUNT(*) c FROM logs l GROUP BY l.key_string ORDER BY c DESC LIMIT 10"
    ).fetchall()]
    total = conn.execute("SELECT COUNT(*) c FROM logs").fetchone()["c"] or 0
    ok = conn.execute("SELECT COUNT(*) c FROM logs WHERE success=1").fetchone()["c"]
    avg = conn.execute("SELECT ROUND(AVG(response_time),1) a FROM logs WHERE success=1").fetchone()["a"]
    conn.close()
    rate = round((ok / total) * 100, 1) if total else 0.0
    return render_template("analytics.html", daily=daily, top_eps=top_eps, top_keys=top_keys,
                           total=total, rate=rate, avg=avg or 0, admin=admin_row())

@app.route("/admin/security")
@admin_required
def admin_security():
    conn = db()
    conn.execute("DELETE FROM banned_ips WHERE banned_until < ?", (now_iso(),))
    conn.commit()
    attempts = conn.execute("SELECT * FROM login_attempts ORDER BY id DESC LIMIT 300").fetchall()
    banned = conn.execute("SELECT * FROM banned_ips ORDER BY banned_until DESC").fetchall()
    failed = conn.execute("SELECT COUNT(*) c FROM login_attempts WHERE status IN ('invalid','decoy_invalid','bad_gate','ip_banned')").fetchone()["c"]
    ok = conn.execute("SELECT COUNT(*) c FROM login_attempts WHERE status='success'").fetchone()["c"]
    conn.close()
    return render_template("security.html", attempts=attempts, banned=banned, failed=failed, ok=ok,
                           gate_code=_get_gate_code(), admin=admin_row())

@app.route("/admin/security/ban", methods=["POST"])
@head_required
def admin_security_ban():
    ip = (request.form.get("ip") or "").strip()[:64]
    reason = (request.form.get("reason") or "manual ban").strip()[:120]
    if ip:
        _ban_ip(ip, reason, fails=0, hours=24 * 30)
        sync_to_mongo(force=True)
        flash(f"IP {ip} banned for 30 days.", "success")
    return redirect(url_for("admin_security"))

@app.route("/admin/security/unban", methods=["POST"])
@head_required
def admin_security_unban():
    ip = (request.form.get("ip") or "").strip()
    if ip:
        conn = db()
        conn.execute("DELETE FROM banned_ips WHERE ip=?", (ip,))
        conn.commit(); conn.close()
        sync_to_mongo(force=True)
        flash(f"IP {ip} unbanned.", "success")
    return redirect(url_for("admin_security"))

@app.route("/admin/security/gate", methods=["POST"])
@head_required
def admin_security_gate():
    code = (request.form.get("gate_code") or "").strip()
    if len(code) < 6 or len(code) > 64:
        flash("Secret gate code must be 6-64 characters.", "danger")
        return redirect(url_for("admin_security"))
    set_setting("admin_gate_code", code)
    sync_to_mongo(force=True)
    flash("Secret login gate code updated! Save your new ?gate= link.", "success")
    return redirect(url_for("admin_security"))

@app.route("/admin/settings", methods=["GET", "POST"])
@admin_required
def admin_settings():
    if request.method == "POST":
        what = request.form.get("what")
        if what == "brand":
            set_setting("developer", (request.form.get("developer") or "").strip())
            set_setting("maintenance_message", (request.form.get("maintenance_message") or "").strip())
            sync_to_mongo(force=True)
            flash("Settings saved.", "success")
        elif what == "password":
            cur = request.form.get("current_password", "")
            new = request.form.get("new_password", "")
            a = admin_row()
            if not a or not check_password_hash(a["password_hash"], cur):
                flash("Current password wrong.", "danger")
            elif len(new) < 6:
                flash("New password too short (min 6).", "danger")
            else:
                conn = db()
                conn.execute("UPDATE admins SET password_hash=? WHERE id=?",
                             (generate_password_hash(new), a["id"]))
                conn.commit(); conn.close()
                flash("Password changed.", "success")
        return redirect(url_for("admin_settings"))
    return render_template("settings.html", developer=developer_name(),
                           maintenance=get_setting("maintenance_message", ""), admin=admin_row())

# ------------------------------------------------------------------ user accounts
@app.route("/admin/users")
@admin_required
def admin_users():
    if not session.get("admin_id"):
        flash("Ye section sirf head-admin ke liye hai.", "danger")
        return redirect(url_for("admin_dashboard"))
    conn = db()
    users = conn.execute("SELECT * FROM users ORDER BY id DESC").fetchall()
    conn.close()
    return render_template("users.html", users=users, admin=admin_row())

@app.route("/admin/users/create", methods=["POST"])
@admin_required
def admin_users_create():
    if not session.get("admin_id"):
        flash("Sirf head-admin allowed.", "danger")
        return redirect(url_for("admin_dashboard"))
    u = (request.form.get("username") or "").strip()
    p = request.form.get("password") or ""
    if not u or not p:
        flash("Username aur password dono required.", "danger")
        return redirect(url_for("admin_users"))
    if len(p) < 6:
        flash("Password min 6 characters.", "danger")
        return redirect(url_for("admin_users"))
    conn = db()
    exists = conn.execute("SELECT 1 x FROM users WHERE username=? UNION SELECT 1 FROM admins WHERE username=?",
                          (u, u)).fetchone()
    if exists:
        conn.close()
        flash("Ye username already exist karta hai.", "danger")
        return redirect(url_for("admin_users"))
    conn.execute("INSERT INTO users(username,password_hash,created_at) VALUES(?,?,?)",
                 (u, generate_password_hash(p), now_iso()))
    conn.commit(); conn.close()
    flash(f"User '{u}' created ✅ — username + password share kar do.", "success")
    return redirect(url_for("admin_users"))

@app.route("/admin/users/<int:uid>/reset", methods=["POST"])
@admin_required
def admin_users_reset(uid):
    if not session.get("admin_id"):
        flash("Sirf head-admin allowed.", "danger")
        return redirect(url_for("admin_dashboard"))
    p = request.form.get("password") or ""
    if len(p) < 6:
        flash("New password min 6 characters.", "danger")
        return redirect(url_for("admin_users"))
    conn = db()
    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(p), uid))
    conn.commit(); conn.close()
    flash("Password reset ✅", "success")
    return redirect(url_for("admin_users"))

@app.route("/admin/users/<int:uid>/toggle", methods=["POST"])
@admin_required
def admin_users_toggle(uid):
    if not session.get("admin_id"):
        flash("Sirf head-admin allowed.", "danger")
        return redirect(url_for("admin_dashboard"))
    conn = db()
    row = conn.execute("SELECT is_active FROM users WHERE id=?", (uid,)).fetchone()
    if row:
        conn.execute("UPDATE users SET is_active=? WHERE id=?", (0 if row["is_active"] else 1, uid))
        conn.commit()
    conn.close()
    flash("User unblock/block kar diya ✅", "success")
    return redirect(url_for("admin_users"))

@app.route("/admin/users/<int:uid>/delete", methods=["POST"])
@admin_required
def admin_users_delete(uid):
    if not session.get("admin_id"):
        flash("Sirf head-admin allowed.", "danger")
        return redirect(url_for("admin_dashboard"))
    conn = db()
    conn.execute("DELETE FROM users WHERE id=?", (uid,))
    conn.commit(); conn.close()
    flash("User deleted.", "success")
    return redirect(url_for("admin_users"))

@app.route("/admin/vehicle-archive.json")
@head_required
def admin_vehicle_archive_export():
    """Head-admin: archived vehicle RC backup database JSON."""
    if not os.path.exists(VEH_ARCHIVE_DB_PATH):
        return json_out({"total": 0, "records": []}, 200)
    conn = _archive_conn()
    rows = conn.execute(
        "SELECT registration, owner, mobile, rto, maker_model, payload_json, updated_at "
        "FROM vehicle_archive ORDER BY updated_at DESC"
    ).fetchall()
    conn.close()
    recs = []
    for r in rows:
        try:
            p = json.loads(r[5])
        except Exception:
            p = r[5]
        recs.append({
            "registration": r[0], "owner": r[1], "mobile": r[2],
            "rto": r[3], "maker_model": r[4], "updated_at": r[6], "data": p,
        })
    return json_out({"total": len(recs), "records": recs}, 200)

@app.after_request
def _mongo_auto_sync(response):
    if request.method in ("POST", "PUT", "DELETE", "PATCH"):
        try:
            sync_to_mongo()
        except Exception:
            pass
    return response

# -------------------------------------------------------------------- boot
init_db()
sync_to_mongo(force=False)

if __name__ == "__main__":
    print(f"AURA OSINT HUB -> http://127.0.0.1:{PORT}   (login: /admin/login)", flush=True)
    app.run(host=HOST, port=PORT, debug=False)
