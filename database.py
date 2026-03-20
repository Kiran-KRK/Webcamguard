"""
╔══════════════════════════════════════════════════════════╗
║         WebcamGuard - Database Module                    ║
║         Handles all SQLite3 database operations          ║
║         Group 11 | CSD 334 Mini Project                  ║
╚══════════════════════════════════════════════════════════╝
"""

import sqlite3
import os
import datetime
import hashlib

# ── Database file location (same folder as app) ───────────
DB_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "webcamguard.db")


# ══════════════════════════════════════════════════════════
#  PASSWORD HASHING
# ══════════════════════════════════════════════════════════
def hash_password(password):
    """Convert plain password to SHA256 hash for secure storage"""
    return hashlib.sha256(password.encode()).hexdigest()


# ══════════════════════════════════════════════════════════
#  DATABASE CREATION
# ══════════════════════════════════════════════════════════
def create_database():
    """
    Creates the SQLite database with all required tables.
    Run this once at app startup.
    """
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # ── Table 1: Users (Login accounts) ───────────────────
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id            INTEGER PRIMARY KEY AUTOINCREMENT,
            username      TEXT    NOT NULL UNIQUE,
            password_hash TEXT    NOT NULL,
            role          TEXT    DEFAULT "user",
            created_at    DATETIME DEFAULT CURRENT_TIMESTAMP,
            last_login    DATETIME
        )
    ''')

    # ── Table 2: Access Logs (Every webcam access event) ──
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS access_logs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            app_name    TEXT    NOT NULL,
            pid         INTEGER,
            file_path   TEXT,
            status      TEXT    NOT NULL,
            threat_level TEXT   DEFAULT "NONE",
            timestamp   DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # ── Table 3: Threat Details (Only threats) ────────────
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS threat_details (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            app_name    TEXT    NOT NULL,
            pid         INTEGER,
            file_path   TEXT,
            threat_type TEXT,
            action_taken TEXT,
            timestamp   DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # ── Table 4: Blocked Apps (Permanent blocklist) ───────
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS blocked_apps (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            app_name    TEXT    NOT NULL UNIQUE,
            reason      TEXT,
            blocked_at  DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # ── Table 5: Whitelisted Apps (Always trusted) ────────
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS whitelist (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            app_name    TEXT    NOT NULL UNIQUE,
            added_by    TEXT,
            added_at    DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # ── Table 6: Settings ─────────────────────────────────
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS settings (
            key         TEXT    PRIMARY KEY,
            value       TEXT    NOT NULL
        )
    ''')

    # ── Insert default users (only if table is empty) ─────
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        default_users = [
            ("Admin",   hash_password("admin123"),    "admin"),
            ("Aditi",   hash_password("aditi@2026"),  "user"),
            ("Akshara", hash_password("akshara@2026"),"user"),
            ("Kiran",   hash_password("kiran@2026"),  "user"),
        ]
        cursor.executemany(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            default_users
        )

    # ── Insert default whitelist (safe apps) ──────────────
    cursor.execute("SELECT COUNT(*) FROM whitelist")
    if cursor.fetchone()[0] == 0:
        safe_apps = [
            ("Teams.exe",           "admin"),
            ("ms-teams.exe",        "admin"),
            ("Zoom.exe",            "admin"),
            ("zoom.exe",            "admin"),
            ("Chrome.exe",          "admin"),
            ("chrome.exe",          "admin"),
            ("firefox.exe",         "admin"),
            ("Firefox.exe",         "admin"),
            ("msedge.exe",          "admin"),
            ("MicrosoftEdge.exe",   "admin"),
            ("obs64.exe",           "admin"),
            ("obs32.exe",           "admin"),
            ("Skype.exe",           "admin"),
            ("Discord.exe",         "admin"),
            ("Slack.exe",           "admin"),
            ("python.exe",          "admin"),
            ("pythonw.exe",         "admin"),
            ("Telegram.exe",        "admin"),
            ("WhatsApp.exe",        "admin"),
            ("WebcamGuard.exe",     "admin"),
            ("WindowsCamera.exe",   "admin"),
            ("Video.UI.exe",        "admin"),
            ("WebexMeetings.exe",   "admin"),
        ]
        cursor.executemany(
            "INSERT INTO whitelist (app_name, added_by) VALUES (?, ?)",
            safe_apps
        )
    else:
        # Update existing DB — add any missing apps
        extra_apps = [
            ("chrome.exe",        "admin"),
            ("msedge.exe",        "admin"),
            ("Telegram.exe",      "admin"),
            ("WhatsApp.exe",      "admin"),
            ("ms-teams.exe",      "admin"),
            ("WindowsCamera.exe", "admin"),
            ("Video.UI.exe",      "admin"),
            ("zoom.exe",          "admin"),
        ]
        for app, added_by in extra_apps:
            try:
                cursor.execute(
                    "INSERT OR IGNORE INTO whitelist (app_name, added_by) VALUES (?, ?)",
                    (app, added_by)
                )
            except Exception:
                pass

    # ── Insert default settings ────────────────────────────
    cursor.execute("SELECT COUNT(*) FROM settings")
    if cursor.fetchone()[0] == 0:
        default_settings = [
            ("auto_block",          "1"),
            ("notifications",       "1"),
            ("log_all_traffic",     "0"),
            ("auto_start_monitor",  "0"),
            ("block_on_threat",     "1"),
            ("scan_interval",       "3"),
        ]
        cursor.executemany(
            "INSERT INTO settings (key, value) VALUES (?, ?)",
            default_settings
        )

    conn.commit()
    conn.close()
    print("✅ WebcamGuard database created successfully!")
    print(f"   Location: {DB_FILE}")


# ══════════════════════════════════════════════════════════
#  USER AUTHENTICATION
# ══════════════════════════════════════════════════════════
def check_login(username, password):
    """Returns True if username + password match database"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id FROM users WHERE username=? AND password_hash=?",
            (username, hash_password(password))
        )
        user = cursor.fetchone()

        # Update last login time if successful
        if user:
            cursor.execute(
                "UPDATE users SET last_login=? WHERE username=?",
                (datetime.datetime.now(), username)
            )
            conn.commit()

        conn.close()
        return user is not None

    except Exception as e:
        print(f"Login error: {e}")
        return False


def update_password(username, old_password, new_password):
    """Update user password"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()

        # Verify old password first
        cursor.execute(
            "SELECT id FROM users WHERE username=? AND password_hash=?",
            (username, hash_password(old_password))
        )
        if not cursor.fetchone():
            conn.close()
            return False, "Current password is incorrect"

        # Update to new password
        cursor.execute(
            "UPDATE users SET password_hash=? WHERE username=?",
            (hash_password(new_password), username)
        )
        conn.commit()
        conn.close()
        return True, "Password updated successfully"

    except Exception as e:
        return False, str(e)

# Alias for compatibility
change_password = update_password


# ══════════════════════════════════════════════════════════
#  ACCESS LOG OPERATIONS
# ══════════════════════════════════════════════════════════
def save_access_log(app_name, pid, file_path, status, threat_level="NONE"):
    """Save every webcam access event to database"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO access_logs
               (app_name, pid, file_path, status, threat_level)
               VALUES (?, ?, ?, ?, ?)""",
            (app_name, pid, file_path, status, threat_level)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Save log error: {e}")


def get_all_logs(limit=100):
    """Get recent access logs"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            """SELECT app_name, pid, file_path, status, threat_level, timestamp
               FROM access_logs
               ORDER BY id DESC
               LIMIT ?""",
            (limit,)
        )
        rows = cursor.fetchall()
        conn.close()
        return rows
    except Exception as e:
        print(f"Get logs error: {e}")
        return []


def get_logs_by_status(status):
    """Get logs filtered by status (SAFE / THREAT)"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM access_logs WHERE status=? ORDER BY id DESC",
            (status,)
        )
        rows = cursor.fetchall()
        conn.close()
        return rows
    except Exception as e:
        return []


# ══════════════════════════════════════════════════════════
#  THREAT OPERATIONS
# ══════════════════════════════════════════════════════════
def save_threat(app_name, pid, file_path, threat_type, action_taken):
    """Save detected threat details"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            """INSERT INTO threat_details
               (app_name, pid, file_path, threat_type, action_taken)
               VALUES (?, ?, ?, ?, ?)""",
            (app_name, pid, file_path, threat_type, action_taken)
        )
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Save threat error: {e}")


def get_all_threats():
    """Get all recorded threats"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT * FROM threat_details ORDER BY id DESC"
        )
        rows = cursor.fetchall()
        conn.close()
        return rows
    except Exception as e:
        return []


def get_threat_count():
    """Get total number of threats detected"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM threat_details")
        count = cursor.fetchone()[0]
        conn.close()
        return count
    except Exception as e:
        return 0


# ══════════════════════════════════════════════════════════
#  WHITELIST OPERATIONS
# ══════════════════════════════════════════════════════════
def get_whitelist():
    """Get all whitelisted (trusted) apps"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("SELECT app_name FROM whitelist")
        apps = [row[0] for row in cursor.fetchall()]
        conn.close()
        return apps
    except Exception as e:
        return []


def add_to_whitelist(app_name, added_by="user"):
    """Add app to trusted whitelist"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR IGNORE INTO whitelist (app_name, added_by) VALUES (?, ?)",
            (app_name, added_by)
        )
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        return False


def remove_from_whitelist(app_name):
    """Remove app from whitelist"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM whitelist WHERE app_name=?", (app_name,))
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        return False


def is_whitelisted(app_name):
    """Check if app is in whitelist (case-insensitive)"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id FROM whitelist WHERE LOWER(app_name)=LOWER(?)",
            (app_name,)
        )
        result = cursor.fetchone()
        conn.close()
        return result is not None
    except Exception as e:
        return False


# ══════════════════════════════════════════════════════════
#  BLOCKED APPS OPERATIONS
# ══════════════════════════════════════════════════════════
def add_to_blocklist(app_name, reason="Manual block"):
    """Permanently block an app"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR IGNORE INTO blocked_apps (app_name, reason) VALUES (?, ?)",
            (app_name, reason)
        )
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        return False


def is_blocked(app_name):
    """Check if app is permanently blocked"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id FROM blocked_apps WHERE app_name=?", (app_name,)
        )
        result = cursor.fetchone()
        conn.close()
        return result is not None
    except Exception as e:
        return False


# ══════════════════════════════════════════════════════════
#  SETTINGS OPERATIONS
# ══════════════════════════════════════════════════════════
def get_setting(key):
    """Get a setting value by key"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM settings WHERE key=?", (key,))
        result = cursor.fetchone()
        conn.close()
        return result[0] if result else None
    except Exception as e:
        return None


def update_setting(key, value):
    """Update a setting value"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
            (key, str(value))
        )
        conn.commit()
        conn.close()
        return True
    except Exception as e:
        return False


# ══════════════════════════════════════════════════════════
#  STATISTICS
# ══════════════════════════════════════════════════════════
def get_statistics():
    """Get overall app statistics"""
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM access_logs")
        total_scans = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM access_logs WHERE status='SAFE'")
        safe_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM threat_details")
        threat_count = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM blocked_apps")
        blocked_count = cursor.fetchone()[0]

        conn.close()
        return {
            "total_scans":   total_scans,
            "safe_count":    safe_count,
            "threat_count":  threat_count,
            "blocked_count": blocked_count,
        }
    except Exception as e:
        return {}


# ══════════════════════════════════════════════════════════
#  RUN DIRECTLY TO CREATE DATABASE
# ══════════════════════════════════════════════════════════
if __name__ == "__main__":
    create_database()
    print("\n📋 Default Login Credentials:")
    print("   Admin   / admin123")
    print("   Aditi   / aditi@2026")
    print("   Akshara / akshara@2026")
    print("   Kiran   / kiran@2026")