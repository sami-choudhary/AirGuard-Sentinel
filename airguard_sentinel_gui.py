#!/usr/bin/env python3
import os
import sys
import argparse
import csv
import json
import time
import queue
import sqlite3
import hashlib
import secrets
import threading
import subprocess
import tkinter as tk
import urllib.error
import urllib.parse
import urllib.request
from tkinter import ttk, messagebox, simpledialog
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "airguard.db")
LIVE_AP_TIMEOUT_SECONDS = 15

# Scapy is only needed on the machine that actually has the wireless adapter.
try:
    from scapy.all import sniff, Dot11, Dot11Beacon, Dot11Elt, RadioTap
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    from scapy.all import Dot11Deauth, sendp
    DEAUTH_AVAILABLE = True
except ImportError:
    DEAUTH_AVAILABLE = False


# ---------------------------------------------------------------------------
# Password hashing (stdlib only - PBKDF2, no external dependency needed)
# ---------------------------------------------------------------------------
def hash_password(password: str, salt: bytes = None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    return salt.hex(), digest.hex()


def verify_password(password: str, salt_hex: str, digest_hex: str) -> bool:
    salt = bytes.fromhex(salt_hex)
    _, test_digest = hash_password(password, salt)
    return secrets.compare_digest(test_digest, digest_hex)


# ---------------------------------------------------------------------------
# Database layer
# ---------------------------------------------------------------------------
class Database:
    def __init__(self, path=DB_PATH):
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.lock = threading.Lock()
        self._init_schema()
        self._ensure_default_admin()

    def _init_schema(self):
        c = self.conn.cursor()
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            salt TEXT NOT NULL,
            pw_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS trusted_aps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ssid TEXT NOT NULL,
            bssid TEXT NOT NULL UNIQUE,
            channel INTEGER,
            encryption TEXT,
            vendor_oui TEXT,
            rssi_min INTEGER DEFAULT -90,
            rssi_max INTEGER DEFAULT -30,
            notes TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS whitelist (
            bssid TEXT PRIMARY KEY,
            reason TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS observed_aps (
            bssid TEXT PRIMARY KEY,
            ssid TEXT,
            channel INTEGER,
            encryption TEXT,
            vendor_oui TEXT,
            rssi INTEGER,
            score INTEGER,
            reasons TEXT,
            first_seen TEXT,
            last_seen TEXT
        );
        CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            bssid TEXT NOT NULL,
            ssid TEXT,
            score INTEGER,
            reasons TEXT,
            status TEXT DEFAULT 'open',   -- open, whitelisted, confirmed_rogue
            created_at TEXT NOT NULL,
            updated_at TEXT
        );
        CREATE TABLE IF NOT EXISTS actions_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_id INTEGER,
            admin_user TEXT,
            action TEXT,
            justification TEXT,
            timestamp TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        """)
        columns = {row[1] for row in c.execute("PRAGMA table_info(users)")}
        for column, definition in (
            ("display_name", "TEXT NOT NULL DEFAULT ''"),
            ("email", "TEXT NOT NULL DEFAULT ''"),
            ("phone", "TEXT NOT NULL DEFAULT ''"),
        ):
            if column not in columns:
                c.execute(f"ALTER TABLE users ADD COLUMN {column} {definition}")
        self.conn.commit()

    def _ensure_default_admin(self):
        c = self.conn.cursor()
        c.execute("SELECT COUNT(*) FROM users")
        if c.fetchone()[0] == 0:
            salt, pw_hash = hash_password("admin123")
            c.execute(
                "INSERT INTO users (username, salt, pw_hash, role, created_at) VALUES (?,?,?,?,?)",
                ("admin", salt, pw_hash, "admin", datetime.utcnow().isoformat()),
            )
            self.conn.commit()

    # --- users ---
    def get_user(self, username):
        c = self.conn.cursor()
        c.execute("SELECT username, salt, pw_hash, role FROM users WHERE username=?", (username,))
        return c.fetchone()

    def get_user_profile(self, username):
        c = self.conn.cursor()
        c.execute(
            "SELECT username, display_name, email, phone, role FROM users WHERE username=?",
            (username,),
        )
        return c.fetchone()

    def update_user_profile(self, current_username, new_username, display_name, email, phone, new_password=None):
        values = [new_username, display_name, email, phone]
        query = "UPDATE users SET username=?, display_name=?, email=?, phone=?"
        if new_password:
            salt, pw_hash = hash_password(new_password)
            query += ", salt=?, pw_hash=?"
            values.extend((salt, pw_hash))
        query += " WHERE username=?"
        values.append(current_username)
        with self.lock:
            try:
                cursor = self.conn.execute(query, values)
                self.conn.commit()
            except sqlite3.IntegrityError as exc:
                self.conn.rollback()
                raise ValueError("That username is already in use.") from exc
        if cursor.rowcount != 1:
            raise ValueError("User profile was not found.")

    def change_password(self, username, new_password):
        salt, pw_hash = hash_password(new_password)
        with self.lock:
            self.conn.execute("UPDATE users SET salt=?, pw_hash=? WHERE username=?", (salt, pw_hash, username))
            self.conn.commit()

    def add_user(self, username, password, role="admin"):
        salt, pw_hash = hash_password(password)
        with self.lock:
            self.conn.execute(
                "INSERT INTO users (username, salt, pw_hash, role, created_at) VALUES (?,?,?,?,?)",
                (username, salt, pw_hash, role, datetime.utcnow().isoformat()),
            )
            self.conn.commit()

    # --- trusted APs ---
    def add_trusted_ap(self, ssid, bssid, channel, encryption, vendor_oui, rssi_min=-90, rssi_max=-30, notes=""):
        with self.lock:
            self.conn.execute(
                """INSERT OR REPLACE INTO trusted_aps
                   (ssid, bssid, channel, encryption, vendor_oui, rssi_min, rssi_max, notes, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (ssid, bssid.lower(), channel, encryption, vendor_oui, rssi_min, rssi_max, notes,
                 datetime.utcnow().isoformat()),
            )
            self.conn.commit()

    def delete_trusted_ap(self, bssid):
        with self.lock:
            self.conn.execute("DELETE FROM trusted_aps WHERE bssid=?", (bssid.lower(),))
            self.conn.commit()

    def all_trusted_aps(self):
        c = self.conn.cursor()
        c.execute("SELECT ssid, bssid, channel, encryption, vendor_oui, rssi_min, rssi_max FROM trusted_aps")
        return c.fetchall()

    def trusted_by_ssid(self, ssid):
        c = self.conn.cursor()
        c.execute("SELECT ssid, bssid, channel, encryption, vendor_oui, rssi_min, rssi_max "
                   "FROM trusted_aps WHERE lower(trim(ssid))=lower(trim(?))", (ssid,))
        return c.fetchall()

    # --- whitelist ---
    def whitelist_add(self, bssid, reason):
        with self.lock:
            self.conn.execute("INSERT OR REPLACE INTO whitelist (bssid, reason, created_at) VALUES (?,?,?)",
                               (bssid.lower(), reason, datetime.utcnow().isoformat()))
            self.conn.commit()

    def is_whitelisted(self, bssid):
        c = self.conn.cursor()
        c.execute("SELECT 1 FROM whitelist WHERE bssid=?", (bssid.lower(),))
        return c.fetchone() is not None

    # --- observed APs ---
    def upsert_observed(self, ap, score, reasons):
        now = datetime.utcnow().isoformat()
        with self.lock:
            c = self.conn.cursor()
            c.execute("SELECT first_seen FROM observed_aps WHERE bssid=?", (ap["bssid"],))
            row = c.fetchone()
            first_seen = row[0] if row else now
            c.execute(
                """INSERT OR REPLACE INTO observed_aps
                   (bssid, ssid, channel, encryption, vendor_oui, rssi, score, reasons, first_seen, last_seen)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (ap["bssid"], ap["ssid"], ap["channel"], ap["encryption"], ap["vendor_oui"],
                 ap["rssi"], score, json.dumps(reasons), first_seen, now),
            )
            self.conn.commit()

    def all_observed(self):
        c = self.conn.cursor()
        c.execute("SELECT bssid, ssid, channel, encryption, vendor_oui, rssi, score, reasons, last_seen "
                   "FROM observed_aps ORDER BY score DESC")
        return c.fetchall()

    # --- incidents ---
    def open_incident_for_bssid(self, bssid):
        c = self.conn.cursor()
        c.execute(
            "SELECT id FROM incidents WHERE bssid=? "
            "AND status IN ('open', 'confirmed_rogue') "
            "ORDER BY created_at DESC LIMIT 1",
            (bssid,),
        )
        return c.fetchone()

    def create_incident(self, bssid, ssid, score, reasons):
        now = datetime.utcnow().isoformat()
        with self.lock:
            self.conn.execute("BEGIN IMMEDIATE")
            existing = self.conn.execute(
                "SELECT id FROM incidents WHERE bssid=? "
                "AND status IN ('open', 'confirmed_rogue') "
                "ORDER BY created_at DESC LIMIT 1",
                (bssid,),
            ).fetchone()
            if existing:
                self.conn.rollback()
                return None
            cursor = self.conn.execute(
                "INSERT INTO incidents (bssid, ssid, score, reasons, status, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (bssid, ssid, score, json.dumps(reasons), "open", now, now),
            )
            self.conn.commit()
            return cursor.lastrowid

    def all_incidents(self):
        c = self.conn.cursor()
        c.execute("SELECT id, bssid, ssid, score, reasons, status, created_at, updated_at "
                   "FROM incidents ORDER BY created_at DESC")
        return c.fetchall()

    def update_incident_status(self, incident_id, status):
        with self.lock:
            self.conn.execute("UPDATE incidents SET status=?, updated_at=? WHERE id=?",
                               (status, datetime.utcnow().isoformat(), incident_id))
            self.conn.commit()

    def delete_incident(self, incident_id):
        with self.lock:
            self.conn.execute("DELETE FROM actions_log WHERE incident_id=?", (incident_id,))
            cursor = self.conn.execute("DELETE FROM incidents WHERE id=?", (incident_id,))
            self.conn.commit()
        return cursor.rowcount == 1

    def log_action(self, incident_id, admin_user, action, justification):
        with self.lock:
            self.conn.execute(
                "INSERT INTO actions_log (incident_id, admin_user, action, justification, timestamp) "
                "VALUES (?,?,?,?,?)",
                (incident_id, admin_user, action, justification, datetime.utcnow().isoformat()),
            )
            self.conn.commit()

    def actions_for_incident(self, incident_id):
        c = self.conn.cursor()
        c.execute("SELECT admin_user, action, justification, timestamp FROM actions_log "
                   "WHERE incident_id=? ORDER BY timestamp", (incident_id,))
        return c.fetchall()

    def get_setting(self, key, default=""):
        c = self.conn.cursor()
        c.execute("SELECT value FROM settings WHERE key=?", (key,))
        row = c.fetchone()
        return row[0] if row else default

    def set_setting(self, key, value):
        with self.lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                (key, value),
            )
            self.conn.commit()


# ---------------------------------------------------------------------------
# Detection engine - deterministic rule-based scoring (no AI/ML, per spec)
# ---------------------------------------------------------------------------
class DetectionEngine:
    WEIGHTS = {
        "ssid_match_bssid_unknown": 40,
        "encryption_downgrade": 30,
        "vendor_oui_mismatch": 15,
        "channel_anomaly": 10,
        "strong_signal": 5,
    }
    ENC_RANK = {"OPEN": 0, "WEP": 1, "WPA": 2, "WPA2": 3, "WPA2/PSK": 3, "WPA3": 4}

    @classmethod
    def _enc_rank(cls, enc_str):
        if not enc_str:
            return 0
        enc_str = enc_str.upper()
        for key, rank in sorted(cls.ENC_RANK.items(), key=lambda x: -x[1]):
            if key in enc_str:
                return rank
        return 0

    @classmethod
    def score(cls, observed, trusted_matches):
        """observed: dict with ssid/bssid/channel/encryption/vendor_oui/rssi
           trusted_matches: list of trusted_aps rows with the same SSID"""
        score = 0
        reasons = []
        if not trusted_matches:
            return 0, ["No trusted baseline for this SSID"]

        observed_bssid = observed["bssid"].strip().lower()
        trusted_bssids = {t[1].strip().lower() for t in trusted_matches}
        if observed_bssid not in trusted_bssids:
            score += cls.WEIGHTS["ssid_match_bssid_unknown"]
            reasons.append("Trusted SSID broadcast from an unregistered BSSID (possible Evil Twin)")

            ref = trusted_matches[0]  # (ssid, bssid, channel, encryption, vendor_oui, rssi_min, rssi_max)
            if cls._enc_rank(observed["encryption"]) < cls._enc_rank(ref[3]):
                score += cls.WEIGHTS["encryption_downgrade"]
                reasons.append(f"Encryption downgraded vs baseline ({ref[3]} -> {observed['encryption']})")

            if (observed["vendor_oui"] and ref[4]
                    and observed["vendor_oui"].strip().upper() != ref[4].strip().upper()):
                score += cls.WEIGHTS["vendor_oui_mismatch"]
                reasons.append(f"Unexpected vendor OUI ({observed['vendor_oui']} vs baseline {ref[4]})")

            if observed["channel"] != ref[2]:
                score += cls.WEIGHTS["channel_anomaly"]
                reasons.append(f"Channel anomaly ({observed['channel']} vs baseline {ref[2]})")

            if observed["rssi"] is not None and ref[6] is not None and observed["rssi"] > ref[6] + 15:
                score += cls.WEIGHTS["strong_signal"]
                reasons.append("Unusually strong signal vs baseline (possible nearby rogue hardware)")

        return score, reasons

    @staticmethod
    def classify(score):
        if score > 50:
            return "HIGH RISK"
        if score >= 31:
            return "SUSPICIOUS"
        return "LOW / UNKNOWN"


# ---------------------------------------------------------------------------
# Interface discovery / monitor-mode control
# ---------------------------------------------------------------------------
def parse_iw_dev_output(text):
    """Parse `iw dev` output into a list of {phy, interface, addr, type}.
    Skips 'Unnamed/non-netdev interface' blocks (e.g. P2P-device), which
    aren't real capture-capable interfaces."""
    interfaces = []
    phy_label = None
    current = None

    def flush():
        nonlocal current
        if current:
            interfaces.append(current)
        current = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("phy#"):
            flush()
            phy_label = line
            continue
        if line.startswith("Interface "):
            flush()
            current = {"phy": phy_label, "interface": line.split("Interface", 1)[1].strip(),
                       "addr": None, "type": None}
            continue
        if line.startswith("Unnamed/non-netdev interface"):
            flush()
            continue
        if current is not None:
            if line.startswith("addr "):
                current["addr"] = line.split("addr", 1)[1].strip()
            elif line.startswith("type "):
                current["type"] = line.split("type", 1)[1].strip()
    flush()
    return interfaces


def list_wireless_interfaces():
    """Returns parsed interfaces, or raises RuntimeError with a readable message."""
    try:
        result = subprocess.run(["iw", "dev"], capture_output=True, text=True, timeout=5)
    except FileNotFoundError:
        raise RuntimeError("'iw' command not found. Install it with: sudo apt install iw")
    except Exception as e:
        raise RuntimeError(f"Failed to run 'iw dev': {e}")
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or "iw dev failed")
    return parse_iw_dev_output(result.stdout)


def set_monitor_mode(iface: str):
    """Switch iface into monitor mode in place (same interface, retyped - no
    new virtual interface is created). Tells NetworkManager to stop managing
    it first so it doesn't silently revert the change; scoped to just this
    interface so other connections (e.g. your laptop's internal Wi-Fi on a
    different interface) are left alone."""
    try:
        subprocess.run(["nmcli", "device", "set", iface, "managed", "no"],
                       capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass  # NetworkManager is optional; the interface can still be retyped.
    errors = []
    steps = [
        ["ip", "link", "set", iface, "down"],
        ["iw", "dev", iface, "set", "type", "monitor"],
        ["ip", "link", "set", iface, "up"],
    ]
    for step in steps:
        try:
            r = subprocess.run(step, capture_output=True, text=True, timeout=5)
        except FileNotFoundError:
            raise RuntimeError(f"`{step[0]}` command not found. Install it and try again.")
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"`{' '.join(step)}` timed out.")
        if r.returncode != 0:
            errors.append(f"`{' '.join(step)}` failed: {r.stderr.strip()}")
    if errors:
        raise RuntimeError("; ".join(errors))


def set_managed_mode(iface: str):
    """Restore iface to normal managed mode and hand it back to NetworkManager."""
    errors = []
    steps = [
        ["ip", "link", "set", iface, "down"],
        ["iw", "dev", iface, "set", "type", "managed"],
        ["ip", "link", "set", iface, "up"],
    ]
    for step in steps:
        try:
            r = subprocess.run(step, capture_output=True, text=True, timeout=5)
        except FileNotFoundError:
            raise RuntimeError(f"`{step[0]}` command not found. Install it and try again.")
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"`{' '.join(step)}` timed out.")
        if r.returncode != 0:
            errors.append(f"`{' '.join(step)}` failed: {r.stderr.strip()}")
    try:
        subprocess.run(["nmcli", "device", "set", iface, "managed", "yes"],
                       capture_output=True, text=True, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        pass  # NetworkManager is optional.
    if errors:
        raise RuntimeError("; ".join(errors))


# ---------------------------------------------------------------------------
# Channel hopper - without this, the adapter sits on whatever channel it was
# last left on and will only ever see beacons from APs on that one channel.
# airodump-ng does this hopping for you automatically; raw scapy sniff() does
# not, so we have to drive it ourselves with `iw dev <iface> set channel N`.
# ---------------------------------------------------------------------------
class ChannelHopper(threading.Thread):
    def __init__(self, iface, stop_event: threading.Event, channels=None, dwell=0.4):
        super().__init__(daemon=True)
        self.iface = iface
        self.stop_event = stop_event
        self.channels = channels or list(range(1, 14))  # 2.4GHz 1-13
        self.dwell = dwell
        self.last_error = None
        self.paused = threading.Event()

    def run(self):
        i = 0
        while not self.stop_event.is_set():
            if self.paused.is_set():
                time.sleep(0.2)
                continue
            ch = self.channels[i % len(self.channels)]
            try:
                subprocess.run(["iw", "dev", self.iface, "set", "channel", str(ch)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=2)
            except Exception as e:
                self.last_error = str(e)
            i += 1
            time.sleep(self.dwell)


class ScannerThread(threading.Thread):
    def __init__(self, iface, out_queue: queue.Queue, stop_event: threading.Event):
        super().__init__(daemon=True)
        self.iface = iface
        self.out_queue = out_queue
        self.stop_event = stop_event
        self.packet_count = 0
        self.beacon_count = 0

    def run(self):
        if SCAPY_AVAILABLE:
            self._run_real()
        else:
            self._run_simulation()

    def _parse_beacon(self, pkt):
        try:
            if not pkt.haslayer(Dot11Beacon):
                return None
            bssid = pkt[Dot11].addr2
            if not bssid:
                return None
            stats = pkt[Dot11Beacon].network_stats()
            ssid = stats.get("ssid") or "<hidden>"
            channel = stats.get("channel")
            crypto = stats.get("crypto")
            encryption = "/".join(sorted(crypto)) if crypto else "OPEN"
            rssi = None
            if pkt.haslayer(RadioTap):
                rssi = getattr(pkt[RadioTap], "dBm_AntSignal", None)
            return {
                "ssid": ssid,
                "bssid": bssid.lower(),
                "channel": channel,
                "encryption": encryption,
                "vendor_oui": bssid.upper()[:8],
                "rssi": rssi,
            }
        except Exception:
            return None

    def _run_real(self):
        def handle(pkt):
            self.packet_count += 1
            if self.stop_event.is_set():
                return True  # stops sniff()
            ap = self._parse_beacon(pkt)
            if ap:
                self.beacon_count += 1
                self.out_queue.put(ap)

        try:
            sniff(iface=self.iface, prn=handle, store=False,
                  stop_filter=lambda p: self.stop_event.is_set())
        except Exception as e:
            self.out_queue.put({"__error__": str(e)})

    def _run_simulation(self):
        """Used only when scapy / a real adapter isn't available, e.g. for
        demoing the GUI logic. Feeds a trusted AP plus an evil twin."""
        import random
        demo_aps = [
            {"ssid": "Riphah-WiFi", "bssid": "aa:bb:cc:11:22:33", "channel": 6,
             "encryption": "WPA2", "vendor_oui": "AA:BB:CC", "rssi": -45},
            {"ssid": "Riphah-WiFi", "bssid": "de:ad:be:ef:00:01", "channel": 11,
             "encryption": "OPEN", "vendor_oui": "DE:AD:BE", "rssi": -30},
        ]
        i = 0
        while not self.stop_event.is_set():
            ap = dict(demo_aps[i % len(demo_aps)])
            ap["rssi"] += random.randint(-3, 3)
            self.out_queue.put(ap)
            i += 1
            time.sleep(1.5)


def send_discord_webhook(webhook_url, content):
    parsed = urllib.parse.urlparse(webhook_url)
    if parsed.scheme != "https" or parsed.netloc not in {
        "discord.com",
        "discordapp.com",
        "canary.discord.com",
    } or not parsed.path.startswith("/api/webhooks/"):
        raise ValueError("Webhook URL must be an HTTPS Discord webhook URL.")

    payload = json.dumps({"content": content}).encode("utf-8")
    request = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "AirGuard-Sentinel/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        if response.status not in (200, 204):
            raise RuntimeError(f"Discord returned HTTP {response.status}.")


class BackgroundMonitor:
    def __init__(self, db, iface):
        self.db = db
        self.iface = iface
        self.stop_event = threading.Event()
        self.scan_queue = queue.Queue()
        self.scanner = ScannerThread(iface, self.scan_queue, self.stop_event)
        self.hopper = ChannelHopper(iface, self.stop_event)

    def run(self):
        if not SCAPY_AVAILABLE:
            raise RuntimeError("Scapy is required for background monitoring.")
        if os.geteuid() != 0:
            raise RuntimeError("Background packet capture must be run as root.")

        self.scanner.start()
        self.hopper.start()
        webhook_enabled = self.db.get_setting("discord_alerts_enabled", "0") == "1"
        print(f"AirGuard background monitor started on {self.iface}.")
        print("Press Ctrl+C to stop. Dashboard remains available for response actions.")
        if not webhook_enabled:
            print("Discord alerts are disabled; configure them in the dashboard first.")

        try:
            while not self.stop_event.is_set():
                self._process_queue()
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nStopping background monitor...")
        finally:
            self.stop_event.set()
            self.scanner.join(timeout=3)
            self.hopper.join(timeout=3)

    def _process_queue(self):
        while not self.scan_queue.empty():
            ap = self.scan_queue.get_nowait()
            if "__error__" in ap:
                print(f"Scanner error: {ap['__error__']}", file=sys.stderr)
                self.stop_event.set()
                return

            ap["ssid"] = (ap.get("ssid") or "<hidden>").strip()
            ap["bssid"] = ap["bssid"].strip().lower()
            ap["vendor_oui"] = (ap.get("vendor_oui") or "").strip().upper()
            if self.db.is_whitelisted(ap["bssid"]):
                score, reasons = 0, ["Whitelisted by administrator"]
            else:
                score, reasons = DetectionEngine.score(
                    ap, self.db.trusted_by_ssid(ap["ssid"])
                )
            self.db.upsert_observed(ap, score, reasons)

            if score >= 31 and not self.db.is_whitelisted(ap["bssid"]):
                if not self.db.open_incident_for_bssid(ap["bssid"]):
                    incident_id = self.db.create_incident(
                        ap["bssid"], ap["ssid"], score, reasons
                    )
                    if incident_id is not None:
                        self._notify_discord(incident_id, ap, score, reasons)

    def _notify_discord(self, incident_id, ap, score, reasons):
        if self.db.get_setting("discord_alerts_enabled", "0") != "1":
            return
        webhook_url = self.db.get_setting("discord_webhook_url")
        if not webhook_url:
            return
        content = (
            "🚨 **AirGuard Sentinel background incident**\n"
            f"SSID: `{ap['ssid']}`\n"
            f"BSSID: `{ap['bssid']}`\n"
            f"Risk score: **{score}**\n"
            f"Reasons: {'; '.join(reasons)}\n"
            f"Incident ID: `{incident_id}`\n"
            "Open the AirGuard dashboard to review and respond."
        )
        try:
            send_discord_webhook(webhook_url, content)
            print(f"Discord alert sent for incident {incident_id}.")
        except (OSError, RuntimeError, ValueError, urllib.error.URLError) as exc:
            print(f"Discord alert failed: {exc}", file=sys.stderr)


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class LoginWindow(tk.Tk):
    def __init__(self, db: Database, on_success):
        super().__init__()
        self.db = db
        self.on_success = on_success
        self.title("AIRGUARD SENTINEL - Admin Login")
        self.geometry("520x390")
        self.resizable(False, False)
        self.update_idletasks()
        self._center_window()
        self.configure(bg="#0b1220")
        self.option_add("*Background", "#111c2f")
        self.option_add("*Foreground", "#e6edf7")

        tk.Label(self, text="◆  AIRGUARD SENTINEL", fg="#36d1c4", bg="#0b1220",
                 font=("Segoe UI", 18, "bold")).pack(pady=(28, 2))
        tk.Label(self, text="SECURE ADMINISTRATION CONSOLE", fg="#91a4bd", bg="#0b1220",
                 font=("Segoe UI", 9, "bold")).pack(pady=(0, 24))

        form = tk.Frame(self, bg="#111c2f", padx=24, pady=18)
        form.pack(fill="x", padx=28)
        tk.Label(form, text="USERNAME", fg="#91a4bd", bg="#111c2f",
                 font=("Segoe UI", 8, "bold")).grid(row=0, column=0, sticky="w", pady=5)
        self.user_var = tk.StringVar(value="admin")
        tk.Entry(form, textvariable=self.user_var, width=28, relief="flat",
                 bg="#17243a", fg="#e6edf7", insertbackground="#36d1c4").grid(row=0, column=1, pady=5)

        tk.Label(form, text="PASSWORD", fg="#91a4bd", bg="#111c2f",
                 font=("Segoe UI", 8, "bold")).grid(row=1, column=0, sticky="w", pady=5)
        self.pass_var = tk.StringVar()
        tk.Entry(form, textvariable=self.pass_var, show="*", width=28, relief="flat",
                 bg="#17243a", fg="#e6edf7", insertbackground="#36d1c4").grid(row=1, column=1, pady=5)

        tk.Button(self, text="LOG IN", command=self.try_login, bg="#36d1c4",
                  fg="#0b1220", font=("Segoe UI", 10, "bold"), width=20,
                  relief="flat", padx=10, pady=8).pack(pady=20)
        tk.Label(self, text="Default: admin / admin123  ·  change after first login",
                  fg="#637894", bg="#0b1220", font=("Segoe UI", 8)).pack()

        self.bind("<Return>", lambda e: self.try_login())

    def _center_window(self):
        width, height = 520, 390
        x = max((self.winfo_screenwidth() - width) // 2, 0)
        y = max((self.winfo_screenheight() - height) // 2, 0)
        self.geometry(f"{width}x{height}+{x}+{y}")

    def try_login(self):
        user_row = self.db.get_user(self.user_var.get().strip())
        if not user_row:
            messagebox.showerror("Login failed", "Unknown user.")
            return
        username, salt, pw_hash, role = user_row
        if verify_password(self.pass_var.get(), salt, pw_hash):
            self.destroy()
            self.on_success(username, role)
        else:
            messagebox.showerror("Login failed", "Incorrect password.")


class MainApp(tk.Tk):
    COLORS = {
        "background": "#0b1220",
        "surface": "#111c2f",
        "surface_alt": "#17243a",
        "border": "#263957",
        "text": "#e6edf7",
        "muted": "#91a4bd",
        "accent": "#36d1c4",
        "blue": "#4b8cff",
        "danger": "#ff6577",
        "warning": "#f4b860",
        "success": "#39c98a",
    }
    RISK_COLORS = {
        "HIGH RISK": "#7f293b",
        "SUSPICIOUS": "#795523",
        "LOW / UNKNOWN": "#1d5b4b",
    }

    def __init__(self, db: Database, admin_user: str):
        super().__init__()
        self.db = db
        self.admin_user = admin_user
        self.title(f"AIRGUARD SENTINEL - logged in as {admin_user}")
        self.geometry("1360x820")
        self.minsize(1000, 620)

        self.scan_queue = queue.Queue()
        self.discord_result_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.scanner_thread = None
        self.hopper_thread = None
        self.response_timer_active = set()
        self.deauth_stop_events = {}
        self.selected_iface_info = None  # dict from list_wireless_interfaces()

        self._build_ui()
        self._fit_main_window()
        self._refresh_trusted_table()
        self._refresh_live_table()
        self._refresh_incidents_table()
        self.refresh_interfaces()
        self.after(500, self._poll_queue)

    def _fit_main_window(self):
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        width = min(1360, max(1100, screen_width - 60))
        height = min(820, max(700, screen_height - 90))
        x = max((screen_width - width) // 2, 0)
        y = max((screen_height - height) // 2, 0)
        self.geometry(f"{width}x{height}+{x}+{y}")

    # ---------------- UI construction ----------------
    def _build_ui(self):
        colors = self.COLORS
        self.configure(bg=colors["background"])
        self.option_add("*Background", colors["surface"])
        self.option_add("*Foreground", colors["text"])
        self.option_add("*Entry.Background", colors["surface_alt"])
        self.option_add("*Entry.Foreground", colors["text"])
        self.option_add("*Button.Relief", "flat")
        self.option_add("*Button.BorderWidth", 0)

        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", background=colors["surface"], foreground=colors["text"])
        style.configure("TFrame", background=colors["background"])
        style.configure("TNotebook", background=colors["background"], borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background=colors["surface_alt"],
            foreground=colors["muted"],
            padding=(18, 10),
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", colors["accent"])],
            foreground=[("selected", colors["background"])],
        )
        style.configure(
            "Treeview",
            background=colors["surface"],
            fieldbackground=colors["surface"],
            foreground=colors["text"],
            rowheight=31,
            borderwidth=0,
            font=("Segoe UI", 9),
        )
        style.map(
            "Treeview",
            background=[("selected", colors["blue"])],
            foreground=[("selected", "#ffffff")],
        )
        style.configure(
            "Treeview.Heading",
            background=colors["surface_alt"],
            foreground=colors["muted"],
            relief="flat",
            font=("Segoe UI", 9, "bold"),
        )
        style.configure(
            "TScrollbar",
            background=colors["surface_alt"],
            troughcolor=colors["background"],
            borderwidth=0,
            arrowsize=14,
        )

        top = tk.Frame(self, bg=colors["background"], height=78)
        top.pack(fill="x")
        brand = tk.Frame(top, bg=colors["background"])
        brand.pack(side="left", padx=22, pady=13)
        tk.Label(
            brand, text="◆", fg=colors["accent"], bg=colors["background"],
            font=("Segoe UI", 21, "bold"),
        ).pack(side="left", padx=(0, 10))
        title_block = tk.Frame(brand, bg=colors["background"])
        title_block.pack(side="left")
        tk.Label(
            title_block, text="AIRGUARD SENTINEL", fg=colors["text"],
            bg=colors["background"], font=("Segoe UI", 16, "bold"),
        ).pack(anchor="w")
        tk.Label(
            title_block, text="WIRELESS THREAT VISIBILITY CONSOLE",
            fg=colors["muted"], bg=colors["background"],
            font=("Segoe UI", 8, "bold"),
        ).pack(anchor="w")
        account = tk.Frame(top, bg=colors["surface_alt"], padx=12, pady=7)
        account.pack(side="right", padx=22, pady=17)
        tk.Label(account, text="●  ADMIN SESSION", fg=colors["success"],
                 bg=colors["surface_alt"], font=("Segoe UI", 9, "bold")).pack(side="left")
        self.account_user_var = tk.StringVar(value=f"  {self.admin_user}")
        tk.Label(account, textvariable=self.account_user_var, fg=colors["muted"],
                 bg=colors["surface_alt"], font=("Segoe UI", 9)).pack(side="left")

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True)

        self.tab_interfaces = ttk.Frame(self.notebook)
        self.tab_scan = ttk.Frame(self.notebook)
        self.tab_trusted = ttk.Frame(self.notebook)
        self.tab_live = ttk.Frame(self.notebook)
        self.tab_incidents = ttk.Frame(self.notebook)
        self.tab_reports = ttk.Frame(self.notebook)
        self.tab_discord = ttk.Frame(self.notebook)
        self.tab_profile = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_interfaces, text="  1 · INTERFACE  ")
        self.notebook.add(self.tab_scan, text="  2 · SCAN CONTROL  ")
        self.notebook.add(self.tab_trusted, text="  TRUSTED APs  ")
        self.notebook.add(self.tab_live, text="  LIVE MONITOR  ")
        self.notebook.add(self.tab_incidents, text="  INCIDENTS  ")
        self.notebook.add(self.tab_reports, text="  REPORTS  ")
        self.notebook.add(self.tab_discord, text="  DISCORD ALERTS  ")
        self.notebook.add(self.tab_profile, text="  USER PROFILE  ")

        self._build_interfaces_tab()
        self._build_scan_tab()
        self._build_trusted_tab()
        self._build_live_tab()
        self._build_incidents_tab()
        self._build_reports_tab()
        self._build_discord_tab()
        self._build_profile_tab()
        self._apply_widget_polish()

    def _apply_widget_polish(self):
        colors = self.COLORS

        def visit(widget):
            if isinstance(widget, tk.Button):
                label = str(widget.cget("text")).lower()
                if "stop" in label or "delete" in label or "confirm rogue" in label:
                    widget.configure(bg=colors["danger"], fg="#ffffff")
                elif "start" in label or "enable" in label or "save" in label:
                    widget.configure(bg=colors["accent"], fg=colors["background"])
                elif "use selected" in label or "review" in label or "test alert" in label:
                    widget.configure(bg=colors["blue"], fg="#ffffff")
                widget.configure(
                    activebackground=colors["surface_alt"],
                    activeforeground=colors["text"],
                    font=("Segoe UI", 9, "bold"),
                    padx=12,
                    pady=7,
                    cursor="hand2",
                )
            elif isinstance(widget, tk.LabelFrame):
                widget.configure(
                    bg=colors["surface"],
                    fg=colors["muted"],
                    bd=1,
                    relief="groove",
                    font=("Segoe UI", 10, "bold"),
                )
            elif isinstance(widget, tk.Entry):
                widget.configure(
                    bg=colors["surface_alt"],
                    fg=colors["text"],
                    insertbackground=colors["accent"],
                    relief="flat",
                    highlightthickness=1,
                    highlightbackground=colors["border"],
                    highlightcolor=colors["accent"],
                )
            elif isinstance(widget, tk.Text):
                widget.configure(
                    bg=colors["surface_alt"],
                    fg=colors["text"],
                    insertbackground=colors["accent"],
                    relief="flat",
                    highlightthickness=1,
                    highlightbackground=colors["border"],
                    highlightcolor=colors["accent"],
                )
            for child in widget.winfo_children():
                visit(child)

        visit(self)

    def _build_interfaces_tab(self):
        f = self.tab_interfaces
        tk.Label(f, text="Step 1: pick your wireless adapter and switch it into monitor mode.",
                 font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=15, pady=(15, 2))
        tk.Label(f, text="Plug your adapter in first, then click Refresh. Your external USB adapter "
                         "and your laptop's built-in Wi-Fi will both be listed - pick the external one "
                         "so you don't knock your laptop off its own network.",
                 fg="#5a6472", wraplength=1000, justify="left").pack(anchor="w", padx=15, pady=(0, 10))

        btn_row = tk.Frame(f)
        btn_row.pack(anchor="w", padx=15, pady=5)
        tk.Button(btn_row, text="Refresh Interfaces", bg="#4fd1c5",
                  command=self.refresh_interfaces).pack(side="left", padx=5)
        self.enable_mon_btn = tk.Button(btn_row, text="Enable Monitor Mode", bg="#52c41a", fg="white",
                                         command=self.enable_monitor_mode)
        self.enable_mon_btn.pack(side="left", padx=5)
        self.disable_mon_btn = tk.Button(btn_row, text="Restore Managed Mode", bg="#faad14",
                                          command=self.disable_monitor_mode)
        self.disable_mon_btn.pack(side="left", padx=5)
        self.use_iface_btn = tk.Button(btn_row, text="Use Selected for Scanning ->", bg="#1890ff", fg="white",
                                        command=self.use_selected_interface_for_scan)
        self.use_iface_btn.pack(side="left", padx=5)

        cols = ("interface", "phy", "type", "addr")
        self.iface_tree = ttk.Treeview(f, columns=cols, show="headings", height=8)
        for c in cols:
            self.iface_tree.heading(c, text=c.upper())
            self.iface_tree.column(c, width=160, anchor="w")
        self.iface_tree.pack(fill="x", padx=15, pady=10)
        self.iface_tree.tag_configure("monitor", background="#52c41a", foreground="white")
        self.iface_tree.tag_configure("managed", background="#1890ff", foreground="white")

        self.iface_status_var = tk.StringVar(value="Status: click Refresh Interfaces to begin.")
        tk.Label(f, textvariable=self.iface_status_var, font=("Segoe UI", 10, "italic"),
                 wraplength=1000, justify="left").pack(anchor="w", padx=15, pady=10)

        if not SCAPY_AVAILABLE:
            tk.Label(f, text="NOTE: scapy not installed in this environment - the rest of the app will run "
                              "in SIMULATION mode regardless of what you pick here.",
                     fg="#d48806", wraplength=1000, justify="left").pack(anchor="w", padx=15, pady=(0, 10))

    def _build_scan_tab(self):
        f = self.tab_scan
        tk.Label(f, text="Monitor-mode interface name:", font=("Segoe UI", 10)).pack(anchor="w", padx=15, pady=(15, 0))
        self.iface_var = tk.StringVar(value="")
        tk.Entry(f, textvariable=self.iface_var, width=40).pack(anchor="w", padx=15, pady=5)
        tk.Label(f, text="(filled in automatically from the Interface Setup tab, or type it manually)",
                 fg="#5a6472").pack(anchor="w", padx=15)

        if not SCAPY_AVAILABLE:
            tk.Label(f, text="NOTE: scapy not installed in this environment - running in SIMULATION mode "
                              "(demo evil-twin feed). Install scapy and run as root on the machine with the "
                              "adapter for real capture: pip install scapy",
                     fg="#d48806", wraplength=850, justify="left").pack(anchor="w", padx=15, pady=(10, 10))

        btn_row = tk.Frame(f)
        btn_row.pack(anchor="w", padx=15, pady=10)
        self.start_btn = tk.Button(btn_row, text="Start Scan", bg="#52c41a", fg="white",
                                    width=15, command=self.start_scan)
        self.start_btn.pack(side="left", padx=5)
        self.stop_btn = tk.Button(btn_row, text="Stop Scan", bg="#ff4d4f", fg="white",
                                   width=15, command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side="left", padx=5)

        self.status_var = tk.StringVar(value="Status: idle")
        tk.Label(f, textvariable=self.status_var, font=("Segoe UI", 10, "italic")).pack(anchor="w", padx=15, pady=10)
        tk.Label(
            f,
            text="Detected access points appear in the Live Monitor tab.",
            fg="#5a6472",
        ).pack(anchor="w", padx=15, pady=(0, 5))
        tk.Button(
            f,
            text="Open Live Monitor",
            bg="#1890ff",
            fg="white",
            command=lambda: self.notebook.select(self.tab_live),
        ).pack(anchor="w", padx=15, pady=(0, 15))

    def _build_trusted_tab(self):
        f = self.tab_trusted
        form = tk.LabelFrame(f, text="Register Trusted Access Point", padx=10, pady=8)
        form.pack(fill="x", padx=15, pady=10)

        labels = ["SSID", "BSSID (aa:bb:cc:dd:ee:ff)", "Channel", "Encryption (e.g. WPA2)", "Vendor OUI (AA:BB:CC)"]
        self.trusted_vars = [tk.StringVar() for _ in labels]
        positions = ((0, 0), (0, 2), (2, 0), (2, 2), (4, 0))
        for (lab, var), (row, column) in zip(zip(labels, self.trusted_vars), positions):
            tk.Label(form, text=lab).grid(row=row, column=column, sticky="w", padx=5)
            tk.Entry(form, textvariable=var, width=28).grid(
                row=row + 1, column=column, sticky="ew", padx=5, pady=(2, 5))
        form.columnconfigure(1, weight=1)
        form.columnconfigure(3, weight=1)
        tk.Button(form, text="Add / Update", bg="#4fd1c5", command=self.add_trusted_ap).grid(
            row=6, column=2, columnspan=2, sticky="e", padx=5, pady=(4, 2))
        tk.Label(form, text="Select an AP in Live Monitor to fill this form automatically.",
                 fg="#5a6472").grid(row=6, column=0, columnspan=2, sticky="w", padx=5)

        tree_frame = tk.Frame(f)
        tree_frame.pack(fill="both", expand=True, padx=15, pady=10)
        cols = ("ssid", "bssid", "channel", "encryption", "oui")
        self.trusted_tree = ttk.Treeview(tree_frame, columns=cols, show="headings")
        for c in cols:
            self.trusted_tree.heading(c, text=c.upper())
            self.trusted_tree.column(c, width=150)
        self.trusted_tree.pack(fill="both", expand=True, side="left")
        sb = ttk.Scrollbar(tree_frame, command=self.trusted_tree.yview)
        sb.pack(side="right", fill="y")
        self.trusted_tree.config(yscrollcommand=sb.set)

        tk.Button(f, text="Delete Selected", bg="#ff4d4f", fg="white",
                  command=self.delete_selected_trusted).pack(anchor="w", padx=15, pady=(0, 10))

    def _build_live_tab(self):
        f = self.tab_live
        header = tk.Frame(f)
        header.pack(fill="x", padx=15, pady=(15, 0))
        self.live_status_var = tk.StringVar(
            value="No scan is running. Start a scan from the Scan Control tab."
        )
        tk.Label(
            header,
            textvariable=self.live_status_var,
            font=("Segoe UI", 10, "italic"),
            anchor="w",
        ).pack(side="left", fill="x", expand=True)
        tk.Button(
            header,
            text="Refresh APs",
            command=self._refresh_live_table,
        ).pack(side="right")
        cols = ("ssid", "bssid", "channel", "encryption", "oui", "rssi", "score", "risk", "last_seen")
        tree_frame = ttk.Frame(f)
        tree_frame.pack(fill="both", expand=True, padx=15, pady=(15, 5))
        self.live_tree = ttk.Treeview(tree_frame, columns=cols, show="headings", selectmode="browse")
        for c in cols:
            self.live_tree.heading(c, text=c.upper())
            self.live_tree.column(c, width=110, anchor="center")
        self.live_tree.column("ssid", width=170, anchor="w")
        self.live_tree.column("bssid", width=145, anchor="w")
        self.live_tree.column("last_seen", width=185, anchor="w")
        self.live_tree.pack(fill="both", expand=True, side="left")
        live_scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.live_tree.yview)
        live_scroll.pack(side="right", fill="y")
        self.live_tree.configure(yscrollcommand=live_scroll.set)
        self.live_tree.bind("<<TreeviewSelect>>", self._show_selected_ap)
        self.live_tree.bind("<Double-1>", self._open_selected_ap_details)
        for risk, color in self.RISK_COLORS.items():
            self.live_tree.tag_configure(risk, background=color, foreground="white")

        detail = tk.LabelFrame(f, text="Selected AP information", padx=10, pady=8)
        detail.pack(fill="x", padx=15, pady=(5, 15))
        self.ap_detail_var = tk.StringVar(value="Select an access point above to view its information.")
        tk.Label(detail, textvariable=self.ap_detail_var, justify="left", anchor="w",
                 font=("Segoe UI", 10), wraplength=900).pack(side="left", fill="x", expand=True)
        tk.Button(detail, text="Add Selected AP to Trusted APs", bg="#4fd1c5",
                  command=self.add_selected_ap_to_trusted).pack(side="right", padx=(10, 0))
        tk.Button(
            detail,
            text="Review Selected Incident",
            command=self.review_selected_incident,
        ).pack(side="right", padx=(10, 0))

    def _build_incidents_tab(self):
        f = self.tab_incidents
        cols = ("id", "ssid", "bssid", "score", "status", "created")
        self.inc_tree = ttk.Treeview(f, columns=cols, show="headings", height=12)
        for c in cols:
            self.inc_tree.heading(c, text=c.upper())
            self.inc_tree.column(c, width=130)
        self.inc_tree.pack(fill="both", expand=True, padx=15, pady=(15, 5))
        self.inc_tree.bind("<<TreeviewSelect>>", self._show_incident_detail)

        detail_frame = tk.LabelFrame(f, text="Incident detail / reasons")
        detail_frame.pack(fill="x", padx=15, pady=5)
        self.detail_text = tk.Text(detail_frame, height=5, wrap="word")
        self.detail_text.pack(fill="x", padx=5, pady=5)

        btns = tk.Frame(f)
        btns.pack(anchor="w", padx=15, pady=10)
        tk.Button(btns, text="Mark False Positive / Whitelist", bg="#52c41a", fg="white",
                  command=self.whitelist_selected_incident).pack(side="left", padx=5)
        tk.Button(btns, text="Confirm Rogue AP", bg="#ff4d4f", fg="white",
                  command=self.confirm_rogue_selected_incident).pack(side="left", padx=5)
        tk.Button(btns, text="Start Simulated Response", bg="#4b8cff", fg="white",
                  command=self.start_simulated_response).pack(side="left", padx=5)
        tk.Button(btns, text="Skip Response", bg="#637894", fg="white",
                  command=self.skip_response).pack(side="left", padx=5)
        tk.Button(btns, text="Delete Incident", bg="#8f2d56", fg="white",
                  command=self.delete_selected_incident).pack(side="left", padx=5)
        self.response_status_var = tk.StringVar(value="Response: awaiting incident confirmation.")
        tk.Label(f, textvariable=self.response_status_var, fg="#91a4bd",
                 anchor="w").pack(fill="x", padx=20, pady=(0, 10))

    def _build_reports_tab(self):
        f = self.tab_reports
        tk.Label(f, text="Export all incidents and their response history to CSV.",
                 font=("Segoe UI", 10)).pack(anchor="w", padx=15, pady=15)
        tk.Button(f, text="Export Incidents to CSV", bg="#4fd1c5",
                  command=self.export_csv).pack(anchor="w", padx=15)
        self.export_status = tk.Label(f, text="", fg="#52c41a")
        self.export_status.pack(anchor="w", padx=15, pady=10)

    def _build_discord_tab(self):
        f = self.tab_discord
        tk.Label(
            f,
            text="Discord incident alerts",
            font=("Segoe UI", 12, "bold"),
        ).pack(anchor="w", padx=15, pady=(18, 5))
        tk.Label(
            f,
            text="Configure a Discord webhook to receive a message when a new incident is created. "
                 "The webhook URL is stored only in this application's local SQLite database.",
            fg="#5a6472",
            wraplength=950,
            justify="left",
        ).pack(anchor="w", padx=15, pady=(0, 15))

        form = tk.Frame(f)
        form.pack(fill="x", padx=15)
        tk.Label(form, text="Webhook URL:").grid(row=0, column=0, sticky="w", pady=5)
        self.discord_url_var = tk.StringVar(value=self.db.get_setting("discord_webhook_url"))
        tk.Entry(form, textvariable=self.discord_url_var, width=85, show="*").grid(
            row=0, column=1, sticky="ew", padx=(10, 0), pady=5
        )
        form.columnconfigure(1, weight=1)

        self.discord_enabled_var = tk.BooleanVar(
            value=self.db.get_setting("discord_alerts_enabled", "0") == "1"
        )
        tk.Checkbutton(
            form,
            text="Enable alerts for newly created incidents",
            variable=self.discord_enabled_var,
        ).grid(row=1, column=1, sticky="w", padx=(10, 0), pady=5)

        buttons = tk.Frame(f)
        buttons.pack(anchor="w", padx=15, pady=12)
        tk.Button(
            buttons,
            text="Save Discord Settings",
            bg="#4fd1c5",
            command=self.save_discord_settings,
        ).pack(side="left", padx=(0, 8))
        tk.Button(
            buttons,
            text="Send Test Alert",
            bg="#1890ff",
            fg="white",
            command=self.send_discord_test,
        ).pack(side="left")
        self.discord_status_var = tk.StringVar(value="Discord alerts are not configured.")
        tk.Label(
            f,
            textvariable=self.discord_status_var,
            font=("Segoe UI", 10, "italic"),
            wraplength=950,
            justify="left",
        ).pack(anchor="w", padx=15, pady=8)

    def _build_profile_tab(self):
        colors = self.COLORS
        f = self.tab_profile
        tk.Label(
            f,
            text="User profile & security",
            font=("Segoe UI", 15, "bold"),
            fg=colors["text"],
        ).pack(anchor="w", padx=22, pady=(22, 4))
        tk.Label(
            f,
            text="Manage your account details. Passwords are salted and hashed with PBKDF2; "
                 "they are never stored as readable text.",
            fg=colors["muted"],
            wraplength=950,
            justify="left",
        ).pack(anchor="w", padx=22, pady=(0, 18))

        profile = tk.LabelFrame(f, text="Account information", padx=18, pady=14)
        profile.pack(fill="x", padx=22, pady=(0, 14))
        fields = (
            ("Username", "profile_username_var"),
            ("Display name", "profile_display_name_var"),
            ("Email", "profile_email_var"),
            ("Phone", "profile_phone_var"),
        )
        self.profile_vars = {}
        for row, (label, attribute) in enumerate(fields):
            variable = tk.StringVar()
            setattr(self, attribute, variable)
            self.profile_vars[label] = variable
            tk.Label(profile, text=f"{label}:", width=16, anchor="w").grid(
                row=row, column=0, sticky="w", pady=6
            )
            tk.Entry(profile, textvariable=variable, width=48).grid(
                row=row, column=1, sticky="w", padx=(10, 0), pady=6
            )
        self.profile_role_var = tk.StringVar()
        tk.Label(profile, text="Role:", width=16, anchor="w").grid(
            row=4, column=0, sticky="w", pady=6
        )
        tk.Label(profile, textvariable=self.profile_role_var, anchor="w").grid(
            row=4, column=1, sticky="w", padx=(10, 0), pady=6
        )

        security = tk.LabelFrame(f, text="Change password", padx=18, pady=14)
        security.pack(fill="x", padx=22, pady=(0, 14))
        password_fields = (
            ("Current password", "profile_current_password_var"),
            ("New password", "profile_new_password_var"),
            ("Confirm new password", "profile_confirm_password_var"),
        )
        for row, (label, attribute) in enumerate(password_fields):
            variable = tk.StringVar()
            setattr(self, attribute, variable)
            tk.Label(security, text=f"{label}:", width=20, anchor="w").grid(
                row=row, column=0, sticky="w", pady=6
            )
            tk.Entry(security, textvariable=variable, show="*", width=36).grid(
                row=row, column=1, sticky="w", padx=(10, 0), pady=6
            )
        tk.Label(
            security,
            text="Leave all password fields empty to keep the current password.",
            fg=colors["muted"],
        ).grid(row=3, column=1, sticky="w", padx=(10, 0), pady=(4, 0))

        actions = tk.Frame(f)
        actions.pack(anchor="w", padx=22, pady=4)
        tk.Button(
            actions,
            text="Save Profile",
            bg=colors["accent"],
            fg=colors["background"],
            command=self.save_profile,
        ).pack(side="left")
        self.profile_status_var = tk.StringVar()
        tk.Label(
            f, textvariable=self.profile_status_var, fg=colors["muted"],
            wraplength=950, justify="left",
        ).pack(anchor="w", padx=22, pady=12)
        self.load_profile()

    def load_profile(self):
        profile = self.db.get_user_profile(self.admin_user)
        if not profile:
            self.profile_status_var.set("Unable to load the current user profile.")
            return
        username, display_name, email, phone, role = profile
        self.profile_username_var.set(username)
        self.profile_display_name_var.set(display_name)
        self.profile_email_var.set(email)
        self.profile_phone_var.set(phone)
        self.profile_role_var.set(role)

    def save_profile(self):
        new_username = self.profile_username_var.get().strip()
        display_name = self.profile_display_name_var.get().strip()
        email = self.profile_email_var.get().strip()
        phone = self.profile_phone_var.get().strip()
        current_password = self.profile_current_password_var.get()
        new_password = self.profile_new_password_var.get()
        confirm_password = self.profile_confirm_password_var.get()

        if not new_username:
            messagebox.showwarning("Invalid username", "Username cannot be empty.")
            return
        if new_password or confirm_password or current_password:
            if not current_password:
                messagebox.showwarning("Current password required", "Enter your current password.")
                return
            user = self.db.get_user(self.admin_user)
            if not user or not verify_password(current_password, user[1], user[2]):
                messagebox.showerror("Password update failed", "Current password is incorrect.")
                return
            if len(new_password) < 8:
                messagebox.showwarning("Weak password", "New password must be at least 8 characters.")
                return
            if new_password != confirm_password:
                messagebox.showwarning("Password mismatch", "New password and confirmation do not match.")
                return

        try:
            self.db.update_user_profile(
                self.admin_user,
                new_username,
                display_name,
                email,
                phone,
                new_password or None,
            )
        except ValueError as exc:
            messagebox.showerror("Profile update failed", str(exc))
            return

        self.admin_user = new_username
        self.account_user_var.set(f"  {new_username}")
        self.title(f"AIRGUARD SENTINEL - logged in as {new_username}")
        self.profile_current_password_var.set("")
        self.profile_new_password_var.set("")
        self.profile_confirm_password_var.set("")
        self.profile_status_var.set("Profile saved successfully.")

    # ---------------- Interface Setup actions ----------------
    def refresh_interfaces(self):
        self.iface_tree.delete(*self.iface_tree.get_children())
        try:
            ifaces = list_wireless_interfaces()
        except RuntimeError as e:
            self.iface_status_var.set(f"Status: could not list interfaces - {e}")
            return
        if not ifaces:
            self.iface_status_var.set("Status: no wireless interfaces found. Is your adapter plugged in?")
            return
        for info in ifaces:
            tag = "monitor" if info["type"] == "monitor" else ("managed" if info["type"] == "managed" else "")
            self.iface_tree.insert("", "end",
                                    values=(info["interface"], info["phy"], info["type"], info["addr"]),
                                    tags=(tag,) if tag else ())
        self.iface_status_var.set(f"Status: found {len(ifaces)} interface(s). "
                                   f"Select one, then Enable Monitor Mode.")

    def _selected_iface_name(self):
        sel = self.iface_tree.selection()
        if not sel:
            messagebox.showinfo("No selection", "Select an interface in the table first.")
            return None
        return self.iface_tree.item(sel[0])["values"][0]

    def enable_monitor_mode(self):
        iface = self._selected_iface_name()
        if not iface:
            return
        if os.geteuid() != 0:
            messagebox.showerror("Root required",
                                  "Changing interface mode needs root.\n\n"
                                  "Relaunch with:\n  sudo python3 airguard_sentinel_gui.py")
            return
        self.iface_status_var.set(f"Status: switching {iface} into monitor mode...")
        self.update_idletasks()
        try:
            set_monitor_mode(iface)
        except RuntimeError as e:
            messagebox.showerror("Monitor mode failed", str(e))
            self.iface_status_var.set(f"Status: failed to enable monitor mode on {iface} - {e}")
            return
        self.refresh_interfaces()
        self.iface_status_var.set(f"Status: {iface} is now in monitor mode. "
                                   f"Click 'Use Selected for Scanning' to continue.")

    def disable_monitor_mode(self):
        iface = self._selected_iface_name()
        if not iface:
            return
        if os.geteuid() != 0:
            messagebox.showerror("Root required",
                                  "Changing interface mode needs root.\n\n"
                                  "Relaunch with:\n  sudo python3 airguard_sentinel_gui.py")
            return
        try:
            set_managed_mode(iface)
        except RuntimeError as e:
            messagebox.showerror("Restore failed", str(e))
            return
        self.refresh_interfaces()
        self.iface_status_var.set(f"Status: {iface} restored to managed mode.")

    def use_selected_interface_for_scan(self):
        iface = self._selected_iface_name()
        if not iface:
            return
        # re-check its current type so we don't hand a managed-mode interface to the scanner
        try:
            ifaces = list_wireless_interfaces()
        except RuntimeError as e:
            messagebox.showerror("Could not verify interface", str(e))
            return
        info = next((i for i in ifaces if i["interface"] == iface), None)
        if not info or info["type"] != "monitor":
            messagebox.showwarning(
                "Not in monitor mode",
                f"{iface} is not currently in monitor mode (type: "
                f"{info['type'] if info else 'unknown'}).\n"
                f"Click 'Enable Monitor Mode' first.")
            return
        self.iface_var.set(iface)
        self.notebook.select(self.tab_scan)
        self.status_var.set(f"Status: ready - interface set to {iface}. Click Start Scan.")

    # ---------------- Trusted AP actions ----------------
    def add_trusted_ap(self):
        ssid, bssid, channel, enc, oui = [v.get().strip() for v in self.trusted_vars]
        if not ssid or not bssid:
            messagebox.showwarning("Missing data", "SSID and BSSID are required.")
            return
        try:
            channel = int(channel) if channel else None
        except ValueError:
            messagebox.showwarning("Invalid channel", "Channel must be a number.")
            return
        self.db.add_trusted_ap(ssid, bssid, channel, enc or "WPA2", oui.upper())
        self._recalculate_observed_for_ssid(ssid)
        for v in self.trusted_vars:
            v.set("")
        self._refresh_trusted_table()

    def delete_selected_trusted(self):
        sel = self.trusted_tree.selection()
        if not sel:
            return
        bssid = self.trusted_tree.item(sel[0])["values"][1]
        self.db.delete_trusted_ap(bssid)
        self._refresh_trusted_table()

    def _refresh_trusted_table(self):
        self.trusted_tree.delete(*self.trusted_tree.get_children())
        for ssid, bssid, channel, enc, oui, *_ in self.db.all_trusted_aps():
            self.trusted_tree.insert("", "end", values=(ssid, bssid, channel, enc, oui))

    def _recalculate_observed_for_ssid(self, ssid):
        trusted_matches = self.db.trusted_by_ssid(ssid)
        for bssid, observed_ssid, channel, encryption, oui, rssi, *_ in self.db.all_observed():
            if observed_ssid.strip().casefold() != ssid.strip().casefold():
                continue
            ap = {
                "ssid": observed_ssid,
                "bssid": bssid,
                "channel": channel,
                "encryption": encryption,
                "vendor_oui": oui,
                "rssi": rssi,
            }
            score, reasons = DetectionEngine.score(ap, trusted_matches)
            self.db.upsert_observed(ap, score, reasons)
            if score >= 31 and not self.db.is_whitelisted(bssid):
                if not self.db.open_incident_for_bssid(bssid):
                    incident_id = self.db.create_incident(bssid, observed_ssid, score, reasons)
                    self._notify_discord_incident(
                        incident_id, bssid, observed_ssid, score, reasons
                    )

    def save_discord_settings(self):
        webhook_url = self.discord_url_var.get().strip()
        if webhook_url:
            try:
                parsed = urllib.parse.urlparse(webhook_url)
                if (
                    parsed.scheme != "https"
                    or parsed.netloc not in {"discord.com", "discordapp.com", "canary.discord.com"}
                    or not parsed.path.startswith("/api/webhooks/")
                ):
                    raise ValueError
            except ValueError:
                messagebox.showwarning(
                    "Invalid webhook URL",
                    "Enter an HTTPS Discord webhook URL.",
                )
                return
        self.db.set_setting("discord_webhook_url", webhook_url)
        self.db.set_setting("discord_alerts_enabled", "1" if self.discord_enabled_var.get() else "0")
        self.discord_status_var.set(
            "Discord alerts enabled." if self.discord_enabled_var.get()
            else "Discord alerts saved but disabled."
        )

    def send_discord_test(self):
        webhook_url = self.discord_url_var.get().strip()
        if not webhook_url:
            messagebox.showwarning("Webhook not configured", "Enter and save a Discord webhook URL first.")
            return
        self.discord_status_var.set("Sending Discord test alert...")
        threading.Thread(
            target=self._send_discord_background,
            args=(webhook_url, "AirGuard Sentinel test alert: Discord notifications are configured."),
            daemon=True,
        ).start()

    def _notify_discord_incident(self, incident_id, bssid, ssid, score, reasons):
        if self.db.get_setting("discord_alerts_enabled", "0") != "1":
            return
        webhook_url = self.db.get_setting("discord_webhook_url")
        if not webhook_url:
            return
        content = (
            "🚨 **AirGuard Sentinel incident**\n"
            f"SSID: `{ssid}`\n"
            f"BSSID: `{bssid}`\n"
            f"Risk score: **{score}**\n"
            f"Reasons: {'; '.join(reasons)}\n"
            f"Incident ID: `{incident_id}`"
        )
        threading.Thread(
            target=self._send_discord_background,
            args=(webhook_url, content),
            daemon=True,
        ).start()

    def _send_discord_background(self, webhook_url, content):
        try:
            send_discord_webhook(webhook_url, content)
        except (
            OSError,
            RuntimeError,
            ValueError,
            urllib.error.HTTPError,
            urllib.error.URLError,
        ) as exc:
            self.discord_result_queue.put(("error", str(exc)))
        else:
            self.discord_result_queue.put(("success", "Discord alert sent successfully."))

    # ---------------- Scan control ----------------
    def start_scan(self):
        iface = self.iface_var.get().strip()
        if not iface:
            messagebox.showwarning("No interface", "Set an interface in the Interface Setup tab first.")
            return

        if SCAPY_AVAILABLE and os.geteuid() != 0:
            messagebox.showerror(
                "Root required",
                "Packet capture needs root privileges.\n\n"
                "Close this and relaunch with:\n  sudo python3 airguard_sentinel_gui.py")
            return

        self.stop_event.clear()
        self.scanner_thread = ScannerThread(iface, self.scan_queue, self.stop_event)
        self.scanner_thread.start()

        if SCAPY_AVAILABLE:
            # Drive channel hopping ourselves - sniff() alone stays parked on
            # one channel, unlike airodump-ng which hops for you.
            self.hopper_thread = ChannelHopper(iface, self.stop_event)
            self.hopper_thread.start()

        self.status_var.set(f"Status: scanning on {iface} (hopping channels 1-13) "
                             f"{'(SIMULATION)' if not SCAPY_AVAILABLE else ''}")
        self.start_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.notebook.select(self.tab_live)

    def stop_scan(self):
        self.stop_event.set()
        self.status_var.set("Status: stopped")
        self.live_status_var.set("Scan stopped. Previously detected APs remain listed below.")
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")

    def _poll_queue(self):
        updated = False
        while not self.discord_result_queue.empty():
            result, message = self.discord_result_queue.get_nowait()
            self.discord_status_var.set(message)
            if result == "error":
                self.discord_status_var.set(f"Discord alert failed: {message}")
        while not self.scan_queue.empty():
            ap = self.scan_queue.get_nowait()
            if "__error__" in ap:
                messagebox.showerror("Scanner error", ap["__error__"])
                self.stop_scan()
                continue
            self._process_observed_ap(ap)
            updated = True
        if updated or (self.scanner_thread and self.scanner_thread.is_alive()):
            self._refresh_live_table()
            self._refresh_incidents_table()
        self._check_simulated_responses()
        if self.scanner_thread and self.scanner_thread.is_alive():
            self.live_status_var.set(
                f"Scanning {self.scanner_thread.iface}: "
                f"{self.scanner_thread.beacon_count} beacon(s) decoded from "
                f"{self.scanner_thread.packet_count} packet(s). "
                "APs appear below."
            )
        if self.hopper_thread and self.hopper_thread.last_error and self.scanner_thread and self.scanner_thread.is_alive():
            self.status_var.set(f"Status: scanning, but channel hop failing: {self.hopper_thread.last_error}")
        self.after(1000, self._poll_queue)

    def _process_observed_ap(self, ap):
        ap["ssid"] = (ap.get("ssid") or "<hidden>").strip()
        ap["bssid"] = ap["bssid"].strip().lower()
        ap["vendor_oui"] = (ap.get("vendor_oui") or "").strip().upper()
        if self.db.is_whitelisted(ap["bssid"]):
            score, reasons = 0, ["Whitelisted by administrator"]
        else:
            trusted_matches = self.db.trusted_by_ssid(ap["ssid"])
            score, reasons = DetectionEngine.score(ap, trusted_matches)
        self.db.upsert_observed(ap, score, reasons)

        if score >= 31 and not self.db.is_whitelisted(ap["bssid"]):
            if not self.db.open_incident_for_bssid(ap["bssid"]):
                incident_id = self.db.create_incident(ap["bssid"], ap["ssid"], score, reasons)
                if incident_id is not None:
                    self._notify_discord_incident(
                        incident_id, ap["bssid"], ap["ssid"], score, reasons
                    )

    def _refresh_live_table(self):
        selected_bssid = None
        selected = self.live_tree.selection()
        if selected:
            values = self.live_tree.item(selected[0], "values")
            if values:
                selected_bssid = values[1]
        scroll_position = self.live_tree.yview()
        self.live_tree.delete(*self.live_tree.get_children())
        now = datetime.utcnow()
        restored_item = None
        for bssid, ssid, channel, enc, oui, rssi, score, reasons_json, last_seen in self.db.all_observed():
            if self.scanner_thread and self.scanner_thread.is_alive():
                try:
                    age = (now - datetime.fromisoformat(last_seen)).total_seconds()
                except (TypeError, ValueError):
                    age = LIVE_AP_TIMEOUT_SECONDS + 1
                if age > LIVE_AP_TIMEOUT_SECONDS:
                    continue
            risk = DetectionEngine.classify(score or 0)
            item = self.live_tree.insert(
                "", "end",
                values=(ssid, bssid, channel, enc, oui, rssi, score, risk, last_seen),
                tags=(risk,),
            )
            if bssid == selected_bssid:
                restored_item = item
        if restored_item:
            self.live_tree.selection_set(restored_item)
            self.live_tree.focus(restored_item)
            self.live_tree.yview_moveto(scroll_position[0])
        elif selected_bssid:
            self.ap_detail_var.set("Select an access point above to view its information.")

    def _show_selected_ap(self, event=None):
        selection = self.live_tree.selection()
        if not selection:
            self.ap_detail_var.set("Select an access point above to view its information.")
            return
        values = self.live_tree.item(selection[0], "values")
        if not values:
            return
        ssid, bssid, channel, encryption, oui, rssi, score, risk, last_seen = values
        self.ap_detail_var.set(
            f"SSID: {ssid}    BSSID: {bssid}    Channel: {channel or 'Unknown'}\n"
            f"Encryption: {encryption or 'Unknown'}    Vendor OUI: {oui or 'Unknown'}    "
            f"Signal: {rssi if rssi not in ('', None) else 'Unknown'} dBm\n"
            f"Risk: {risk} (score {score})    Last seen: {last_seen}"
        )

    def _open_selected_ap_details(self, event=None):
        selection = self.live_tree.selection()
        if not selection:
            return
        values = self.live_tree.item(selection[0], "values")
        if not values:
            return

        ssid, bssid, channel, encryption, oui, rssi, score, risk, last_seen = values
        reasons = []
        for observed in self.db.all_observed():
            if observed[0] == bssid:
                try:
                    reasons = json.loads(observed[7])
                except (TypeError, json.JSONDecodeError):
                    reasons = [str(observed[7])]
                break

        details = tk.Toplevel(self)
        details.title(f"AP Details - {ssid}")
        details.geometry("760x560")
        details.minsize(680, 480)
        details.transient(self)
        details.update_idletasks()
        x = max((details.winfo_screenwidth() - 760) // 2, 0)
        y = max((details.winfo_screenheight() - 560) // 2, 0)
        details.geometry(f"760x560+{x}+{y}")

        body = tk.Frame(details, padx=18, pady=15)
        body.pack(fill="both", expand=True)
        tk.Label(
            body,
            text="Access Point Details",
            font=("Segoe UI", 14, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 12))

        fields = (
            ("SSID", ssid),
            ("BSSID", bssid),
            ("Channel", channel or "Unknown"),
            ("Encryption", encryption or "Unknown"),
            ("Vendor OUI", oui or "Unknown"),
            ("Signal", f"{rssi} dBm" if rssi not in ("", None) else "Unknown"),
            ("Risk", f"{risk} (score {score})"),
            ("Last seen", last_seen),
        )
        info = tk.Frame(body)
        info.pack(fill="x")
        for row, (label, value) in enumerate(fields):
            tk.Label(info, text=f"{label}:", font=("Segoe UI", 10, "bold"),
                     anchor="w", width=14).grid(row=row, column=0, sticky="w", pady=2)
            tk.Label(info, text=str(value), anchor="w").grid(row=row, column=1, sticky="w", pady=2)

        tk.Label(body, text="Detection reasons:", font=("Segoe UI", 10, "bold"),
                 anchor="w").pack(fill="x", pady=(14, 4))
        reasons_text = tk.Text(body, height=5, wrap="word")
        reasons_text.pack(fill="both", expand=True)
        reasons_text.insert("1.0", "\n".join(f"- {reason}" for reason in reasons) or "No additional reasons.")
        reasons_text.config(state="disabled")

        actions = tk.Frame(body)
        actions.pack(fill="x", pady=(12, 0))
        tk.Button(
            actions,
            text="Add This AP to Trusted APs",
            bg="#4fd1c5",
            command=lambda: self.add_selected_ap_to_trusted(details),
        ).pack(side="left")
        tk.Button(actions, text="Close", command=details.destroy).pack(side="right")

    def add_selected_ap_to_trusted(self, details_window=None):
        selection = self.live_tree.selection()
        if not selection:
            messagebox.showinfo("No selection", "Select an AP in Live Monitor first.")
            return
        values = self.live_tree.item(selection[0], "values")
        if not values:
            return
        ssid, bssid, channel, encryption, oui = values[:5]
        for var, value in zip(self.trusted_vars, (ssid, bssid, channel, encryption, oui)):
            var.set("" if value in ("", None) else str(value))
        if details_window is not None and details_window.winfo_exists():
            details_window.destroy()
        self.notebook.select(self.tab_trusted)
        messagebox.showinfo(
            "AP information copied",
            "The selected AP information was copied into the Trusted AP form.\n"
            "Review it, then click Add / Update to save it."
        )

    def review_selected_incident(self):
        selection = self.live_tree.selection()
        if not selection:
            messagebox.showinfo("No selection", "Select an AP first.")
            return
        values = self.live_tree.item(selection[0], "values")
        if not values:
            return
        bssid = values[1]
        for item in self.inc_tree.get_children():
            incident = self.inc_tree.item(item, "values")
            if len(incident) >= 3 and incident[2] == bssid:
                self.inc_tree.selection_set(item)
                self.inc_tree.focus(item)
                self.notebook.select(self.tab_incidents)
                self._show_incident_detail()
                return
        messagebox.showinfo("No incident", "The selected AP does not currently have an incident.")

    # ---------------- Incidents ----------------
    def _refresh_incidents_table(self):
        selected_id = None
        selected = self.inc_tree.selection()
        if selected:
            values = self.inc_tree.item(selected[0], "values")
            if values:
                selected_id = str(values[0])
        self.inc_tree.delete(*self.inc_tree.get_children())
        restored_item = None
        for inc in self.db.all_incidents():
            inc_id, bssid, ssid, score, reasons_json, status, created, updated = inc
            item = self.inc_tree.insert("", "end", values=(inc_id, ssid, bssid, score, status, created))
            if selected_id is not None and str(inc_id) == selected_id:
                restored_item = item
        if restored_item:
            self.inc_tree.selection_set(restored_item)
            self.inc_tree.focus(restored_item)
            self._show_incident_detail()

    def _show_incident_detail(self, event=None):
        sel = self.inc_tree.selection()
        self.detail_text.delete("1.0", "end")
        if not sel:
            return
        try:
            inc_id = int(self.inc_tree.item(sel[0])["values"][0])
        except (IndexError, TypeError, ValueError):
            return
        for inc in self.db.all_incidents():
            if inc[0] == inc_id:
                reasons = json.loads(inc[4])
                self.detail_text.insert("end", "\n".join(f"- {r}" for r in reasons))
                history = self.db.actions_for_incident(inc_id)
                if history:
                    self.detail_text.insert("end", "\n\nResponse history:\n")
                    for admin_user, action, justification, ts in history:
                        self.detail_text.insert("end", f"[{ts}] {admin_user}: {action} - {justification}\n")
                    duration = self._response_duration_seconds(history)
                    if duration is not None:
                        self.detail_text.insert(
                            "end",
                            f"\nSimulated response duration: {self._format_duration(duration)}\n",
                        )

    def _selected_incident_id(self):
        sel = self.inc_tree.selection()
        if not sel:
            messagebox.showinfo("No selection", "Select an incident first.")
            return None
        try:
            return int(self.inc_tree.item(sel[0])["values"][0])
        except (IndexError, TypeError, ValueError):
            messagebox.showerror("Invalid incident", "The selected incident ID is invalid.")
            return None

    def whitelist_selected_incident(self):
        inc_id = self._selected_incident_id()
        if inc_id is None:
            return
        justification = simpledialog.askstring("Justification required",
                                                 "Why is this AP legitimate? (required)")
        if not justification:
            return
        bssid = None
        for inc in self.db.all_incidents():
            if inc[0] == inc_id:
                bssid = inc[1]
        self.db.whitelist_add(bssid, justification)
        self.db.update_incident_status(inc_id, "whitelisted")
        self.db.log_action(inc_id, self.admin_user, "whitelisted", justification)
        self._refresh_incidents_table()
        self._refresh_live_table()

    def confirm_rogue_selected_incident(self):
        inc_id = self._selected_incident_id()
        if inc_id is None:
            return
        justification = simpledialog.askstring(
            "Confirm rogue AP",
            "Confirm this is a rogue/Evil-Twin AP.\n"
            "Record your justification / authorization reference:")
        if not justification:
            return
        self.db.update_incident_status(inc_id, "confirmed_rogue")
        self.db.log_action(inc_id, self.admin_user, "confirmed_rogue", justification)
        self._refresh_incidents_table()
        messagebox.showinfo(
            "Logged",
            "Incident marked as confirmed rogue and logged.\n\n"
            "Choose 'Start Simulated Response' to start the response, "
            "or 'Skip Response'.")

    def delete_selected_incident(self):
        inc_id = self._selected_incident_id()
        if inc_id is None:
            return
        incident = next((row for row in self.db.all_incidents() if row[0] == inc_id), None)
        if not incident:
            return
        if not messagebox.askyesno(
            "Delete incident",
            f"Delete incident {inc_id} for '{incident[2]}'?\n\n"
            "This permanently removes the incident and its response history.",
        ):
            return
        ev = self.deauth_stop_events.pop(inc_id, None)
        if ev:
            ev.set()
        if not self.deauth_stop_events and self.hopper_thread:
            self.hopper_thread.paused.clear()
        self.response_timer_active.discard(inc_id)
        if self.db.delete_incident(inc_id):
            self._refresh_incidents_table()
            self.detail_text.delete("1.0", "end")
            self.response_status_var.set(f"Incident {inc_id} deleted.")

    def _run_deauth_attack(self, incident_id, ap_mac, ap_channel, interface, stop_event):
        ap_mac = ap_mac.lower()
        broadcast = "ff:ff:ff:ff:ff:ff"
        clients = set()

        if self.hopper_thread:
            self.hopper_thread.paused.set()

        if ap_channel:
            subprocess.run(
                ["iw", "dev", interface, "set", "channel", str(ap_channel)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=2,
            )

        def track_clients(pkt):
            if pkt.haslayer(Dot11):
                a1 = (pkt[Dot11].addr1 or "").lower()
                a2 = (pkt[Dot11].addr2 or "").lower()
                a3 = (pkt[Dot11].addr3 or "").lower()
                if ap_mac in (a1, a2, a3):
                    for mac in (a1, a2):
                        if (
                            mac
                            and mac != ap_mac
                            and mac != broadcast
                            and not mac.startswith("33:33:")
                            and not mac.startswith("01:00:5e")
                        ):
                            clients.add(mac)

        sniffer = threading.Thread(
            target=lambda: sniff(
                iface=interface,
                prn=track_clients,
                store=False,
                stop_filter=lambda _: stop_event.is_set(),
            ),
            daemon=True,
        )
        sniffer.start()

        print(f"[*] Sending deauth packets to {broadcast} from AP {ap_mac} on {interface} (ch {ap_channel})...")
        try:
            while not stop_event.is_set():
                packets = [
                    RadioTap()
                    / Dot11(addr1=broadcast, addr2=ap_mac, addr3=ap_mac)
                    / Dot11Deauth(reason=7)
                ]
                for client_mac in list(clients):
                    packets.append(
                        RadioTap()
                        / Dot11(addr1=client_mac, addr2=ap_mac, addr3=ap_mac)
                        / Dot11Deauth(reason=7)
                    )
                    packets.append(
                        RadioTap()
                        / Dot11(addr1=ap_mac, addr2=client_mac, addr3=ap_mac)
                        / Dot11Deauth(reason=1)
                    )
                sendp(packets, iface=interface, count=5, inter=0.01, verbose=False)
                time.sleep(0.05)
        finally:
            if not self.deauth_stop_events and self.hopper_thread:
                self.hopper_thread.paused.clear()
            print(f"\n[!] Attack stopped for incident {incident_id}.")

    def start_simulated_response(self):
        inc_id = self._selected_incident_id()
        if inc_id is None:
            return
        incident = next((row for row in self.db.all_incidents() if row[0] == inc_id), None)
        if not incident or incident[5] != "confirmed_rogue":
            messagebox.showwarning(
                "Confirmation required",
                "Confirm the incident as rogue before starting the simulated response.",
            )
            return
        if inc_id in self.response_timer_active:
            self.response_status_var.set(f"Response simulation is already running for incident {inc_id}.")
            return
        self.db.log_action(
            inc_id,
            self.admin_user,
            "simulated_response_started",
            f"Deauth response started for AP {incident[1]}.",
        )
        self.response_timer_active.add(inc_id)
        if DEAUTH_AVAILABLE:
            iface = self.iface_var.get().strip() or "wlan0mon"
            ap_mac = incident[1]
            ap_channel = next(
                (row[2] for row in self.db.all_observed() if row[0].lower() == ap_mac.lower()),
                None,
            )
            atk_stop = threading.Event()
            self.deauth_stop_events[inc_id] = atk_stop
            threading.Thread(
                target=self._run_deauth_attack,
                args=(inc_id, ap_mac, ap_channel, iface, atk_stop),
                daemon=True,
            ).start()
        self.response_status_var.set(
            f"Response running for incident {inc_id} (target AP {incident[1]})."
        )
        self._update_response_timer(inc_id)

    def _check_simulated_responses(self):
        if not self.response_timer_active or not self.scanner_thread:
            return
        if not self.scanner_thread.is_alive():
            return
        now = datetime.utcnow()
        observed = {row[0]: row[-1] for row in self.db.all_observed()}
        for incident_id in tuple(self.response_timer_active):
            incident = next(
                (row for row in self.db.all_incidents() if row[0] == incident_id),
                None,
            )
            if not incident:
                self.response_timer_active.discard(incident_id)
                continue
            last_seen = observed.get(incident[1])
            try:
                age = (now - datetime.fromisoformat(last_seen)).total_seconds()
            except (TypeError, ValueError):
                age = LIVE_AP_TIMEOUT_SECONDS + 1
            if age > LIVE_AP_TIMEOUT_SECONDS:
                self._finish_simulated_response(
                    incident_id,
                    f"Target AP {incident[1]} has not been detected for "
                    f"{LIVE_AP_TIMEOUT_SECONDS} seconds.",
                )

    def _finish_simulated_response(self, incident_id, reason):
        if incident_id not in self.response_timer_active:
            return
        ev = self.deauth_stop_events.pop(incident_id, None)
        if ev:
            ev.set()
        if not self.deauth_stop_events and self.hopper_thread:
            self.hopper_thread.paused.clear()
        self.db.log_action(
            incident_id,
            self.admin_user,
            "simulated_response_ended",
            f"Response stopped: {reason}",
        )
        history = self.db.actions_for_incident(incident_id)
        duration = self._response_duration_seconds(history)
        self.response_timer_active.discard(incident_id)
        self.response_status_var.set(
            f"Response stopped after {self._format_duration(duration)} "
            f"for incident {incident_id}: {reason}"
        )
        self._notify_discord_response_end(incident_id, reason, duration)
        messagebox.showinfo(
            "Response stopped",
            f"Incident {incident_id}: the target AP is no longer detected.\n\n"
            f"{reason}\n"
            f"Response duration: {self._format_duration(duration)}",
        )

    def _notify_discord_response_end(self, incident_id, reason, duration):
        if self.db.get_setting("discord_alerts_enabled", "0") != "1":
            return
        webhook_url = self.db.get_setting("discord_webhook_url")
        if not webhook_url:
            return
        threading.Thread(
            target=self._send_discord_background,
            args=(
                webhook_url,
                "✅ **AirGuard Sentinel response ended**\n"
                f"Incident ID: `{incident_id}`\n"
                f"Reason: {reason}\n"
                f"Response duration: **{self._format_duration(duration)}**",
            ),
            daemon=True,
        ).start()

    def _update_response_timer(self, incident_id):
        if incident_id not in self.response_timer_active:
            return
        history = self.db.actions_for_incident(incident_id)
        started = next(
            (timestamp for _, action, _, timestamp in reversed(history)
             if action == "simulated_response_started"),
            None,
        )
        if started:
            try:
                elapsed = max(
                    0,
                    int((datetime.utcnow() - datetime.fromisoformat(started)).total_seconds()),
                )
                self.response_status_var.set(
                    f"Response running: {self._format_duration(elapsed)} "
                    f"(incident {incident_id})."
                )
            except ValueError:
                pass
        self.after(1000, lambda: self._update_response_timer(incident_id))

    def skip_response(self):
        inc_id = self._selected_incident_id()
        if inc_id is None:
            return
        ev = self.deauth_stop_events.pop(inc_id, None)
        if ev:
            ev.set()
        if not self.deauth_stop_events and self.hopper_thread:
            self.hopper_thread.paused.clear()
        self.db.log_action(
            inc_id,
            self.admin_user,
            "response_skipped",
            "Administrator stopped / skipped the response.",
        )
        self.response_timer_active.discard(inc_id)
        self.response_status_var.set(f"Response stopped / skipped for incident {inc_id}.")

    @staticmethod
    def _response_duration_seconds(history):
        started = next(
            (ts for _, action, _, ts in reversed(history)
             if action == "simulated_response_started"),
            None,
        )
        ended = next(
            (ts for _, action, _, ts in reversed(history)
             if action in {"response_skipped", "simulated_response_ended"}),
            None,
        )
        if not started or not ended:
            return None
        try:
            return max(
                0,
                int((datetime.fromisoformat(ended) - datetime.fromisoformat(started)).total_seconds()),
            )
        except ValueError:
            return None

    @staticmethod
    def _format_duration(seconds):
        if seconds is None:
            return "not completed"
        minutes, remaining = divmod(seconds, 60)
        hours, minutes = divmod(minutes, 60)
        if hours:
            return f"{hours}h {minutes}m {remaining}s"
        if minutes:
            return f"{minutes}m {remaining}s"
        return f"{remaining}s"

    # ---------------- Reports ----------------
    def export_csv(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "airguard_incident_report.csv")
        with open(path, "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow([
                "Incident ID", "SSID", "BSSID", "Score", "Status", "Created",
                "Updated", "Reasons", "Response Started", "Response Ended",
                "Response Duration (seconds)",
            ])
            for inc in self.db.all_incidents():
                inc_id, bssid, ssid, score, reasons_json, status, created, updated = inc
                history = self.db.actions_for_incident(inc_id)
                response_started = next(
                    (ts for _, action, _, ts in history if action == "simulated_response_started"),
                    "",
                )
                response_ended = next(
                    (ts for _, action, _, ts in reversed(history)
                     if action in {"response_skipped", "simulated_response_ended"}),
                    "",
                )
                duration = ""
                if response_started and response_ended:
                    try:
                        duration = int(
                            (datetime.fromisoformat(response_ended)
                             - datetime.fromisoformat(response_started)).total_seconds()
                        )
                    except ValueError:
                        duration = ""
                writer.writerow([inc_id, ssid, bssid, score, status, created, updated,
                                  "; ".join(json.loads(reasons_json)), response_started,
                                  response_ended, duration])
        self.export_status.config(text=f"Exported to {path}")


def main(background=False, interface=None):
    db = Database()
    if background:
        if not interface:
            raise RuntimeError("An interface is required in background mode.")
        BackgroundMonitor(db, interface).run()
        return

    def launch_main(username, role):
        app = MainApp(db, username)
        app.mainloop()

    login = LoginWindow(db, launch_main)
    login.mainloop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AirGuard Sentinel wireless monitoring console.")
    parser.add_argument(
        "--background",
        action="store_true",
        help="Run headless monitoring and send configured Discord incident alerts.",
    )
    parser.add_argument(
        "--interface",
        default="wlx90de80fae2c7",
        help="Monitor-mode interface for --background (default: wlx90de80fae2c7).",
    )
    args = parser.parse_args()
    try:
        main(background=args.background, interface=args.interface)
    except RuntimeError as exc:
        print(f"AirGuard Sentinel: {exc}", file=sys.stderr)
        raise SystemExit(1)