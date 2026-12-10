#!/usr/bin/env python3
"""
AIRGUARD SENTINEL - Rogue Wi-Fi Detection & Admin Response GUI
=================================================================
Run as root (needed for packet capture): sudo python3 airguard_sentinel_gui.py

Requires a wireless adapter already switched into monitor mode, e.g.:
    sudo airmon-ng check kill
    sudo airmon-ng start wlx90de80fae2c7
(this creates a monitor-mode interface, often named <iface>mon)

NOTE ON SCOPE: This tool DETECTS and LOGS rogue/Evil-Twin access points and
gives an administrator a controlled, justified response workflow. It does
NOT automatically transmit any attack/countermeasure traffic. The
`execute_authorized_response()` function below is an intentionally empty
hook: wire it to whatever action your own authorized infrastructure
supports (e.g. disabling a switch port via your network controller's API,
or triggering a ticket in your SOC tooling). That keeps every active
response a deliberate, logged, human-authorized action instead of code
that fires automatically on a classifier's output.
"""

import os
import sys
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
from tkinter import ttk, messagebox, simpledialog
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "airguard.db")

# Scapy is only needed on the machine that actually has the wireless adapter.
try:
    from scapy.all import sniff, Dot11, Dot11Beacon, Dot11Elt, RadioTap
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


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
        """)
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
                   "FROM trusted_aps WHERE ssid=?", (ssid,))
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
        c.execute("SELECT id FROM incidents WHERE bssid=? AND status='open'", (bssid,))
        return c.fetchone()

    def create_incident(self, bssid, ssid, score, reasons):
        now = datetime.utcnow().isoformat()
        with self.lock:
            self.conn.execute(
                "INSERT INTO incidents (bssid, ssid, score, reasons, status, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (bssid, ssid, score, json.dumps(reasons), "open", now, now),
            )
            self.conn.commit()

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

        trusted_bssids = {t[1] for t in trusted_matches}
        if observed["bssid"] not in trusted_bssids:
            score += cls.WEIGHTS["ssid_match_bssid_unknown"]
            reasons.append("Trusted SSID broadcast from an unregistered BSSID (possible Evil Twin)")

            ref = trusted_matches[0]  # (ssid, bssid, channel, encryption, vendor_oui, rssi_min, rssi_max)
            if cls._enc_rank(observed["encryption"]) < cls._enc_rank(ref[3]):
                score += cls.WEIGHTS["encryption_downgrade"]
                reasons.append(f"Encryption downgraded vs baseline ({ref[3]} -> {observed['encryption']})")

            if observed["vendor_oui"] and ref[4] and observed["vendor_oui"] != ref[4]:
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

    def run(self):
        i = 0
        while not self.stop_event.is_set():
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
            if self.stop_event.is_set():
                return True  # stops sniff()
            ap = self._parse_beacon(pkt)
            if ap:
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


# ---------------------------------------------------------------------------
# GUI
# ---------------------------------------------------------------------------
class LoginWindow(tk.Tk):
    def __init__(self, db: Database, on_success):
        super().__init__()
        self.db = db
        self.on_success = on_success
        self.title("AIRGUARD SENTINEL - Admin Login")
        self.geometry("380x260")
        self.resizable(False, False)
        self.configure(bg="#0f1420")

        tk.Label(self, text="AIRGUARD SENTINEL", fg="#4fd1c5", bg="#0f1420",
                  font=("Segoe UI", 16, "bold")).pack(pady=(25, 0))
        tk.Label(self, text="Rogue Wi-Fi Detection & Response", fg="#9aa5b1", bg="#0f1420",
                  font=("Segoe UI", 9)).pack(pady=(0, 20))

        form = tk.Frame(self, bg="#0f1420")
        form.pack()
        tk.Label(form, text="Username", fg="white", bg="#0f1420").grid(row=0, column=0, sticky="w", pady=5)
        self.user_var = tk.StringVar(value="admin")
        tk.Entry(form, textvariable=self.user_var, width=28).grid(row=0, column=1, pady=5)

        tk.Label(form, text="Password", fg="white", bg="#0f1420").grid(row=1, column=0, sticky="w", pady=5)
        self.pass_var = tk.StringVar()
        tk.Entry(form, textvariable=self.pass_var, show="*", width=28).grid(row=1, column=1, pady=5)

        tk.Button(self, text="Log In", command=self.try_login, bg="#4fd1c5",
                  fg="#0f1420", font=("Segoe UI", 10, "bold"), width=20).pack(pady=20)
        tk.Label(self, text="Default: admin / admin123  (change it after first login)",
                  fg="#5a6472", bg="#0f1420", font=("Segoe UI", 8)).pack()

        self.bind("<Return>", lambda e: self.try_login())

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
    RISK_COLORS = {"HIGH RISK": "#ff4d4f", "SUSPICIOUS": "#faad14", "LOW / UNKNOWN": "#52c41a"}

    def __init__(self, db: Database, admin_user: str):
        super().__init__()
        self.db = db
        self.admin_user = admin_user
        self.title(f"AIRGUARD SENTINEL - logged in as {admin_user}")
        self.geometry("1180x760")
        self.minsize(980, 620)

        self.scan_queue = queue.Queue()
        self.stop_event = threading.Event()
        self.scanner_thread = None
        self.hopper_thread = None

        self._build_ui()
        self._refresh_trusted_table()
        self._refresh_incidents_table()
        self.after(500, self._poll_queue)

    # ---------------- UI construction ----------------
    def _build_ui(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=28, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))
        style.configure("TNotebook.Tab", padding=(14, 7))

        top = tk.Frame(self, bg="#0f1420")
        top.pack(fill="x")
        tk.Label(top, text="AIRGUARD SENTINEL", fg="#4fd1c5", bg="#0f1420",
                  font=("Segoe UI", 14, "bold")).pack(side="left", padx=12, pady=8)
        tk.Label(top, text=f"user: {self.admin_user}", fg="#9aa5b1", bg="#0f1420").pack(side="right", padx=12)

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True)

        self.tab_scan = ttk.Frame(self.notebook)
        self.tab_trusted = ttk.Frame(self.notebook)
        self.tab_live = ttk.Frame(self.notebook)
        self.tab_incidents = ttk.Frame(self.notebook)
        self.tab_reports = ttk.Frame(self.notebook)

        self.notebook.add(self.tab_scan, text="  Scan Control  ")
        self.notebook.add(self.tab_trusted, text="  Trusted AP Registry  ")
        self.notebook.add(self.tab_live, text="  Live Monitor  ")
        self.notebook.add(self.tab_incidents, text="  Incidents  ")
        self.notebook.add(self.tab_reports, text="  Reports  ")

        self._build_scan_tab()
        self._build_trusted_tab()
        self._build_live_tab()
        self._build_incidents_tab()
        self._build_reports_tab()

    def _build_scan_tab(self):
        f = self.tab_scan
        tk.Label(f, text="Monitor-mode interface name:", font=("Segoe UI", 10)).pack(anchor="w", padx=15, pady=(15, 0))
        self.iface_var = tk.StringVar(value="wlx90de80fae2c7mon")
        tk.Entry(f, textvariable=self.iface_var, width=40).pack(anchor="w", padx=15, pady=5)

        if not SCAPY_AVAILABLE:
            tk.Label(f, text="NOTE: scapy not installed in this environment - running in SIMULATION mode "
                              "(demo evil-twin feed). Install scapy and run as root on the machine with the "
                              "adapter for real capture: pip install scapy",
                     fg="#d48806", wraplength=850, justify="left").pack(anchor="w", padx=15, pady=(0, 10))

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

        tk.Label(f, text=(
            "Setup reminder (run once, on the machine with the adapter, before Start Scan):\n"
            "  sudo airmon-ng check kill\n"
            "  sudo airmon-ng start wlx90de80fae2c7\n"
            "  -> creates the monitor-mode interface to type into the field above.\n"
            "This GUI must then also be run with sufficient privileges to capture packets (sudo)."
        ), justify="left", fg="#5a6472").pack(anchor="w", padx=15, pady=15)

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
        cols = ("ssid", "bssid", "channel", "encryption", "oui", "rssi", "score", "risk", "last_seen")
        self.live_tree = ttk.Treeview(f, columns=cols, show="headings", selectmode="browse")
        for c in cols:
            self.live_tree.heading(c, text=c.upper())
            self.live_tree.column(c, width=110, anchor="center")
        self.live_tree.column("ssid", width=170, anchor="w")
        self.live_tree.column("bssid", width=145, anchor="w")
        self.live_tree.column("last_seen", width=185, anchor="w")
        tree_frame = ttk.Frame(f)
        tree_frame.pack(fill="both", expand=True, padx=15, pady=(15, 5))
        self.live_tree.pack(in_=tree_frame, fill="both", expand=True, side="left")
        live_scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.live_tree.yview)
        live_scroll.pack(side="right", fill="y")
        self.live_tree.configure(yscrollcommand=live_scroll.set)
        self.live_tree.bind("<<TreeviewSelect>>", self._show_selected_ap)
        for risk, color in self.RISK_COLORS.items():
            self.live_tree.tag_configure(risk, background=color, foreground="white")

        detail = tk.LabelFrame(f, text="Selected AP information", padx=10, pady=8)
        detail.pack(fill="x", padx=15, pady=(5, 15))
        self.ap_detail_var = tk.StringVar(value="Select an access point above to view its information.")
        tk.Label(detail, textvariable=self.ap_detail_var, justify="left", anchor="w",
                 font=("Segoe UI", 10), wraplength=900).pack(side="left", fill="x", expand=True)
        tk.Button(detail, text="Add Selected AP to Trusted APs", bg="#4fd1c5",
                  command=self.add_selected_ap_to_trusted).pack(side="right", padx=(10, 0))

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

    def _build_reports_tab(self):
        f = self.tab_reports
        tk.Label(f, text="Export all incidents and their response history to CSV.",
                 font=("Segoe UI", 10)).pack(anchor="w", padx=15, pady=15)
        tk.Button(f, text="Export Incidents to CSV", bg="#4fd1c5",
                  command=self.export_csv).pack(anchor="w", padx=15)
        self.export_status = tk.Label(f, text="", fg="#52c41a")
        self.export_status.pack(anchor="w", padx=15, pady=10)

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

    # ---------------- Scan control ----------------
    def start_scan(self):
        iface = self.iface_var.get().strip()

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

    def stop_scan(self):
        self.stop_event.set()
        self.status_var.set("Status: stopped")
        self.start_btn.config(state="normal")
        self.stop_btn.config(state="disabled")

    def _poll_queue(self):
        updated = False
        while not self.scan_queue.empty():
            ap = self.scan_queue.get_nowait()
            if "__error__" in ap:
                messagebox.showerror("Scanner error", ap["__error__"])
                self.stop_scan()
                continue
            self._process_observed_ap(ap)
            updated = True
        if updated:
            self._refresh_live_table()
            self._refresh_incidents_table()
        if self.hopper_thread and self.hopper_thread.last_error and self.scanner_thread and self.scanner_thread.is_alive():
            self.status_var.set(f"Status: scanning, but channel hop failing: {self.hopper_thread.last_error}")
        self.after(1000, self._poll_queue)

    def _process_observed_ap(self, ap):
        if self.db.is_whitelisted(ap["bssid"]):
            score, reasons = 0, ["Whitelisted by administrator"]
        else:
            trusted_matches = self.db.trusted_by_ssid(ap["ssid"])
            score, reasons = DetectionEngine.score(ap, trusted_matches)
        self.db.upsert_observed(ap, score, reasons)

        if score >= 31 and not self.db.is_whitelisted(ap["bssid"]):
            if not self.db.open_incident_for_bssid(ap["bssid"]):
                self.db.create_incident(ap["bssid"], ap["ssid"], score, reasons)

    def _refresh_live_table(self):
        self.live_tree.delete(*self.live_tree.get_children())
        for bssid, ssid, channel, enc, oui, rssi, score, reasons_json, last_seen in self.db.all_observed():
            risk = DetectionEngine.classify(score or 0)
            self.live_tree.insert("", "end",
                                   values=(ssid, bssid, channel, enc, oui, rssi, score, risk, last_seen),
                                   tags=(risk,))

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

    def add_selected_ap_to_trusted(self):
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
        self.notebook.select(self.tab_trusted)
        messagebox.showinfo(
            "AP information copied",
            "The selected AP information was copied into the Trusted AP form.\n"
            "Review it, then click Add / Update to save it."
        )

    # ---------------- Incidents ----------------
    def _refresh_incidents_table(self):
        self.inc_tree.delete(*self.inc_tree.get_children())
        for inc in self.db.all_incidents():
            inc_id, bssid, ssid, score, reasons_json, status, created, updated = inc
            self.inc_tree.insert("", "end", values=(inc_id, ssid, bssid, score, status, created))

    def _show_incident_detail(self, event=None):
        sel = self.inc_tree.selection()
        self.detail_text.delete("1.0", "end")
        if not sel:
            return
        inc_id = self.inc_tree.item(sel[0])["values"][0]
        for inc in self.db.all_incidents():
            if inc[0] == inc_id:
                reasons = json.loads(inc[4])
                self.detail_text.insert("end", "\n".join(f"- {r}" for r in reasons))
                history = self.db.actions_for_incident(inc_id)
                if history:
                    self.detail_text.insert("end", "\n\nResponse history:\n")
                    for admin_user, action, justification, ts in history:
                        self.detail_text.insert("end", f"[{ts}] {admin_user}: {action} - {justification}\n")

    def _selected_incident_id(self):
        sel = self.inc_tree.selection()
        if not sel:
            messagebox.showinfo("No selection", "Select an incident first.")
            return None
        return self.inc_tree.item(sel[0])["values"][0]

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
        self.execute_authorized_response(inc_id, justification)
        self._refresh_incidents_table()
        messagebox.showinfo(
            "Logged",
            "Incident marked as confirmed rogue and logged.\n\n"
            "No automatic wireless countermeasure was transmitted. If your lab has a "
            "separately authorized response procedure (e.g. disabling a switch port, "
            "physically locating the device, or your own tooling), trigger it manually "
            "and record it here via the action log.")

    def execute_authorized_response(self, incident_id, justification):
        """Intentional no-op hook. Wire this to YOUR OWN authorized infrastructure
        action (e.g. a call to your switch/controller API to shut a port, or a ticket
        creation call) -- never to raw wireless attack/injection code. Always keep this
        gated behind an explicit, logged, human decision as done above."""
        self.db.log_action(incident_id, self.admin_user, "response_hook_called",
                            "No automatic action configured (see execute_authorized_response).")

    # ---------------- Reports ----------------
    def export_csv(self):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "airguard_incident_report.csv")
        with open(path, "w", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["Incident ID", "SSID", "BSSID", "Score", "Status", "Created", "Updated", "Reasons"])
            for inc in self.db.all_incidents():
                inc_id, bssid, ssid, score, reasons_json, status, created, updated = inc
                writer.writerow([inc_id, ssid, bssid, score, status, created, updated,
                                  "; ".join(json.loads(reasons_json))])
        self.export_status.config(text=f"Exported to {path}")


def main():
    db = Database()

    def launch_main(username, role):
        app = MainApp(db, username)
        app.mainloop()

    login = LoginWindow(db, launch_main)
    login.mainloop()


if __name__ == "__main__":
    main()