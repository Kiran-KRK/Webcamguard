"""
╔══════════════════════════════════════════════════════════╗
║         WebcamGuard - Webcam Security Tool               ║
║         Frontend UI using CustomTkinter                  ║
║         Group 11 | CSD 334 Mini Project                  ║
╚══════════════════════════════════════════════════════════╝
"""

import customtkinter as ctk
import tkinter as tk
from tkinter import ttk, messagebox
import threading
import time
import datetime

# ── Backend imports ───────────────────────────────────────
from database import (
    create_database, check_login,
    save_access_log, save_threat,
    get_all_logs, get_threat_count,
    change_password
)
from monitor  import get_webcam_processes, block_webcam, unblock_webcam
from notifier import notify_safe, notify_threat
from background import start_watching, stop_watching, get_stats

# ── ML & Network imports (Phase 4) ────────────────────
try:
    from network_monitor import (
        start_network_monitor, stop_network_monitor,
        get_network_stats
    )
    from ml_detector import load_model, predict_from_summary
    ML_AVAILABLE = load_model()
except Exception as _ml_err:
    ML_AVAILABLE = False
    print(f"⚠️  ML/Network not available: {_ml_err}")

# ── App-wide settings ─────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ── Color Palette ─────────────────────────────────────────
BG_DARK       = "#0A0F1E"
BG_CARD       = "#111827"
BG_NAV        = "#0D1B3E"
ACCENT_CYAN   = "#00D4FF"
ACCENT_GREEN  = "#00E5A0"
ACCENT_ORANGE = "#FF8C42"
ACCENT_RED    = "#FF4757"
ACCENT_PURPLE = "#A855F7"
TEXT_WHITE    = "#FFFFFF"
TEXT_GRAY     = "#B0BEC5"
TEXT_DARK     = "#0A0F1E"


# ══════════════════════════════════════════════════════════
#  LOGIN WINDOW
# ══════════════════════════════════════════════════════════
class LoginWindow(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("WebcamGuard — Login")
        self.geometry("480x580")
        self.resizable(False, False)
        self.configure(fg_color=BG_DARK)
        self._build_ui()
        self._center_window()

    def _center_window(self):
        self.update_idletasks()
        w = self.winfo_width()
        h = self.winfo_height()
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()
        self.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")

    def _build_ui(self):
        top_bar = ctk.CTkFrame(self, height=6, fg_color=ACCENT_CYAN, corner_radius=0)
        top_bar.pack(fill="x", side="top")

        logo_frame = ctk.CTkFrame(self, fg_color="transparent")
        logo_frame.pack(pady=(40, 10))

        ctk.CTkLabel(logo_frame, text="🛡️",
                      font=ctk.CTkFont(size=54),
                      text_color=ACCENT_CYAN).pack()
        ctk.CTkLabel(logo_frame, text="WebcamGuard",
                      font=ctk.CTkFont(size=28, weight="bold"),
                      text_color=TEXT_WHITE).pack()
        ctk.CTkLabel(logo_frame,
                      text="Webcam Security & Threat Detection Tool",
                      font=ctk.CTkFont(size=12),
                      text_color=TEXT_GRAY).pack(pady=(4, 0))

        card = ctk.CTkFrame(self, fg_color=BG_CARD, corner_radius=16)
        card.pack(padx=40, pady=24, fill="x")

        ctk.CTkLabel(card, text="Sign In",
                      font=ctk.CTkFont(size=18, weight="bold"),
                      text_color=TEXT_WHITE).pack(pady=(24, 16))

        ctk.CTkLabel(card, text="Username",
                      font=ctk.CTkFont(size=12),
                      text_color=TEXT_GRAY, anchor="w").pack(padx=30, fill="x")
        self.username_entry = ctk.CTkEntry(
            card, placeholder_text="Enter your username",
            height=42, corner_radius=8,
            fg_color="#1E293B", border_color=ACCENT_CYAN,
            text_color=TEXT_WHITE, font=ctk.CTkFont(size=13)
        )
        self.username_entry.pack(padx=30, pady=(4, 12), fill="x")

        ctk.CTkLabel(card, text="Password",
                      font=ctk.CTkFont(size=12),
                      text_color=TEXT_GRAY, anchor="w").pack(padx=30, fill="x")
        self.password_entry = ctk.CTkEntry(
            card, placeholder_text="Enter your password",
            show="●", height=42, corner_radius=8,
            fg_color="#1E293B", border_color=ACCENT_CYAN,
            text_color=TEXT_WHITE, font=ctk.CTkFont(size=13)
        )
        self.password_entry.pack(padx=30, pady=(4, 6), fill="x")

        self.show_pass_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(
            card, text="Show password",
            variable=self.show_pass_var,
            command=self._toggle_password,
            text_color=TEXT_GRAY, font=ctk.CTkFont(size=11),
            fg_color=ACCENT_CYAN, hover_color="#0099BB"
        ).pack(padx=30, anchor="w", pady=(0, 16))

        self.login_btn = ctk.CTkButton(
            card, text="Login  →",
            height=44, corner_radius=8,
            fg_color=ACCENT_CYAN, hover_color="#0099BB",
            text_color=TEXT_DARK,
            font=ctk.CTkFont(size=14, weight="bold"),
            command=self._do_login
        )
        self.login_btn.pack(padx=30, pady=(0, 8), fill="x")

        self.error_label = ctk.CTkLabel(
            card, text="",
            font=ctk.CTkFont(size=11),
            text_color=ACCENT_RED
        )
        self.error_label.pack(pady=(0, 16))

        ctk.CTkLabel(
            self,
            text="Default: admin / admin123   |   Group 11 — CSD 334",
            font=ctk.CTkFont(size=10), text_color=TEXT_GRAY
        ).pack(pady=(0, 20))

        self.bind("<Return>", lambda e: self._do_login())

    def _toggle_password(self):
        self.password_entry.configure(
            show="" if self.show_pass_var.get() else "●"
        )

    def _do_login(self):
        username = self.username_entry.get().strip()
        password = self.password_entry.get().strip()

        if not username or not password:
            self.error_label.configure(text="⚠  Please fill in both fields.")
            return

        if check_login(username, password):
            self.error_label.configure(text="")
            self.login_btn.configure(text="Loading...", state="disabled")
            self.after(800, lambda: self._open_main(username))
        else:
            self.error_label.configure(text="✖  Invalid username or password.")
            self.password_entry.delete(0, "end")
            self.password_entry.focus()

    def _open_main(self, username):
        self.destroy()
        app = MainApp(username=username)
        app.mainloop()


# ══════════════════════════════════════════════════════════
#  MAIN APPLICATION
# ══════════════════════════════════════════════════════════
class MainApp(ctk.CTk):
    def __init__(self, username="admin"):
        super().__init__()
        self.username     = username
        self.title("WebcamGuard — Webcam Security Tool")
        self.geometry("1280x780")
        self.minsize(1100, 680)
        self.configure(fg_color=BG_DARK)

        self.webcam_active = False
        self.monitoring    = False
        self.threat_count  = 0
        self.packet_count  = 0
        self.log_entries   = []

        self._build_layout()
        self._show_page("dashboard")
        self._center_window()
        self._start_clock()
        self._start_background_watcher()
        self.after(500, self._load_db_logs)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _on_close(self):
        stop_watching()
        try:
            stop_network_monitor()
        except Exception:
            pass
        self.destroy()

    def _center_window(self):
        self.update_idletasks()
        w, h = self.winfo_width(), self.winfo_height()
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")

    def _start_background_watcher(self):
        def watcher_callback(data):
            self.after(0, lambda: self._on_watcher_update(data))
        start_watching(callback=watcher_callback)
        self.add_log("INFO", "🛡️ WebcamGuard background watcher started.")

    def _on_watcher_update(self, data):
        real_threats = data.get("threat_count", 0)
        if real_threats > self.threat_count:
            self.threat_count = real_threats
            self.pages["dashboard"].update_threat_count(self.threat_count)

        processes = data.get("processes", [])
        if processes:
            self.pages["webcam"].update_process_list(processes)
            self.pages["dashboard"].update_webcam_status(True)
        else:
            self.pages["dashboard"].update_webcam_status(False)

        self.pages["dashboard"].update_scan_count(
            data.get("scan_count", 0)
        )

    def _load_db_logs(self):
        try:
            logs = get_all_logs()
            for log in logs[-50:]:
                entry = {
                    "time":    log[4][:8] if log[4] else "00:00:00",
                    "level":   log[5] if log[5] else "INFO",
                    "message": f"{log[1]} | PID:{log[2]} | {log[3]}"
                }
                self.log_entries.append(entry)
                self.pages["logs"].add_entry(entry)
        except Exception as e:
            self.add_log("INFO", f"Log load: {e}")

    def _build_layout(self):
        self._build_topbar()
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)

        self._build_sidebar(body)

        self.content_frame = ctk.CTkFrame(body, fg_color=BG_DARK, corner_radius=0)
        self.content_frame.grid(row=0, column=1, sticky="nsew")
        self.content_frame.grid_rowconfigure(0, weight=1)
        self.content_frame.grid_columnconfigure(0, weight=1)

        self.pages = {}
        self.pages["dashboard"] = DashboardPage(self.content_frame, self)
        self.pages["traffic"]   = TrafficPage(self.content_frame, self)
        self.pages["webcam"]    = WebcamPage(self.content_frame, self)
        self.pages["logs"]      = LogsPage(self.content_frame, self)
        self.pages["profile"]   = ProfilePage(self.content_frame, self)

        for page in self.pages.values():
            page.grid(row=0, column=0, sticky="nsew")

    def _build_topbar(self):
        bar = ctk.CTkFrame(self, height=54, fg_color=BG_NAV, corner_radius=0)
        bar.pack(fill="x", side="top")
        bar.pack_propagate(False)

        ctk.CTkLabel(bar, text="🛡️  WebcamGuard",
                      font=ctk.CTkFont(size=17, weight="bold"),
                      text_color=ACCENT_CYAN).pack(side="left", padx=20, pady=10)

        right = ctk.CTkFrame(bar, fg_color="transparent")
        right.pack(side="right", padx=20)

        self.status_dot = ctk.CTkLabel(
            right, text="● PROTECTED",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=ACCENT_GREEN
        )
        self.status_dot.pack(side="right", padx=(10, 0))

        self.clock_label = ctk.CTkLabel(right, text="",
                                         font=ctk.CTkFont(size=12),
                                         text_color=TEXT_GRAY)
        self.clock_label.pack(side="right")

        ctk.CTkFrame(self, height=3, fg_color=ACCENT_CYAN,
                      corner_radius=0).pack(fill="x", side="top")

    def _build_sidebar(self, parent):
        sidebar = ctk.CTkFrame(parent, width=210, fg_color=BG_NAV, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.pack_propagate(False)
        sidebar.grid_propagate(False)

        nav_items = [
            ("📊", "Dashboard",       "dashboard"),
            ("📡", "Traffic Monitor", "traffic"),
            ("🎥", "Webcam Control",  "webcam"),
            ("📋", "Threat Logs",     "logs"),
            ("👤", "Profile",         "profile"),
        ]

        ctk.CTkLabel(sidebar, text="NAVIGATION",
                      font=ctk.CTkFont(size=10),
                      text_color=TEXT_GRAY).pack(pady=(20, 8), padx=20, anchor="w")

        self.nav_buttons = {}
        for icon, label, key in nav_items:
            btn = ctk.CTkButton(
                sidebar, text=f"  {icon}  {label}",
                anchor="w", height=44,
                fg_color="transparent", hover_color="#1E3A5F",
                text_color=TEXT_GRAY, font=ctk.CTkFont(size=13),
                corner_radius=8,
                command=lambda k=key: self._show_page(k)
            )
            btn.pack(fill="x", padx=12, pady=2)
            self.nav_buttons[key] = btn

        ctk.CTkFrame(sidebar, height=1, fg_color="#1E3A5F").pack(fill="x", padx=16, pady=16)

        ctk.CTkLabel(sidebar, text="WebcamGuard v1.0\nCSD 334 — Group 11",
                      font=ctk.CTkFont(size=10), text_color=TEXT_GRAY,
                      justify="left").pack(side="bottom", padx=20, pady=20, anchor="w")

    def _show_page(self, key):
        for k, btn in self.nav_buttons.items():
            if k == key:
                btn.configure(fg_color="#1E3A5F", text_color=ACCENT_CYAN)
            else:
                btn.configure(fg_color="transparent", text_color=TEXT_GRAY)
        self.pages[key].tkraise()

    def _start_clock(self):
        def update():
            now = datetime.datetime.now().strftime("%d %b %Y   %H:%M:%S")
            self.clock_label.configure(text=now)
            self.after(1000, update)
        update()

    def add_log(self, level, message):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        entry = {"time": ts, "level": level, "message": message}
        self.log_entries.append(entry)
        self.pages["logs"].add_entry(entry)
        if level == "THREAT":
            self.threat_count += 1
            self.pages["dashboard"].update_threat_count(self.threat_count)
        self.pages["dashboard"].add_alert_row(ts, level, message)


# ══════════════════════════════════════════════════════════
#  PAGE 1: DASHBOARD
# ══════════════════════════════════════════════════════════
class DashboardPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color=BG_DARK)
        self.app = app
        self._build()

    def _build(self):
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=28, pady=(24, 4))
        ctk.CTkLabel(hdr, text="Dashboard",
                      font=ctk.CTkFont(size=22, weight="bold"),
                      text_color=TEXT_WHITE).pack(side="left")
        ctk.CTkLabel(hdr, text="System Overview & Quick Status",
                      font=ctk.CTkFont(size=12),
                      text_color=TEXT_GRAY).pack(side="left", padx=16, pady=6)

        cards_row = ctk.CTkFrame(self, fg_color="transparent")
        cards_row.pack(fill="x", padx=28, pady=(10, 0))
        cards_row.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.card_widgets = {}
        stats = [
            ("🛡️", "Protection Status", "ACTIVE",  ACCENT_GREEN,  "status"),
            ("🎥", "Webcam Status",      "FREE",    ACCENT_GREEN,  "webcam"),
            ("⚠️", "Threats Detected",   "0",       ACCENT_RED,    "threats"),
            ("🔍", "Total Scans",        "0",       ACCENT_CYAN,   "scans"),
        ]

        for col, (icon, title, value, color, key) in enumerate(stats):
            card = ctk.CTkFrame(cards_row, fg_color=BG_CARD, corner_radius=14)
            card.grid(row=0, column=col, padx=6, pady=6, sticky="nsew")
            ctk.CTkFrame(card, height=4, fg_color=color, corner_radius=0).pack(fill="x")
            ctk.CTkLabel(card, text=icon, font=ctk.CTkFont(size=26)).pack(pady=(14, 2))
            ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=11),
                          text_color=TEXT_GRAY).pack()
            val_lbl = ctk.CTkLabel(card, text=value,
                                    font=ctk.CTkFont(size=22, weight="bold"),
                                    text_color=color)
            val_lbl.pack(pady=(4, 16))
            self.card_widgets[key] = val_lbl

        mid = ctk.CTkFrame(self, fg_color="transparent")
        mid.pack(fill="both", expand=True, padx=28, pady=16)
        mid.grid_columnconfigure(0, weight=2)
        mid.grid_columnconfigure(1, weight=1)
        mid.grid_rowconfigure(0, weight=1)

        alert_panel = ctk.CTkFrame(mid, fg_color=BG_CARD, corner_radius=14)
        alert_panel.grid(row=0, column=0, padx=(0, 10), sticky="nsew")
        ctk.CTkLabel(alert_panel, text="🔔  Recent Alerts",
                      font=ctk.CTkFont(size=14, weight="bold"),
                      text_color=TEXT_WHITE).pack(padx=16, pady=(14, 8), anchor="w")
        ctk.CTkFrame(alert_panel, height=1, fg_color="#1E3A5F").pack(fill="x", padx=16)
        self.alert_list = ctk.CTkScrollableFrame(alert_panel, fg_color="transparent")
        self.alert_list.pack(fill="both", expand=True, padx=8, pady=8)
        self.add_alert_row(
            datetime.datetime.now().strftime("%H:%M:%S"),
            "INFO", "System started. Background watcher active."
        )

        action_panel = ctk.CTkFrame(mid, fg_color=BG_CARD, corner_radius=14)
        action_panel.grid(row=0, column=1, sticky="nsew")
        ctk.CTkLabel(action_panel, text="⚡  Quick Actions",
                      font=ctk.CTkFont(size=14, weight="bold"),
                      text_color=TEXT_WHITE).pack(padx=16, pady=(14, 8), anchor="w")
        ctk.CTkFrame(action_panel, height=1, fg_color="#1E3A5F").pack(fill="x", padx=16)

        for txt, color, cmd in [
            ("▶  Start Monitoring",  ACCENT_GREEN,  lambda: self.app._show_page("traffic")),
            ("🎥  Webcam Control",    ACCENT_CYAN,   lambda: self.app._show_page("webcam")),
            ("📋  View Logs",         ACCENT_PURPLE, lambda: self.app._show_page("logs")),
            ("👤  My Profile",        ACCENT_ORANGE, lambda: self.app._show_page("profile")),
        ]:
            ctk.CTkButton(
                action_panel, text=txt, height=40,
                fg_color=color, hover_color=color,
                text_color=TEXT_DARK,
                font=ctk.CTkFont(size=12, weight="bold"),
                corner_radius=8, command=cmd
            ).pack(fill="x", padx=16, pady=6)

    def add_alert_row(self, ts, level, msg):
        colors = {"INFO": ACCENT_CYAN, "WARNING": ACCENT_ORANGE, "THREAT": ACCENT_RED}
        color = colors.get(level, TEXT_GRAY)
        row = ctk.CTkFrame(self.alert_list, fg_color="#1A2740", corner_radius=8)
        row.pack(fill="x", pady=3)
        ctk.CTkLabel(row, text=f"[{ts}]", font=ctk.CTkFont(size=10),
                      text_color=TEXT_GRAY, width=70).pack(side="left", padx=(8, 4))
        ctk.CTkLabel(row, text=level, font=ctk.CTkFont(size=10, weight="bold"),
                      text_color=color, width=60).pack(side="left")
        ctk.CTkLabel(row, text=msg[:80], font=ctk.CTkFont(size=11),
                      text_color=TEXT_WHITE, anchor="w").pack(side="left", padx=6, pady=6)

    def update_threat_count(self, count):
        self.card_widgets["threats"].configure(text=str(count))

    def update_scan_count(self, count):
        self.card_widgets["scans"].configure(text=str(count))

    def update_webcam_status(self, active):
        if active:
            self.card_widgets["webcam"].configure(text="IN USE", text_color=ACCENT_ORANGE)
        else:
            self.card_widgets["webcam"].configure(text="FREE", text_color=ACCENT_GREEN)


# ══════════════════════════════════════════════════════════
#  PAGE 2: TRAFFIC MONITOR — Real ML + Network Monitor
# ══════════════════════════════════════════════════════════
class TrafficPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color=BG_DARK)
        self.app          = app
        self.monitoring   = False
        self.packet_count = 0
        self.threat_count = 0
        self.safe_count   = 0
        self._build()

    def _build(self):
        # ── Header ────────────────────────────────────
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=28, pady=(24, 4))
        ctk.CTkLabel(hdr, text="📡  Network Traffic + ML Analysis",
                      font=ctk.CTkFont(size=22, weight="bold"),
                      text_color=TEXT_WHITE).pack(side="left")
        ml_color = ACCENT_GREEN if ML_AVAILABLE else ACCENT_ORANGE
        ml_text  = "🤖 ML Active" if ML_AVAILABLE else "⚠️ ML Offline"
        ctk.CTkLabel(hdr, text=ml_text,
                      font=ctk.CTkFont(size=11, weight="bold"),
                      text_color=ml_color).pack(side="right")

        # ── Control bar ───────────────────────────────
        ctrl = ctk.CTkFrame(self, fg_color=BG_CARD, corner_radius=12)
        ctrl.pack(fill="x", padx=28, pady=8)
        self.monitor_btn = ctk.CTkButton(
            ctrl, text="▶  Start ML Monitoring", width=200, height=38,
            fg_color=ACCENT_GREEN, hover_color="#00A870",
            text_color=TEXT_DARK, font=ctk.CTkFont(size=13, weight="bold"),
            corner_radius=8, command=self._toggle_monitoring
        )
        self.monitor_btn.pack(side="left", padx=14, pady=10)

        self.stat_vars = {}
        for label, key, color in [
            ("Scans",   "scans",   ACCENT_CYAN),
            ("Threats", "threats", ACCENT_RED),
            ("Safe",    "safe",    ACCENT_GREEN),
            ("Status",  "status",  ACCENT_ORANGE),
        ]:
            f = ctk.CTkFrame(ctrl, fg_color="transparent")
            f.pack(side="right", padx=16)
            v = ctk.StringVar(value="0" if key != "status" else "Idle")
            ctk.CTkLabel(f, text=label, font=ctk.CTkFont(size=10),
                          text_color=TEXT_GRAY).pack()
            ctk.CTkLabel(f, textvariable=v,
                          font=ctk.CTkFont(size=16, weight="bold"),
                          text_color=color).pack()
            self.stat_vars[key] = v

        # ── ML Result Card ────────────────────────────
        self.ml_card = ctk.CTkFrame(self, fg_color=BG_CARD, corner_radius=12)
        self.ml_card.pack(fill="x", padx=28, pady=(0, 8))
        ml_row = ctk.CTkFrame(self.ml_card, fg_color="transparent")
        ml_row.pack(fill="x", padx=16, pady=10)
        ctk.CTkLabel(ml_row, text="🤖  Last ML Result:",
                      font=ctk.CTkFont(size=12, weight="bold"),
                      text_color=TEXT_GRAY).pack(side="left")
        self.ml_result_lbl = ctk.CTkLabel(
            ml_row, text="—  Waiting for scan...",
            font=ctk.CTkFont(size=13, weight="bold"), text_color=TEXT_GRAY)
        self.ml_result_lbl.pack(side="left", padx=12)
        self.ml_reason_lbl = ctk.CTkLabel(
            ml_row, text="", font=ctk.CTkFont(size=11), text_color=TEXT_GRAY)
        self.ml_reason_lbl.pack(side="left", padx=8)
        self.ml_upload_lbl = ctk.CTkLabel(
            ml_row, text="", font=ctk.CTkFont(size=11), text_color=ACCENT_CYAN)
        self.ml_upload_lbl.pack(side="right", padx=8)

        # ── Scan Results Table ────────────────────────
        table_frame = ctk.CTkFrame(self, fg_color=BG_CARD, corner_radius=14)
        table_frame.pack(fill="both", expand=True, padx=28, pady=(0, 16))
        ctk.CTkLabel(table_frame, text="ML Scan History",
                      font=ctk.CTkFont(size=14, weight="bold"),
                      text_color=TEXT_WHITE).pack(padx=16, pady=(14, 4), anchor="w")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Custom.Treeview",
                         background=BG_CARD, foreground=TEXT_WHITE,
                         fieldbackground=BG_CARD, rowheight=28,
                         font=("Calibri", 11))
        style.configure("Custom.Treeview.Heading",
                         background=BG_NAV, foreground=ACCENT_CYAN,
                         font=("Calibri", 11, "bold"))
        style.map("Custom.Treeview", background=[("selected", "#1E3A5F")])

        cols = ("Time", "Packets", "Upload KB/s",
                "Unique IPs", "Bytes Sent", "ML Result", "Confidence")
        self.tree = ttk.Treeview(table_frame, columns=cols,
                                  show="headings", style="Custom.Treeview", height=12)
        for col, w in zip(cols, [80, 80, 100, 90, 100, 110, 100]):
            self.tree.heading(col, text=col)
            self.tree.column(col, width=w, anchor="center")
        self.tree.tag_configure("threat", foreground=ACCENT_RED)
        self.tree.tag_configure("safe",   foreground=ACCENT_GREEN)
        sb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True, padx=10, pady=8)
        sb.pack(side="right", fill="y", pady=8)

    def _toggle_monitoring(self):
        if not self.monitoring:
            self.monitoring = True
            self.monitor_btn.configure(text="⏹  Stop Monitoring",
                                        fg_color=ACCENT_RED, hover_color="#CC2233")
            self.stat_vars["status"].set("LIVE")
            self.app.add_log("INFO", "🌐 Network ML monitoring started.")
            if ML_AVAILABLE:
                def on_net(data):
                    self.after(0, lambda: self._on_scan_result(data))
                try:
                    start_network_monitor(callback=on_net)
                except Exception as e:
                    self.app.add_log("WARNING", f"Network: {e}")
                    threading.Thread(target=self._simulated_ml_loop, daemon=True).start()
            else:
                threading.Thread(target=self._simulated_ml_loop, daemon=True).start()
        else:
            self.monitoring = False
            self.monitor_btn.configure(text="▶  Start ML Monitoring",
                                        fg_color=ACCENT_GREEN, hover_color="#00A870")
            self.stat_vars["status"].set("Stopped")
            self.app.add_log("INFO", "🌐 Network ML monitoring stopped.")
            try:
                stop_network_monitor()
            except Exception:
                pass

    def _on_scan_result(self, data):
        if not self.monitoring:
            return
        summary = data.get("summary", {})
        scan_n  = data.get("scan_number", 0)
        ml_result = {"result": "SAFE", "confidence": 0, "reason": "No data"}
        if ML_AVAILABLE:
            try:
                ml_result = predict_from_summary(summary)
            except Exception as e:
                ml_result = {"result": "SAFE", "confidence": 0, "reason": str(e)}
        self._process_result(summary, ml_result, scan_n)

    def _simulated_ml_loop(self):
        import random
        scan_n = 0
        while self.monitoring:
            time.sleep(10)
            scan_n += 1
            is_threat = random.random() < 0.15
            summary = {
                "packets_captured": random.randint(40, 200),
                "upload_rate_bps":  (random.randint(400, 5000) * 1024 if is_threat
                                     else random.randint(10, 200) * 1024),
                "avg_packet_size":  (random.randint(10000, 50000) if is_threat
                                     else random.randint(200, 1200)),
                "unique_dsts":      (random.randint(15, 40) if is_threat
                                     else random.randint(2, 8)),
                "bytes_sent":       (random.randint(5000, 50000) * 1024 if is_threat
                                     else random.randint(10, 300) * 1024),
                "top_destinations": ([("185.220.101.1", 50)] if is_threat
                                     else [("192.168.1.1", 30)]),
            }
            ml_result = {"result": "SAFE", "confidence": 98,
                         "reason": "Normal traffic pattern"}
            if ML_AVAILABLE:
                try:
                    ml_result = predict_from_summary(summary)
                except Exception:
                    pass
            elif is_threat:
                ml_result = {"result": "THREAT",
                             "confidence": random.randint(88, 99),
                             "reason": "High upload + unknown IPs (simulated)"}
            self.after(0, lambda s=summary, r=ml_result, n=scan_n:
                       self._process_result(s, r, n))

    def _process_result(self, summary, ml_result, scan_n):
        ts        = datetime.datetime.now().strftime("%H:%M:%S")
        result    = ml_result.get("result", "SAFE")
        conf      = ml_result.get("confidence", 0)
        reason    = ml_result.get("reason", "")
        pkts      = summary.get("packets_captured", 0)
        upload_kb = summary.get("upload_rate_bps", 0) / 1024
        unique    = summary.get("unique_dsts", 0)
        sent_kb   = summary.get("bytes_sent", 0) / 1024

        self.packet_count += pkts
        if result == "THREAT":
            self.threat_count += 1
            tag = "threat"

            # AUTO ACTION 1: Log to Threat Logs + Dashboard
            self.app.add_log("THREAT",
                f"🤖 ML THREAT! {conf}% confidence — {reason}")

            # Log suspect IPs
            suspect_ips = ml_result.get("suspect_ips", [])
            if suspect_ips:
                self.app.add_log("THREAT",
                    f"🌐 Suspect IPs: {', '.join(suspect_ips)}")

            # Log suspect processes
            suspect_procs = ml_result.get("suspect_processes", [])
            if suspect_procs:
                for p in suspect_procs:
                    self.app.add_log("THREAT",
                        f"⚠️ Suspect Process: {p['name']} "
                        f"(PID:{p['pid']}) → {p['path']}")
            else:
                self.app.add_log("WARNING",
                    f"📡 No active webcam process found — "
                    f"threat may be network-only")

            # AUTO ACTION 2: Desktop Notification
            try:
                from notifier import notify_threat
                notify_threat(f"ML Detection ({conf}% confidence)", reason)
            except Exception:
                pass

            # AUTO ACTION 3: Save to Database
            try:
                save_threat("ML_NETWORK_THREAT", reason,
                            f"Confidence:{conf}%", "ML_DETECTED")
            except Exception:
                pass

            # AUTO ACTION 4: Auto-block webcam if confidence >= 80%
            if conf >= 80:
                try:
                    from monitor import block_webcam, get_webcam_processes, kill_process
                    for p in get_webcam_processes():
                        try:
                            kill_process(p["pid"])
                        except Exception:
                            pass
                    block_webcam()
                    self.app.add_log("INFO",
                        f"🔒 Webcam AUTO-BLOCKED by ML ({conf}% confidence)")
                    try:
                        wp = self.app.pages["webcam"]
                        wp.webcam_blocked = True
                        wp.block_btn.configure(
                            text="🔓  Unblock Webcam",
                            fg_color=ACCENT_GREEN, hover_color="#00A870")
                        wp.cam_status_lbl.configure(
                            text="🔒 WEBCAM BLOCKED", text_color=ACCENT_RED)
                        wp.cam_icon.configure(text="🔒")
                        wp.cam_desc.configure(
                            text=f"Auto-blocked by ML\n{conf}% threat confidence")
                    except Exception:
                        pass
                except Exception as e:
                    self.app.add_log("WARNING", f"Auto-block failed: {e}")
        else:
            self.safe_count += 1
            tag = "safe"

        self.stat_vars["scans"].set(str(scan_n))
        self.stat_vars["threats"].set(str(self.threat_count))
        self.stat_vars["safe"].set(str(self.safe_count))

        if result == "THREAT":
            self.ml_result_lbl.configure(
                text=f"🚨  THREAT  ({conf}%)", text_color=ACCENT_RED)
        else:
            self.ml_result_lbl.configure(
                text=f"✅  SAFE  ({conf}%)", text_color=ACCENT_GREEN)
        self.ml_reason_lbl.configure(text=f"Reason: {reason}")
        self.ml_upload_lbl.configure(
            text=f"⬆ {upload_kb:.1f} KB/s  |  {unique} IPs")

        row = (ts, str(pkts), f"{upload_kb:.1f}", str(unique),
               f"{sent_kb:.0f} KB", result, f"{conf}%")
        self.tree.insert("", 0, values=row, tags=(tag.lower(),))
        if len(self.tree.get_children()) > 100:
            self.tree.delete(self.tree.get_children()[-1])


# ══════════════════════════════════════════════════════════
#  PAGE 3: WEBCAM CONTROL — Real data!
# ══════════════════════════════════════════════════════════
class WebcamPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color=BG_DARK)
        self.app = app
        self.webcam_blocked = False
        self._build()

    def _build(self):
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=28, pady=(24, 4))
        ctk.CTkLabel(hdr, text="🎥  Webcam Access Control",
                      font=ctk.CTkFont(size=22, weight="bold"),
                      text_color=TEXT_WHITE).pack(side="left")

        main = ctk.CTkFrame(self, fg_color="transparent")
        main.pack(fill="both", expand=True, padx=28, pady=12)
        main.grid_columnconfigure(0, weight=1)
        main.grid_columnconfigure(1, weight=1)
        main.grid_rowconfigure(0, weight=1)

        # ── Left ──────────────────────────────────────
        left = ctk.CTkFrame(main, fg_color=BG_CARD, corner_radius=14)
        left.grid(row=0, column=0, padx=(0, 10), sticky="nsew")

        ctk.CTkLabel(left, text="Camera Status",
                      font=ctk.CTkFont(size=16, weight="bold"),
                      text_color=TEXT_WHITE).pack(padx=20, pady=(20, 8), anchor="w")
        ctk.CTkFrame(left, height=1, fg_color="#1E3A5F").pack(fill="x", padx=16)

        self.cam_icon = ctk.CTkLabel(left, text="🎥", font=ctk.CTkFont(size=64))
        self.cam_icon.pack(pady=(24, 8))

        self.cam_status_lbl = ctk.CTkLabel(
            left, text="● WEBCAM ACCESSIBLE",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color=ACCENT_GREEN
        )
        self.cam_status_lbl.pack()

        self.cam_desc = ctk.CTkLabel(
            left,
            text="Monitoring active. Background watcher\nis scanning every 5 seconds.",
            font=ctk.CTkFont(size=11), text_color=TEXT_GRAY, justify="center"
        )
        self.cam_desc.pack(pady=12)

        self.block_btn = ctk.CTkButton(
            left, text="🔒  Block Webcam Access",
            height=44, fg_color=ACCENT_RED, hover_color="#CC2233",
            text_color=TEXT_WHITE, font=ctk.CTkFont(size=13, weight="bold"),
            corner_radius=8, command=self._toggle_block
        )
        self.block_btn.pack(padx=24, pady=8, fill="x")

        ctk.CTkButton(
            left, text="🔍  Scan Now",
            height=40, fg_color=ACCENT_CYAN, hover_color="#0099BB",
            text_color=TEXT_DARK, font=ctk.CTkFont(size=12, weight="bold"),
            corner_radius=8, command=self._scan_now
        ).pack(padx=24, pady=4, fill="x")

        # ── Right ─────────────────────────────────────
        right = ctk.CTkFrame(main, fg_color=BG_CARD, corner_radius=14)
        right.grid(row=0, column=1, sticky="nsew")

        ctk.CTkLabel(right, text="Apps Accessing Webcam",
                      font=ctk.CTkFont(size=16, weight="bold"),
                      text_color=TEXT_WHITE).pack(padx=20, pady=(20, 8), anchor="w")
        ctk.CTkFrame(right, height=1, fg_color="#1E3A5F").pack(fill="x", padx=16)

        ctk.CTkLabel(right, text="🔄 Auto-refreshes every 5 seconds",
                      font=ctk.CTkFont(size=10),
                      text_color=TEXT_GRAY).pack(padx=16, pady=(8, 4), anchor="w")

        self.app_list_frame = ctk.CTkScrollableFrame(right, fg_color="transparent")
        self.app_list_frame.pack(fill="both", expand=True, padx=10, pady=(0, 12))

        ctk.CTkLabel(
            self.app_list_frame,
            text="✅ No apps currently using webcam",
            font=ctk.CTkFont(size=13), text_color=ACCENT_GREEN
        ).pack(pady=40)

    def update_process_list(self, processes):
        for w in self.app_list_frame.winfo_children():
            w.destroy()

        if not processes:
            ctk.CTkLabel(
                self.app_list_frame,
                text="✅ No apps currently using webcam",
                font=ctk.CTkFont(size=13), text_color=ACCENT_GREEN
            ).pack(pady=40)
            return

        for p in processes:
            color = ACCENT_GREEN if p["status"] == "SAFE" else ACCENT_RED
            row = ctk.CTkFrame(self.app_list_frame, fg_color="#1A2740", corner_radius=8)
            row.pack(fill="x", pady=3)
            ctk.CTkLabel(row, text="📦", font=ctk.CTkFont(size=18)).pack(side="left", padx=10, pady=8)
            info = ctk.CTkFrame(row, fg_color="transparent")
            info.pack(side="left", fill="x", expand=True)
            ctk.CTkLabel(info, text=p["name"],
                          font=ctk.CTkFont(size=12, weight="bold"),
                          text_color=TEXT_WHITE, anchor="w").pack(anchor="w")
            ctk.CTkLabel(info, text=f"PID: {p['pid']}  |  {p['path'][:40]}...",
                          font=ctk.CTkFont(size=10),
                          text_color=TEXT_GRAY, anchor="w").pack(anchor="w")
            ctk.CTkLabel(row, text=p["status"],
                          font=ctk.CTkFont(size=11, weight="bold"),
                          text_color=color).pack(side="right", padx=12)

    def _scan_now(self):
        self.app.add_log("INFO", "Manual scan triggered.")
        processes = get_webcam_processes()

        if not processes:
            self.app.add_log("INFO", "Scan complete — no apps using webcam.")
            for w in self.app_list_frame.winfo_children():
                w.destroy()
            ctk.CTkLabel(
                self.app_list_frame,
                text="✅ No apps currently using webcam",
                font=ctk.CTkFont(size=13), text_color=ACCENT_GREEN
            ).pack(pady=40)
            return

        self.update_process_list(processes)
        for p in processes:
            save_access_log(p["name"], p["pid"], p["path"], p["status"])
            if p["status"] == "THREAT":
                save_threat(p["name"], p["path"], "UNKNOWN_PROCESS", "BLOCKED")
                block_webcam()
                notify_threat(p["name"], p["path"])
                self.app.add_log("THREAT", f"🚨 THREAT: {p['name']} blocked!")
            else:
                notify_safe(p["name"], p["path"])
                self.app.add_log("INFO", f"✅ SAFE: {p['name']} accessing webcam.")

    def _toggle_block(self):
        self.webcam_blocked = not self.webcam_blocked
        if self.webcam_blocked:
            # First kill all apps currently using the webcam
            from monitor import get_webcam_processes, kill_process
            processes = get_webcam_processes()
            killed = []
            for p in processes:
                try:
                    kill_process(p["pid"])
                    killed.append(p["name"])
                    self.app.add_log("INFO", f"🔴 Killed {p['name']} (PID:{p['pid']}) — webcam blocked.")
                except Exception as e:
                    self.app.add_log("WARNING", f"Could not kill {p['name']}: {e}")

            # Then disable the hardware driver
            block_webcam()

            self.block_btn.configure(text="🔓  Unblock Webcam",
                                      fg_color=ACCENT_GREEN, hover_color="#00A870")
            self.cam_status_lbl.configure(text="🔒 WEBCAM BLOCKED", text_color=ACCENT_RED)
            killed_str = ", ".join(killed) if killed else "none running"
            self.cam_desc.configure(
                text=f"Webcam BLOCKED.\nKilled: {killed_str}"
            )
            self.cam_icon.configure(text="🔒")
            self.app.add_log("INFO", "🔒 Webcam driver disabled + apps killed.")

            # Clear the process list
            for w in self.app_list_frame.winfo_children():
                w.destroy()
            ctk.CTkLabel(
                self.app_list_frame,
                text="🔒 Webcam is blocked — no access allowed",
                font=ctk.CTkFont(size=13), text_color=ACCENT_RED
            ).pack(pady=40)
        else:
            unblock_webcam()
            self.block_btn.configure(text="🔒  Block Webcam Access",
                                      fg_color=ACCENT_RED, hover_color="#CC2233")
            self.cam_status_lbl.configure(text="● WEBCAM ACCESSIBLE", text_color=ACCENT_GREEN)
            self.cam_desc.configure(text="Monitoring active. Background watcher\nis scanning every 5 seconds.")
            self.cam_icon.configure(text="🎥")
            self.app.add_log("INFO", "🔓 Webcam driver re-enabled.")


# ══════════════════════════════════════════════════════════
#  PAGE 4: THREAT LOGS — Real database logs!
# ══════════════════════════════════════════════════════════
class LogsPage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color=BG_DARK)
        self.app = app
        self._build()

    def _build(self):
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=28, pady=(24, 4))
        ctk.CTkLabel(hdr, text="📋  Threat Logs",
                      font=ctk.CTkFont(size=22, weight="bold"),
                      text_color=TEXT_WHITE).pack(side="left")

        ctrl = ctk.CTkFrame(self, fg_color=BG_CARD, corner_radius=12)
        ctrl.pack(fill="x", padx=28, pady=10)

        ctk.CTkLabel(ctrl, text="Filter:", text_color=TEXT_GRAY,
                      font=ctk.CTkFont(size=12)).pack(side="left", padx=(14, 4), pady=10)
        self.filter_var = ctk.StringVar(value="All")
        for val in ["All", "THREAT", "WARNING", "INFO"]:
            ctk.CTkRadioButton(
                ctrl, text=val, variable=self.filter_var, value=val,
                text_color=TEXT_WHITE, fg_color=ACCENT_CYAN,
                font=ctk.CTkFont(size=12), command=self._apply_filter
            ).pack(side="left", padx=8)

        ctk.CTkButton(ctrl, text="🗑  Clear Logs", width=120, height=34,
                       fg_color=ACCENT_RED, hover_color="#CC2233",
                       text_color=TEXT_WHITE, font=ctk.CTkFont(size=11),
                       corner_radius=6, command=self._clear_logs
                       ).pack(side="right", padx=14, pady=8)

        ctk.CTkButton(ctrl, text="💾  Export CSV", width=120, height=34,
                       fg_color=ACCENT_GREEN, hover_color="#00A870",
                       text_color=TEXT_DARK, font=ctk.CTkFont(size=11, weight="bold"),
                       corner_radius=6, command=self._export_logs
                       ).pack(side="right", padx=4, pady=8)

        table_frame = ctk.CTkFrame(self, fg_color=BG_CARD, corner_radius=14)
        table_frame.pack(fill="both", expand=True, padx=28, pady=(0, 16))

        style = ttk.Style()
        style.configure("Log.Treeview",
                         background=BG_CARD, foreground=TEXT_WHITE,
                         fieldbackground=BG_CARD, rowheight=30, font=("Calibri", 11))
        style.configure("Log.Treeview.Heading",
                         background=BG_NAV, foreground=ACCENT_CYAN,
                         font=("Calibri", 11, "bold"))
        style.map("Log.Treeview", background=[("selected", "#1E3A5F")])

        self.log_tree = ttk.Treeview(table_frame, columns=("Time", "Level", "Message"),
                                      show="headings", style="Log.Treeview")
        self.log_tree.heading("Time",    text="Time")
        self.log_tree.heading("Level",   text="Level")
        self.log_tree.heading("Message", text="Message")
        self.log_tree.column("Time",    width=90,  anchor="center")
        self.log_tree.column("Level",   width=100, anchor="center")
        self.log_tree.column("Message", width=900, anchor="w")
        self.log_tree.tag_configure("THREAT",  foreground=ACCENT_RED)
        self.log_tree.tag_configure("WARNING", foreground=ACCENT_ORANGE)
        self.log_tree.tag_configure("INFO",    foreground=ACCENT_CYAN)

        sb = ttk.Scrollbar(table_frame, orient="vertical", command=self.log_tree.yview)
        self.log_tree.configure(yscrollcommand=sb.set)
        self.log_tree.pack(side="left", fill="both", expand=True, padx=10, pady=10)
        sb.pack(side="right", fill="y", pady=10)

        self.summary_lbl = ctk.CTkLabel(self, text="Total logs: 0",
                                         font=ctk.CTkFont(size=11), text_color=TEXT_GRAY)
        self.summary_lbl.pack(padx=28, anchor="w")

    def add_entry(self, entry):
        # Store ALL entries in a master list (never loses them)
        if not hasattr(self, "_all_entries"):
            self._all_entries = []
        self._all_entries.append(entry)

        # Only add to tree if matches current filter
        flt = self.filter_var.get()
        if flt == "All" or entry["level"] == flt:
            self.log_tree.insert("", 0,
                                  values=(entry["time"], entry["level"], entry["message"]),
                                  tags=(entry["level"],))

        total = len(self._all_entries)
        shown = len(self.log_tree.get_children())
        if flt == "All":
            self.summary_lbl.configure(text=f"Total logs: {total}")
        else:
            self.summary_lbl.configure(text=f"Showing: {shown}  |  Total: {total}")

    def _apply_filter(self):
        flt = self.filter_var.get()
        if not hasattr(self, "_all_entries"):
            self._all_entries = []

        # Clear tree completely and rebuild from master list
        self.log_tree.delete(*self.log_tree.get_children())

        for entry in reversed(self._all_entries):
            if flt == "All" or entry["level"] == flt:
                self.log_tree.insert("", 0,
                                      values=(entry["time"], entry["level"], entry["message"]),
                                      tags=(entry["level"],))

        total = len(self._all_entries)
        shown = len(self.log_tree.get_children())
        if flt == "All":
            self.summary_lbl.configure(text=f"Total logs: {total}")
        else:
            self.summary_lbl.configure(text=f"Showing: {shown}  |  Total: {total}")

    def _clear_logs(self):
        if messagebox.askyesno("Clear Logs", "Clear all logs from view?"):
            self.log_tree.delete(*self.log_tree.get_children())
            self.app.log_entries.clear()
            self._all_entries = []
            self.summary_lbl.configure(text="Total logs: 0")

    def _export_logs(self):
        import csv, os, re
        fname = f"webcamguard_logs_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        path  = os.path.join(os.path.expanduser("~"), "Desktop", fname)
        try:
            def clean(text):
                # Remove emojis and non-ASCII for Windows CSV compatibility
                return re.sub(r'[^\x00-\x7F]+', '', str(text)).strip()

            with open(path, "w", newline="", encoding="utf-8-sig") as f:
                writer = csv.writer(f)
                writer.writerow(["Time", "Level", "Message"])
                if hasattr(self, "_all_entries") and self._all_entries:
                    for entry in self._all_entries:
                        writer.writerow([
                            clean(entry.get("time", "")),
                            clean(entry.get("level", "")),
                            clean(entry.get("message", "")),
                        ])
                else:
                    for item in self.log_tree.get_children():
                        vals = self.log_tree.item(item, "values")
                        writer.writerow([clean(v) for v in vals])
            messagebox.showinfo("Export Successful", f"Logs saved to:\n{path}")
        except Exception as e:
            messagebox.showerror("Export Failed", str(e))


# ══════════════════════════════════════════════════════════
#  PAGE 5: PROFILE — Real password change!
# ══════════════════════════════════════════════════════════
class ProfilePage(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color=BG_DARK)
        self.app = app
        self._build()

    def _build(self):
        hdr = ctk.CTkFrame(self, fg_color="transparent")
        hdr.pack(fill="x", padx=28, pady=(24, 4))
        ctk.CTkLabel(hdr, text="👤  Profile & Settings",
                      font=ctk.CTkFont(size=22, weight="bold"),
                      text_color=TEXT_WHITE).pack(side="left")

        main = ctk.CTkFrame(self, fg_color="transparent")
        main.pack(fill="both", expand=True, padx=28, pady=12)
        main.grid_columnconfigure(0, weight=1)
        main.grid_columnconfigure(1, weight=1)
        main.grid_rowconfigure(0, weight=1)

        left = ctk.CTkFrame(main, fg_color=BG_CARD, corner_radius=14)
        left.grid(row=0, column=0, padx=(0, 10), sticky="nsew")

        ctk.CTkLabel(left, text="👤", font=ctk.CTkFont(size=60)).pack(pady=(30, 8))
        ctk.CTkLabel(left, text=self.app.username.upper(),
                      font=ctk.CTkFont(size=22, weight="bold"),
                      text_color=ACCENT_CYAN).pack()
        ctk.CTkLabel(left, text="Security Analyst",
                      font=ctk.CTkFont(size=12), text_color=TEXT_GRAY).pack(pady=2)
        ctk.CTkLabel(left, text="Group 11 — CSD 334 Mini Project",
                      font=ctk.CTkFont(size=11), text_color=TEXT_GRAY).pack(pady=(0, 16))

        ctk.CTkFrame(left, height=1, fg_color="#1E3A5F").pack(fill="x", padx=20, pady=8)

        for label, val in [
            ("Session Start", datetime.datetime.now().strftime("%H:%M")),
            ("App Version",   "WebcamGuard v1.0"),
            ("OS",            "Windows 10 / 11"),
        ]:
            row = ctk.CTkFrame(left, fg_color="transparent")
            row.pack(fill="x", padx=24, pady=4)
            ctk.CTkLabel(row, text=label + ":", font=ctk.CTkFont(size=11),
                          text_color=TEXT_GRAY, anchor="w").pack(side="left")
            ctk.CTkLabel(row, text=val,
                          font=ctk.CTkFont(size=11, weight="bold"),
                          text_color=TEXT_WHITE, anchor="e").pack(side="right")

        ctk.CTkFrame(left, height=1, fg_color="#1E3A5F").pack(fill="x", padx=20, pady=8)

        ctk.CTkButton(
            left, text="🚪  Logout",
            height=40, fg_color=ACCENT_RED, hover_color="#CC2233",
            text_color=TEXT_WHITE, font=ctk.CTkFont(size=13, weight="bold"),
            corner_radius=8, command=self._logout
        ).pack(padx=24, pady=(8, 24), fill="x")

        right = ctk.CTkFrame(main, fg_color=BG_CARD, corner_radius=14)
        right.grid(row=0, column=1, sticky="nsew")

        ctk.CTkLabel(right, text="⚙️  Settings",
                      font=ctk.CTkFont(size=16, weight="bold"),
                      text_color=TEXT_WHITE).pack(padx=20, pady=(20, 8), anchor="w")
        ctk.CTkFrame(right, height=1, fg_color="#1E3A5F").pack(fill="x", padx=16)

        self.setting_vars = {}
        for label, default in [
            ("Auto-block threats detected",       True),
            ("Desktop notifications on threat",   True),
            ("Log all access (not just threats)", False),
            ("Auto-start monitoring on launch",   False),
            ("Block webcam on threat detected",   True),
        ]:
            row = ctk.CTkFrame(right, fg_color="transparent")
            row.pack(fill="x", padx=20, pady=8)
            ctk.CTkLabel(row, text=label, font=ctk.CTkFont(size=12),
                          text_color=TEXT_WHITE, anchor="w").pack(side="left", fill="x", expand=True)
            var = ctk.BooleanVar(value=default)
            ctk.CTkSwitch(row, text="", variable=var,
                           fg_color="#1E293B", progress_color=ACCENT_CYAN,
                           width=46, height=22).pack(side="right")
            self.setting_vars[label] = var

        ctk.CTkFrame(right, height=1, fg_color="#1E3A5F").pack(fill="x", padx=16, pady=12)

        ctk.CTkLabel(right, text="🔑  Change Password",
                      font=ctk.CTkFont(size=14, weight="bold"),
                      text_color=TEXT_WHITE).pack(padx=20, anchor="w")

        self.old_pw = ctk.CTkEntry(right, placeholder_text="Current password",
                                    show="●", height=36, corner_radius=6,
                                    fg_color="#1E293B", text_color=TEXT_WHITE)
        self.old_pw.pack(fill="x", padx=20, pady=(8, 4))

        self.new_pw = ctk.CTkEntry(right, placeholder_text="New password",
                                    show="●", height=36, corner_radius=6,
                                    fg_color="#1E293B", text_color=TEXT_WHITE)
        self.new_pw.pack(fill="x", padx=20, pady=4)

        ctk.CTkButton(
            right, text="Update Password",
            height=36, fg_color=ACCENT_CYAN, hover_color="#0099BB",
            text_color=TEXT_DARK, font=ctk.CTkFont(size=12, weight="bold"),
            corner_radius=6, command=self._change_password
        ).pack(padx=20, pady=(4, 20), fill="x")

    def _change_password(self):
        old = self.old_pw.get().strip()
        new = self.new_pw.get().strip()

        if not old or not new:
            messagebox.showwarning("Missing Fields", "Please fill in both fields.")
            return

        if not check_login(self.app.username, old):
            messagebox.showerror("Wrong Password", "Current password is incorrect.")
            return

        if change_password(self.app.username, new):
            messagebox.showinfo("Success", "✅ Password changed successfully!")
            self.old_pw.delete(0, "end")
            self.new_pw.delete(0, "end")
            self.app.add_log("INFO", f"Password changed for: {self.app.username}")
        else:
            messagebox.showerror("Failed", "Could not update password.")

    def _logout(self):
        if messagebox.askyesno("Logout", "Are you sure you want to logout?"):
            stop_watching()
            self.app.destroy()
            login = LoginWindow()
            login.mainloop()


# ══════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════
if __name__ == "__main__":
    create_database()
    app = LoginWindow()
    app.mainloop()
