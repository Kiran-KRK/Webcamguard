"""
background.py — WebcamGuard Background Watcher
Runs silently, watches webcam 24/7
Automatically detects and alerts threats
"""

import threading
import time
import datetime
import psutil
from database import (
    create_database,
    save_access_log,
    save_threat,
    get_whitelist
)
from monitor  import get_webcam_processes, block_webcam
from notifier import (
    notify_safe,
    notify_threat,
    notify_system,
    notify_webcam_blocked
)

# ══════════════════════════════════════════
# SETTINGS
# ══════════════════════════════════════════
SCAN_INTERVAL  = 5   # scan every 5 seconds
ALERT_COOLDOWN = 30  # wait 30s before re-alerting


class BackgroundWatcher:
    """
    Runs in background and watches
    webcam access continuously
    """

    def __init__(self):
        self.running      = False
        self.scan_count   = 0
        self.threat_count = 0
        self.last_alerted = {}
        self.known_safe   = set()
        self._thread      = None
        self._callback    = None

    # ══════════════════════════════════════
    # START / STOP
    # ══════════════════════════════════════
    def start(self, callback=None):
        """Start background watching"""
        if self.running:
            return

        self.running   = True
        self._callback = callback
        self._thread   = threading.Thread(
            target=self._watch_loop,
            daemon=True
        )
        self._thread.start()
        notify_system(
            "WebcamGuard is now monitoring "
            "your webcam 24/7"
        )
        print("✅ Background watcher started!")
        print(f"   Scanning every {SCAN_INTERVAL}s\n")

    def stop(self):
        """Stop background watching"""
        self.running = False
        notify_system("WebcamGuard monitoring stopped.")
        print("⏹️  Background watcher stopped!")

    # ══════════════════════════════════════
    # MAIN WATCH LOOP
    # ══════════════════════════════════════
    def _watch_loop(self):
        """Runs forever every 5 seconds"""
        while self.running:
            try:
                self._do_scan()
            except Exception as e:
                print(f"Scan error: {e}")
            time.sleep(SCAN_INTERVAL)

    # ══════════════════════════════════════
    # SCAN CYCLE
    # ══════════════════════════════════════
    def _do_scan(self):
        """One scan cycle with open/close detection"""
        self.scan_count += 1
        processes = get_webcam_processes()
        now = datetime.datetime.now()

        # Currently active app names
        current_names = {p["name"] for p in processes}

        # ── Detect newly CLOSED apps ──
        closed = self.known_safe - current_names
        for name in closed:
            self.known_safe.discard(name)
            print(
                f"[{now.strftime('%H:%M:%S')}] "
                f"📴 CLOSED: {name}"
            )
            # Notify when app closes webcam
            notify_system(
                f"{name} closed webcam access.\n"
                f"Webcam is now free."
            )

        # ── Handle active apps ──
        for p in processes:
            name   = p["name"]
            path   = p["path"]
            status = p["status"]
            pid    = p["pid"]

            if status == "SAFE":
                self._handle_safe(name, pid, path, now)
            else:
                self._handle_threat(name, pid, path, now)

        # ── Update UI callback ──
        if self._callback:
            self._callback({
                "scan_count":   self.scan_count,
                "threat_count": self.threat_count,
                "processes":    processes
            })

    # ══════════════════════════════════════
    # HANDLE SAFE
    # ══════════════════════════════════════
    def _handle_safe(self, name, pid, path, now):
        """Notify when app opens — and again when reopened"""
        if name not in self.known_safe:
            self.known_safe.add(name)
            notify_safe(name, path)
            save_access_log(name, pid, path, "SAFE")
            print(
                f"[{now.strftime('%H:%M:%S')}] "
                f"✅ SAFE: {name} (PID:{pid})"
            )
        else:
            print(
                f"[{now.strftime('%H:%M:%S')}] "
                f"👁️  Watching: {name} (PID:{pid})"
            )

    # ══════════════════════════════════════
    # HANDLE THREAT
    # ══════════════════════════════════════
    def _handle_threat(self, name, pid, path, now):
        """Alert, block and log threat apps"""
        # Check cooldown
        last = self.last_alerted.get(name)
        if last:
            elapsed = (now - last).seconds
            if elapsed < ALERT_COOLDOWN:
                return

        self.last_alerted[name] = now
        self.threat_count += 1

        # 1. Alert
        notify_threat(name, path)

        # 2. Block webcam
        block_webcam()
        notify_webcam_blocked()

        # 3. Save to database
        save_access_log(name, pid, path, "THREAT")
        save_threat(name, path, "UNKNOWN_PROCESS", "BLOCKED")

        print(
            f"[{now.strftime('%H:%M:%S')}] "
            f"🚨 THREAT: {name} — BLOCKED!"
        )
        print(f"   Path: {path}")
        print(f"   Total threats: {self.threat_count}")


# ══════════════════════════════════════════
# GLOBAL INSTANCE
# ══════════════════════════════════════════
watcher = BackgroundWatcher()


def start_watching(callback=None):
    watcher.start(callback)


def stop_watching():
    watcher.stop()


def get_stats():
    return {
        "running":      watcher.running,
        "scan_count":   watcher.scan_count,
        "threat_count": watcher.threat_count,
    }


# ══════════════════════════════════════════
# TEST
# ══════════════════════════════════════════
if __name__ == "__main__":
    print("🛡️  WebcamGuard Background Watcher")
    print("=" * 40)
    print(f"Scan interval:  {SCAN_INTERVAL}s")
    print(f"Alert cooldown: {ALERT_COOLDOWN}s")
    print("=" * 40)
    print()
    print("Starting watcher...")
    print("Press Ctrl+C to stop\n")

    def terminal_callback(data):
        print(
            f"📊 Scans: {data['scan_count']} | "
            f"Threats: {data['threat_count']} | "
            f"Active: {len(data['processes'])}"
        )

    start_watching(callback=terminal_callback)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\nStopping watcher...")
        stop_watching()
        print("👋 Goodbye!")