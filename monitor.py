"""
monitor.py — WebcamGuard Monitor
Detects processes accessing the webcam using known app names.
Group 11 | CSD 334 Mini Project
"""

import psutil
import subprocess
import platform
import threading
from database import get_whitelist, is_whitelisted, save_access_log, save_threat
from notifier import notify_safe, notify_threat

# ══════════════════════════════════════════════════════════
#  KNOWN CAMERA APPS — Only these are checked
#  (prevents false positives on system processes)
# ══════════════════════════════════════════════════════════
CAMERA_APPS = [
    "WindowsCamera.exe", "Zoom.exe", "zoom.exe",
    "Teams.exe", "ms-teams.exe", "Skype.exe",
    "Discord.exe", "Slack.exe", "obs64.exe", "obs32.exe",
    "ManyCam.exe", "WebcamMax.exe", "CyberLink.exe",
    "YoucamService.exe", "BroadcastClips.exe",
    "WhatsApp.exe", "Telegram.exe", "Viber.exe",
    "chrome.exe", "msedge.exe", "firefox.exe",
    "Video.UI.exe", "SnippingTool.exe",
]


# ══════════════════════════════════════════════════════════
#  MAIN WEBCAM SCANNER
# ══════════════════════════════════════════════════════════
def get_webcam_processes():
    """
    Scans running processes and returns only those
    that are known camera apps.
    """
    results   = []
    whitelist = get_whitelist()

    for proc in psutil.process_iter(['pid', 'name', 'exe']):
        try:
            name = proc.info['name']
            if not name:
                continue

            # Only check known camera apps — no false positives
            if name in CAMERA_APPS:
                status = "SAFE" if (name in whitelist or is_whitelisted(name)) else "THREAT"
                results.append({
                    "name":         name,
                    "pid":          proc.info['pid'],
                    "path":         proc.info['exe'] or "Unknown",
                    "status":       status,
                    "threat_level": "NONE" if status == "SAFE" else "MEDIUM",
                    "device":       "Camera Device",
                })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    return results


def kill_process(pid):
    """Force kill a process by PID."""
    try:
        psutil.Process(pid).kill()
        return True
    except Exception as e:
        print(f"Kill error: {e}")
        return False


# ══════════════════════════════════════════════════════════
#  WEBCAM BLOCK / UNBLOCK
# ══════════════════════════════════════════════════════════
def block_webcam():
    """
    Blocks webcam: kills active camera processes first,
    then disables the driver in background.
    """
    def _do_block():
        try:
            # Step 1: Kill all active camera processes immediately
            _kill_webcam_processes()

            # Step 2: Disable driver via PowerShell
            if platform.system() == "Windows":
                cmd = (
                    "Get-PnpDevice | Where-Object {"
                    "$_.FriendlyName -like '*Camera*' -or "
                    "$_.FriendlyName -like '*Webcam*'"
                    "} | Disable-PnpDevice -Confirm:$false"
                )
                subprocess.run(
                    ["powershell", "-Command", cmd],
                    capture_output=True, text=True, timeout=30
                )
                print("🔒 Webcam blocked")
        except Exception as e:
            print(f"Block error: {e}")

    threading.Thread(target=_do_block, daemon=True).start()
    return True


def unblock_webcam():
    """Re-enables the webcam driver."""
    def _do_unblock():
        try:
            if platform.system() == "Windows":
                cmd = (
                    "Get-PnpDevice | Where-Object {"
                    "($_.FriendlyName -like '*Camera*' -or "
                    "$_.FriendlyName -like '*Webcam*') -and "
                    "$_.Status -eq 'Error'"
                    "} | Enable-PnpDevice -Confirm:$false"
                )
                subprocess.run(
                    ["powershell", "-Command", cmd],
                    capture_output=True, text=True, timeout=30
                )
                print("🔓 Webcam unblocked")
        except Exception as e:
            print(f"Unblock error: {e}")

    threading.Thread(target=_do_unblock, daemon=True).start()
    return True


def _kill_webcam_processes():
    """Kill all running camera app processes."""
    for proc in psutil.process_iter(['pid', 'name']):
        try:
            if proc.info['name'] in CAMERA_APPS:
                proc.kill()
                print(f"Killed: {proc.info['name']}")
        except Exception:
            pass


# ══════════════════════════════════════════════════════════
#  TEST
# ══════════════════════════════════════════════════════════
if __name__ == "__main__":
    print("🔍 Scanning for webcam access...")
    procs = get_webcam_processes()
    if procs:
        for p in procs:
            print(f"  [{p['status']}] {p['name']} (PID:{p['pid']})")
            print(f"         Path: {p['path']}")
    else:
        print("  No camera apps currently running.")