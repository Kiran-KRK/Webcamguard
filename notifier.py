"""
notifier.py — Real Windows Notifications
Shows popup alerts on your Windows PC
"""

import threading
import datetime
from database import save_access_log, save_threat

# ══════════════════════════════════════════
# TRY BEST NOTIFICATION METHOD AVAILABLE
# ══════════════════════════════════════════
def _send_notification(title, message, duration=6):
    """
    Tries multiple methods to show
    Windows notification popup
    """

    # METHOD 1 — win10toast (best for Windows)
    try:
        from win10toast import ToastNotifier
        toaster = ToastNotifier()
        toaster.show_toast(
            title,
            message,
            duration=duration,
            threaded=True
        )
        return True
    except Exception:
        pass

    # METHOD 2 — plyer (cross platform)
    try:
        from plyer import notification
        notification.notify(
            title=title,
            message=message,
            app_name="WebcamGuard",
            timeout=duration
        )
        return True
    except Exception:
        pass

    # METHOD 3 — PowerShell (always works!)
    try:
        import subprocess
        # Escape quotes for PowerShell
        t = title.replace("'", "")
        m = message.replace("'", "")
        subprocess.Popen([
            "powershell", "-NoProfile",
            "-WindowStyle", "Hidden",
            "-Command",
            f"[Windows.UI.Notifications."
            f"ToastNotificationManager, Windows.UI,"
            f"ContentType=WindowsRuntime] | Out-Null;"
            f"[Windows.Data.Xml.Dom.XmlDocument,"
            f"Windows.Data.Xml.Dom,"
            f"ContentType=WindowsRuntime] | Out-Null;"
            f"$template = [Windows.UI.Notifications."
            f"ToastTemplateType]::"
            f"ToastText02;"
            f"$xml = [Windows.UI.Notifications."
            f"ToastNotificationManager]::"
            f"GetTemplateContent($template);"
            f"$xml.GetElementsByTagName('text')[0]."
            f"AppendChild($xml.CreateTextNode('{t}'))"
            f" | Out-Null;"
            f"$xml.GetElementsByTagName('text')[1]."
            f"AppendChild($xml.CreateTextNode('{m}'))"
            f" | Out-Null;"
            f"$toast = [Windows.UI.Notifications."
            f"ToastNotification]::new($xml);"
            f"[Windows.UI.Notifications."
            f"ToastNotificationManager]::"
            f"CreateToastNotifier('WebcamGuard')"
            f".Show($toast);"
        ])
        return True
    except Exception:
        pass

    # FALLBACK — print to terminal
    print(f"\n{'='*40}")
    print(f"📢 {title}")
    print(f"   {message}")
    print(f"{'='*40}\n")
    return False


# ══════════════════════════════════════════
# NOTIFICATION TYPES
# ══════════════════════════════════════════
def notify_safe(app_name, path):
    """
    Shows GREEN notification for safe access
    Also saves to database
    """
    title   = "✅ WebcamGuard — Safe Access"
    message = (
        f"App: {app_name}\n"
        f"Status: Trusted application\n"
        f"Path: {path[:50]}..."
        if len(path) > 50
        else f"Path: {path}"
    )

    # Send notification in background
    # so it doesn't freeze the app
    threading.Thread(
        target=_send_notification,
        args=(title, message, 5),
        daemon=True
    ).start()

    # Save to database
    save_access_log(
        app_name, 0, path, "SAFE"
    )

    print(f"✅ SAFE: {app_name}")


def notify_threat(app_name, path):
    """
    Shows RED notification for threat
    Also saves to database
    """
    title   = "🚨 THREAT DETECTED — Webcam Blocked!"
    message = (
        f"App: {app_name}\n"
        f"Action: Access BLOCKED!\n"
        f"Path: {path[:50]}..."
        if len(path) > 50
        else f"Path: {path}"
    )

    # Send notification in background
    threading.Thread(
        target=_send_notification,
        args=(title, message, 10),
        daemon=True
    ).start()

    # Save to database
    save_access_log(
        app_name, 0, path, "THREAT"
    )
    save_threat(
        app_name, path,
        "UNKNOWN_PROCESS", "BLOCKED"
    )

    print(f"🚨 THREAT: {app_name} — BLOCKED!")


def notify_system(message):
    """General system notification"""
    threading.Thread(
        target=_send_notification,
        args=("🛡️ WebcamGuard", message, 4),
        daemon=True
    ).start()
    print(f"ℹ️  SYSTEM: {message}")


def notify_webcam_blocked():
    """Notification when webcam is blocked"""
    threading.Thread(
        target=_send_notification,
        args=(
            "🔒 WebcamGuard",
            "Webcam has been BLOCKED!\n"
            "No app can access camera.",
            5
        ),
        daemon=True
    ).start()
    print("🔒 Webcam BLOCKED notification sent")


def notify_webcam_unblocked():
    """Notification when webcam is unblocked"""
    threading.Thread(
        target=_send_notification,
        args=(
            "🔓 WebcamGuard",
            "Webcam is now accessible.\n"
            "Monitoring continues.",
            4
        ),
        daemon=True
    ).start()
    print("🔓 Webcam UNBLOCKED notification sent")


# ══════════════════════════════════════════
# TEST — Run directly to test notifications
# ══════════════════════════════════════════
if __name__ == "__main__":
    import time

    print("🧪 Testing notifications...\n")

    print("Test 1 — Safe notification")
    notify_safe(
        "WindowsCamera.exe",
        "C:\\Program Files\\WindowsApps\\camera.exe"
    )
    time.sleep(3)

    print("Test 2 — Threat notification")
    notify_threat(
        "UnknownSpy.exe",
        "C:\\Users\\Downloads\\UnknownSpy.exe"
    )
    time.sleep(3)

    print("Test 3 — Webcam blocked")
    notify_webcam_blocked()
    time.sleep(3)

    print("\n✅ All notification tests done!")
    print("Check your Windows notification area! 🔔")
