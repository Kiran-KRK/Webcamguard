"""
ml_detector.py — WebcamGuard ML Threat Detector
Loads the trained model and predicts SAFE/THREAT
for real-time network traffic data.
"""

import joblib
import numpy as np
import pandas as pd
import os

# ══════════════════════════════════════════════════════
# SETTINGS
# ══════════════════════════════════════════════════════
MODEL_FILE  = "webcam_threat_model.pkl"
SCALER_FILE = "webcam_scaler.pkl"

FEATURES = [
    "packet_size",
    "protocol",
    "upload_rate_kbps",
    "unique_destinations",
    "connection_count",
    "bytes_sent_kb",
    "avg_delay_ms",
    "trusted_destination",
    "port_suspicious",
]

# ══════════════════════════════════════════════════════
# LOAD MODEL
# ══════════════════════════════════════════════════════
_model  = None
_scaler = None


def load_model():
    """Load model and scaler from disk."""
    global _model, _scaler

    if not os.path.exists(MODEL_FILE):
        print(f"❌ Model not found: {MODEL_FILE}")
        print("   Run train_model.py first!")
        return False

    if not os.path.exists(SCALER_FILE):
        print(f"❌ Scaler not found: {SCALER_FILE}")
        print("   Run train_model.py first!")
        return False

    _model  = joblib.load(MODEL_FILE)
    _scaler = joblib.load(SCALER_FILE)
    print("✅ ML model loaded successfully!")
    return True


def is_model_loaded():
    """Check if model is loaded."""
    return _model is not None and _scaler is not None


# ══════════════════════════════════════════════════════
# MAIN PREDICTION FUNCTION
# ══════════════════════════════════════════════════════
def predict_from_summary(network_summary):
    """
    Takes a network scan summary dict from network_monitor.py
    and returns SAFE or THREAT with confidence score.

    Input: summary dict with keys:
        packets_captured, bytes_sent, bytes_received,
        upload_rate_bps, avg_packet_size, unique_dsts,
        top_destinations

    Returns:
        {
            "result":     "SAFE" or "THREAT",
            "confidence": 0-100 float,
            "features":   dict of extracted features,
            "reason":     explanation string
        }
    """
    if not is_model_loaded():
        load_model()
        if not is_model_loaded():
            return {
                "result":     "UNKNOWN",
                "confidence": 0,
                "features":   {},
                "reason":     "Model not loaded"
            }

    # Extract features from summary
    upload_kbps    = network_summary.get("upload_rate_bps", 0) / 1024
    avg_pkt_size   = network_summary.get("avg_packet_size", 0)
    unique_dsts    = network_summary.get("unique_dsts", 0)
    bytes_sent_kb  = network_summary.get("bytes_sent", 0) / 1024
    pkt_count      = network_summary.get("packets_captured", 0)

    # Determine if destinations are trusted
    trusted = 1
    top_dsts = network_summary.get("top_destinations", [])
    if len(top_dsts) > 0:
        # If more than half destinations are unknown, mark untrusted
        unknown = sum(
            1 for ip, _ in top_dsts
            if not _is_known_safe_ip(ip)
        )
        trusted = 0 if unknown > len(top_dsts) / 2 else 1

    # Build feature row
    features = {
        "packet_size":          avg_pkt_size,
        "protocol":             1,              # assume TCP
        "upload_rate_kbps":     upload_kbps,
        "unique_destinations":  unique_dsts,
        "connection_count":     pkt_count,
        "bytes_sent_kb":        bytes_sent_kb,
        "avg_delay_ms":         10,             # default
        "trusted_destination":  trusted,
        "port_suspicious":      0 if trusted else 1,
    }

    # Predict
    X = pd.DataFrame([features])[FEATURES]
    X_scaled = _scaler.transform(X)

    pred    = _model.predict(X_scaled)[0]
    proba   = _model.predict_proba(X_scaled)[0]
    conf    = float(max(proba) * 100)
    result  = "THREAT" if pred == 1 else "SAFE"

    # Build reason string
    reasons = []
    if upload_kbps > 400:
        reasons.append(f"High upload: {upload_kbps:.0f} KB/s")
    if unique_dsts > 15:
        reasons.append(f"Many destinations: {unique_dsts}")
    if avg_pkt_size > 10000:
        reasons.append(f"Large packets: {avg_pkt_size:.0f} bytes")
    if not trusted:
        reasons.append("Unknown external IPs")

    reason = ", ".join(reasons) if reasons else "Normal traffic pattern"

    # Find suspect IPs (unknown external IPs)
    suspect_ips = [
        ip for ip, count in top_dsts
        if not _is_known_safe_ip(ip)
    ]

    # Find webcam processes currently running
    suspect_processes = []
    try:
        import psutil
        from monitor import CAMERA_APPS
        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            try:
                if proc.info['name'] in CAMERA_APPS:
                    suspect_processes.append({
                        "name": proc.info['name'],
                        "pid":  proc.info['pid'],
                        "path": proc.info['exe'] or "Unknown"
                    })
            except Exception:
                pass
    except Exception:
        pass

    return {
        "result":            result,
        "confidence":        round(conf, 1),
        "features":          features,
        "reason":            reason,
        "suspect_ips":       suspect_ips,
        "suspect_processes": suspect_processes,
        "upload_kbps":       round(upload_kbps, 1),
        "unique_dsts":       unique_dsts,
        "bytes_sent_kb":     round(bytes_sent_kb, 1),
    }


def predict_direct(packet_size, protocol, upload_kbps,
                   unique_dsts, connection_count,
                   bytes_sent_kb, trusted=1):
    """
    Direct prediction with explicit feature values.
    Useful for testing.
    """
    if not is_model_loaded():
        load_model()

    features = {
        "packet_size":         packet_size,
        "protocol":            1 if protocol == "TCP" else 0,
        "upload_rate_kbps":    upload_kbps,
        "unique_destinations": unique_dsts,
        "connection_count":    connection_count,
        "bytes_sent_kb":       bytes_sent_kb,
        "avg_delay_ms":        10,
        "trusted_destination": trusted,
        "port_suspicious":     0 if trusted else 1,
    }

    X = pd.DataFrame([features])[FEATURES]
    X_scaled = _scaler.transform(X)

    pred  = _model.predict(X_scaled)[0]
    proba = _model.predict_proba(X_scaled)[0]
    conf  = float(max(proba) * 100)

    return {
        "result":     "THREAT" if pred == 1 else "SAFE",
        "confidence": round(conf, 1),
    }


# ══════════════════════════════════════════════════════
# HELPER
# ══════════════════════════════════════════════════════
def _is_known_safe_ip(ip):
    """Basic check for private/trusted IPs."""
    private = ["192.168.", "10.", "172.", "127.", "169.254."]
    return any(ip.startswith(p) for p in private)


# ══════════════════════════════════════════════════════
# TEST — Run directly to test
# ══════════════════════════════════════════════════════
if __name__ == "__main__":
    print("🤖 WebcamGuard — ML Detector Test")
    print("=" * 45)

    if not load_model():
        print("Run train_model.py first!")
        exit(1)

    # Test cases
    test_cases = [
        {
            "name": "Normal Zoom call",
            "data": {
                "upload_rate_bps":  150 * 1024,
                "avg_packet_size":  800,
                "unique_dsts":      3,
                "bytes_sent":       200 * 1024,
                "packets_captured": 80,
                "top_destinations": [("192.168.1.1", 40), ("13.32.0.1", 30)],
            }
        },
        {
            "name": "Suspicious data upload",
            "data": {
                "upload_rate_bps":  3500 * 1024,
                "avg_packet_size":  45000,
                "unique_dsts":      28,
                "bytes_sent":       15000 * 1024,
                "packets_captured": 300,
                "top_destinations": [("185.220.101.1", 100), ("45.33.32.156", 80)],
            }
        },
        {
            "name": "Windows Camera normal",
            "data": {
                "upload_rate_bps":  50 * 1024,
                "avg_packet_size":  600,
                "unique_dsts":      2,
                "bytes_sent":       50 * 1024,
                "packets_captured": 40,
                "top_destinations": [("192.168.1.1", 30)],
            }
        },
        {
            "name": "Unknown IP high traffic",
            "data": {
                "upload_rate_bps":  800 * 1024,
                "avg_packet_size":  20000,
                "unique_dsts":      20,
                "bytes_sent":       8000 * 1024,
                "packets_captured": 200,
                "top_destinations": [("103.45.67.89", 90), ("185.0.0.1", 70)],
            }
        },
    ]

    for tc in test_cases:
        result = predict_from_summary(tc["data"])
        icon   = "✅" if result["result"] == "SAFE" else "🚨"
        print(f"\n   {tc['name']}")
        print(f"   {icon} {result['result']} ({result['confidence']}% confidence)")
        print(f"   Reason: {result['reason']}")

    print("\n" + "=" * 45)
    print("✅ ML Detector working!")
    print("   Next: Integrate into webcamguard_app.py")
