"""
network_monitor.py — WebcamGuard Network Monitor
Captures and analyzes network packets from webcam apps
Detects suspicious traffic (large uploads, unknown IPs, etc.)
"""

import threading
import time
import datetime
import socket
import struct
from collections import defaultdict

# ══════════════════════════════════════════════════════
# TRY IMPORT SCAPY
# ══════════════════════════════════════════════════════
try:
    from scapy.all import sniff, IP, TCP, UDP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("⚠️  scapy not installed. Run: pip install scapy")

# ══════════════════════════════════════════════════════
# KNOWN SAFE IPs / DOMAINS
# These are trusted servers used by Zoom, Teams etc.
# ══════════════════════════════════════════════════════
TRUSTED_DOMAINS = [
    "zoom.us", "microsoft.com", "teams.microsoft.com",
    "skype.com", "discord.com", "google.com",
    "googleapis.com", "cloudflare.com", "akamai.com",
    "amazonaws.com", "azure.com",
]

# ══════════════════════════════════════════════════════
# THREAT THRESHOLDS
# ══════════════════════════════════════════════════════
MAX_PACKET_SIZE     = 65000   # bytes — very large = suspicious
HIGH_UPLOAD_RATE    = 500000  # bytes/sec — 500KB/s upload = suspicious
MAX_CONNECTIONS     = 20      # connections/min to same IP = suspicious


# ══════════════════════════════════════════════════════
# HELPER — Resolve IP to domain name
# ══════════════════════════════════════════════════════
def resolve_ip(ip):
    """Try to get domain name from IP address."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ip


def is_trusted_ip(ip):
    """Check if IP belongs to a trusted domain."""
    try:
        hostname = socket.gethostbyaddr(ip)[0].lower()
        return any(domain in hostname for domain in TRUSTED_DOMAINS)
    except Exception:
        return False


def is_private_ip(ip):
    """Check if IP is a local/private network IP."""
    private_ranges = [
        "192.168.", "10.", "172.16.", "172.17.",
        "172.18.", "172.19.", "172.20.", "172.21.",
        "172.22.", "172.23.", "172.24.", "172.25.",
        "172.26.", "172.27.", "172.28.", "172.29.",
        "172.30.", "172.31.", "127.", "169.254."
    ]
    return any(ip.startswith(r) for r in private_ranges)


# ══════════════════════════════════════════════════════
# PACKET ANALYZER CLASS
# ══════════════════════════════════════════════════════
class PacketAnalyzer:
    """
    Analyzes captured network packets.
    Tracks upload rates, connection counts,
    and detects suspicious patterns.
    """

    def __init__(self):
        self.reset()

    def reset(self):
        """Reset all counters (call at start of each scan window)."""
        self.packets_captured  = 0
        self.bytes_sent        = 0
        self.bytes_received    = 0
        self.connections       = defaultdict(int)   # dst_ip → count
        self.packet_sizes      = []
        self.suspicious_ips    = set()
        self.start_time        = time.time()

    def analyze_packet(self, pkt):
        """
        Process one packet and extract features.
        Returns a dict of packet info, or None if not IP.
        """
        if not SCAPY_AVAILABLE:
            return None

        if IP not in pkt:
            return None

        src_ip   = pkt[IP].src
        dst_ip   = pkt[IP].dst
        size     = len(pkt)
        protocol = "TCP" if TCP in pkt else ("UDP" if UDP in pkt else "OTHER")
        has_data = Raw in pkt

        self.packets_captured += 1
        self.packet_sizes.append(size)
        self.connections[dst_ip] += 1

        # Determine direction (sent vs received)
        # Packets FROM local machine go TO external IPs
        if is_private_ip(src_ip) and not is_private_ip(dst_ip):
            self.bytes_sent += size
        else:
            self.bytes_received += size

        return {
            "src_ip":   src_ip,
            "dst_ip":   dst_ip,
            "size":     size,
            "protocol": protocol,
            "has_data": has_data,
            "time":     datetime.datetime.now().strftime("%H:%M:%S"),
        }

    def get_upload_rate(self):
        """Calculate current upload rate in bytes/sec."""
        elapsed = time.time() - self.start_time
        if elapsed <= 0:
            return 0
        return self.bytes_sent / elapsed

    def get_summary(self):
        """Get full analysis summary."""
        elapsed      = max(time.time() - self.start_time, 1)
        upload_rate  = self.bytes_sent / elapsed
        avg_pkt_size = (
            sum(self.packet_sizes) / len(self.packet_sizes)
            if self.packet_sizes else 0
        )

        # Find top destinations
        top_dsts = sorted(
            self.connections.items(),
            key=lambda x: x[1],
            reverse=True
        )[:5]

        return {
            "packets_captured": self.packets_captured,
            "bytes_sent":       self.bytes_sent,
            "bytes_received":   self.bytes_received,
            "upload_rate_bps":  upload_rate,
            "avg_packet_size":  avg_pkt_size,
            "unique_dsts":      len(self.connections),
            "top_destinations": top_dsts,
        }


# ══════════════════════════════════════════════════════
# THREAT DETECTION
# ══════════════════════════════════════════════════════
def detect_threats(summary):
    """
    Analyze packet summary and return list of threats found.
    Returns: list of threat dicts [{type, severity, detail}]
    """
    threats = []

    # Check 1: High upload rate (possible data exfiltration)
    if summary["upload_rate_bps"] > HIGH_UPLOAD_RATE:
        rate_kb = summary["upload_rate_bps"] / 1024
        threats.append({
            "type":     "HIGH_UPLOAD_RATE",
            "severity": "HIGH",
            "detail":   f"Upload rate: {rate_kb:.1f} KB/s (threshold: {HIGH_UPLOAD_RATE//1024} KB/s)",
            "feature":  summary["upload_rate_bps"],
        })

    # Check 2: Connecting to too many different IPs (possible scanning)
    if summary["unique_dsts"] > MAX_CONNECTIONS:
        threats.append({
            "type":     "TOO_MANY_CONNECTIONS",
            "severity": "MEDIUM",
            "detail":   f"Connecting to {summary['unique_dsts']} different IPs in short time",
            "feature":  summary["unique_dsts"],
        })

    # Check 3: Very large average packet size
    if summary["avg_packet_size"] > MAX_PACKET_SIZE * 0.7:
        threats.append({
            "type":     "LARGE_PACKETS",
            "severity": "MEDIUM",
            "detail":   f"Avg packet size: {summary['avg_packet_size']:.0f} bytes",
            "feature":  summary["avg_packet_size"],
        })

    # Check 4: Connections to unknown external IPs
    unknown_count = 0
    for dst_ip, count in summary["top_destinations"]:
        if not is_private_ip(dst_ip) and not is_trusted_ip(dst_ip):
            unknown_count += count

    if unknown_count > 50:
        threats.append({
            "type":     "UNKNOWN_EXTERNAL_IP",
            "severity": "HIGH",
            "detail":   f"{unknown_count} packets to unrecognized external IPs",
            "feature":  unknown_count,
        })

    return threats


# ══════════════════════════════════════════════════════
# MAIN NETWORK MONITOR CLASS
# ══════════════════════════════════════════════════════
class NetworkMonitor:
    """
    Main network monitoring class.
    Captures packets, analyzes them,
    and calls callback with results.
    """

    def __init__(self):
        self.running      = False
        self.analyzer     = PacketAnalyzer()
        self._thread      = None
        self._callback    = None
        self.scan_window  = 10    # analyze every 10 seconds
        self.total_scans  = 0
        self.total_threats= 0

    def start(self, callback=None):
        """Start network monitoring."""
        if self.running:
            return
        self.running   = True
        self._callback = callback
        self._thread   = threading.Thread(
            target=self._monitor_loop,
            daemon=True
        )
        self._thread.start()
        print("🌐 Network monitor started!")

    def stop(self):
        """Stop network monitoring."""
        self.running = False
        print("⏹️  Network monitor stopped.")

    def _monitor_loop(self):
        """Main loop — capture packets in windows."""
        while self.running:
            try:
                self._do_capture_window()
            except Exception as e:
                print(f"Network scan error: {e}")
            time.sleep(1)

    def _do_capture_window(self):
        """Capture packets for one scan window."""
        self.analyzer.reset()
        self.total_scans += 1

        if not SCAPY_AVAILABLE:
            # Fallback: simulate monitoring without scapy
            self._simulate_monitoring()
            return

        captured = []

        def handle_pkt(pkt):
            result = self.analyzer.analyze_packet(pkt)
            if result:
                captured.append(result)

        # Capture packets for scan_window seconds
        try:
            sniff(
                prn=handle_pkt,
                timeout=self.scan_window,
                store=False
            )
        except Exception as e:
            print(f"Packet capture error: {e}")
            return

        # Analyze results
        summary = self.analyzer.get_summary()
        threats = detect_threats(summary)

        self.total_threats += len(threats)

        # Call UI callback
        if self._callback:
            self._callback({
                "scan_number":  self.total_scans,
                "summary":      summary,
                "threats":      threats,
                "packets":      captured[-20:],  # last 20 packets
                "threat_count": self.total_threats,
            })

    def _simulate_monitoring(self):
        """
        Fallback simulation when scapy is not available.
        Shows realistic fake traffic data for demo purposes.
        """
        import random
        time.sleep(self.scan_window)

        # Simulate normal traffic
        fake_summary = {
            "packets_captured": random.randint(50, 200),
            "bytes_sent":       random.randint(10000, 100000),
            "bytes_received":   random.randint(50000, 500000),
            "upload_rate_bps":  random.randint(5000, 50000),
            "avg_packet_size":  random.randint(400, 1200),
            "unique_dsts":      random.randint(2, 8),
            "top_destinations": [
                ("13.32.0.1", random.randint(10, 50)),
                ("52.114.0.0", random.randint(5, 30)),
                ("192.168.1.1", random.randint(5, 20)),
            ],
        }

        threats = []
        # 10% chance of simulated threat
        if random.random() < 0.1:
            threats.append({
                "type":     "HIGH_UPLOAD_RATE",
                "severity": "HIGH",
                "detail":   "Simulated: Unusual upload detected",
                "feature":  600000,
            })

        if self._callback:
            self._callback({
                "scan_number":  self.total_scans,
                "summary":      fake_summary,
                "threats":      threats,
                "packets":      [],
                "threat_count": self.total_threats,
                "simulated":    True,
            })

    def get_stats(self):
        """Return current monitoring stats."""
        return {
            "running":       self.running,
            "total_scans":   self.total_scans,
            "total_threats": self.total_threats,
        }


# ══════════════════════════════════════════════════════
# GLOBAL INSTANCE + HELPERS
# ══════════════════════════════════════════════════════
_monitor = NetworkMonitor()


def start_network_monitor(callback=None):
    """Start the network monitor."""
    _monitor.start(callback)


def stop_network_monitor():
    """Stop the network monitor."""
    _monitor.stop()


def get_network_stats():
    """Get current network monitor stats."""
    return _monitor.get_stats()


# ══════════════════════════════════════════════════════
# TEST — Run directly to test
# ══════════════════════════════════════════════════════
if __name__ == "__main__":
    print("🌐 WebcamGuard — Network Monitor Test")
    print("=" * 45)
    print(f"scapy available: {SCAPY_AVAILABLE}")
    print("=" * 45)
    print()

    def on_result(data):
        s = data["summary"]
        print(f"\n📊 Scan #{data['scan_number']}")
        print(f"   Packets : {s['packets_captured']}")
        print(f"   Sent    : {s['bytes_sent'] // 1024} KB")
        print(f"   Received: {s['bytes_received'] // 1024} KB")
        print(f"   Upload  : {s['upload_rate_bps'] // 1024} KB/s")
        print(f"   Dests   : {s['unique_dsts']} unique IPs")

        if data["threats"]:
            for t in data["threats"]:
                print(f"   🚨 THREAT [{t['severity']}]: {t['type']}")
                print(f"      → {t['detail']}")
        else:
            print("   ✅ No threats detected")

        if data.get("simulated"):
            print("   ℹ️  (Simulated — install scapy for real capture)")

    print("Starting network monitor...")
    print("Press Ctrl+C to stop\n")
    start_network_monitor(callback=on_result)

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\nStopping...")
        stop_network_monitor()
        print("👋 Done!")
