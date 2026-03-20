"""
dataset_builder.py — WebcamGuard Dataset Builder
Generates a labeled training dataset for the ML model.
No manual data collection needed — creates realistic
SAFE and THREAT samples automatically.
"""

import pandas as pd
import numpy as np
import os

# ══════════════════════════════════════════════════════
# SETTINGS
# ══════════════════════════════════════════════════════
OUTPUT_FILE   = "webcam_dataset.csv"
SAFE_SAMPLES  = 1000   # number of safe traffic samples
THREAT_SAMPLES = 400   # number of threat traffic samples
RANDOM_SEED   = 42

np.random.seed(RANDOM_SEED)


# ══════════════════════════════════════════════════════
# GENERATE SAFE TRAFFIC SAMPLES
# Normal webcam app traffic (Zoom, Teams, Camera etc.)
# ══════════════════════════════════════════════════════
def generate_safe_samples(n):
    """
    Simulate normal webcam app network traffic.
    Characteristics:
    - Moderate packet sizes (200–1400 bytes)
    - Low-medium upload rate
    - Few unique destinations (known servers)
    - Mostly UDP (video streaming)
    - Low connection count
    """
    data = {
        # Packet size: normal video frames 200-1400 bytes
        "packet_size": np.random.randint(200, 1400, n),

        # Protocol: 1=TCP, 0=UDP (webcam apps use mostly UDP)
        "protocol": np.random.choice([0, 1], n, p=[0.7, 0.3]),

        # Upload rate KB/s: normal call = 50-300 KB/s
        "upload_rate_kbps": np.random.uniform(20, 300, n),

        # Unique destinations: known servers = 2-8
        "unique_destinations": np.random.randint(2, 8, n),

        # Connection count: normal = 10-100 per window
        "connection_count": np.random.randint(10, 100, n),

        # Bytes sent per window: normal = 10KB - 500KB
        "bytes_sent_kb": np.random.uniform(10, 500, n),

        # Average inter-packet delay (ms): regular = 5-50ms
        "avg_delay_ms": np.random.uniform(5, 50, n),

        # Is destination a known trusted IP? 1=yes, 0=no
        "trusted_destination": np.random.choice([0, 1], n, p=[0.1, 0.9]),

        # Port number: known ports (80, 443, 3478 etc.)
        "port_suspicious": np.zeros(n, dtype=int),  # 0 = not suspicious

        # Label: 0 = SAFE
        "label": np.zeros(n, dtype=int),
    }
    return pd.DataFrame(data)


# ══════════════════════════════════════════════════════
# GENERATE THREAT TRAFFIC SAMPLES
# Malicious / suspicious webcam-related network traffic
# ══════════════════════════════════════════════════════
def generate_threat_samples(n):
    """
    Simulate malicious network traffic patterns.
    Characteristics:
    - Very large packet sizes (data exfiltration)
    - High upload rate (sending video data out)
    - Many unknown destinations
    - High connection count (scanning/spreading)
    - Unusual ports
    """
    data = {
        # Packet size: large chunks being exfiltrated
        "packet_size": np.random.randint(1200, 65000, n),

        # Protocol: mostly TCP for reliable data transfer
        "protocol": np.random.choice([0, 1], n, p=[0.2, 0.8]),

        # Upload rate KB/s: high = 400-5000 KB/s
        "upload_rate_kbps": np.random.uniform(400, 5000, n),

        # Unique destinations: many unknown IPs
        "unique_destinations": np.random.randint(15, 50, n),

        # Connection count: high = 100-500 per window
        "connection_count": np.random.randint(100, 500, n),

        # Bytes sent: large = 1MB - 50MB
        "bytes_sent_kb": np.random.uniform(1000, 50000, n),

        # Average delay: irregular timing
        "avg_delay_ms": np.random.uniform(0.5, 5, n),

        # Trusted destination: mostly unknown IPs
        "trusted_destination": np.random.choice([0, 1], n, p=[0.9, 0.1]),

        # Port suspicious: unusual ports used
        "port_suspicious": np.ones(n, dtype=int),  # 1 = suspicious

        # Label: 1 = THREAT
        "label": np.ones(n, dtype=int),
    }
    return pd.DataFrame(data)


# ══════════════════════════════════════════════════════
# ADD SOME NOISE (makes model more realistic)
# ══════════════════════════════════════════════════════
def add_noise(df, noise_level=0.05):
    """
    Add small random noise to numeric columns.
    Makes the dataset more realistic.
    """
    numeric_cols = [
        "packet_size", "upload_rate_kbps",
        "unique_destinations", "connection_count",
        "bytes_sent_kb", "avg_delay_ms"
    ]
    for col in numeric_cols:
        noise = np.random.normal(0, df[col].std() * noise_level, len(df))
        df[col] = (df[col] + noise).clip(lower=0)
    return df


# ══════════════════════════════════════════════════════
# BUILD AND SAVE DATASET
# ══════════════════════════════════════════════════════
def build_dataset():
    print("🔨 Building WebcamGuard ML Dataset...")
    print("=" * 45)

    # Generate samples
    print(f"   Generating {SAFE_SAMPLES} SAFE samples...")
    safe_df   = generate_safe_samples(SAFE_SAMPLES)

    print(f"   Generating {THREAT_SAMPLES} THREAT samples...")
    threat_df = generate_threat_samples(THREAT_SAMPLES)

    # Combine
    df = pd.concat([safe_df, threat_df], ignore_index=True)

    # Add noise
    print("   Adding noise for realism...")
    df = add_noise(df)

    # Shuffle
    df = df.sample(frac=1, random_state=RANDOM_SEED).reset_index(drop=True)

    # Save
    df.to_csv(OUTPUT_FILE, index=False)

    print(f"\n✅ Dataset saved: {OUTPUT_FILE}")
    print(f"   Total samples : {len(df)}")
    print(f"   SAFE  samples : {len(df[df['label']==0])}")
    print(f"   THREAT samples: {len(df[df['label']==1])}")
    print(f"\n   Columns: {list(df.columns)}")
    print("\n   Sample rows:")
    print(df.head(3).to_string())
    return df


if __name__ == "__main__":
    build_dataset()
    print("\n✅ Done! Now run: python train_model.py")
