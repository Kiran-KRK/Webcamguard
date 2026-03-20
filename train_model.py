"""
train_model.py — WebcamGuard ML Model Trainer
Trains a Random Forest classifier on the dataset
and saves it as webcam_threat_model.pkl
"""

import pandas as pd
import numpy as np
import joblib
import os
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score
)
from sklearn.preprocessing import StandardScaler

# ══════════════════════════════════════════════════════
# SETTINGS
# ══════════════════════════════════════════════════════
DATASET_FILE  = "webcam_dataset.csv"
MODEL_FILE    = "webcam_threat_model.pkl"
SCALER_FILE   = "webcam_scaler.pkl"
RANDOM_SEED   = 42

# Features to use for training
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
# STEP 1 — Load Dataset
# ══════════════════════════════════════════════════════
def load_data():
    if not os.path.exists(DATASET_FILE):
        print(f"❌ Dataset not found: {DATASET_FILE}")
        print("   Run dataset_builder.py first!")
        return None, None

    df = pd.read_csv(DATASET_FILE)
    print(f"✅ Dataset loaded: {len(df)} samples")
    print(f"   SAFE  : {len(df[df['label']==0])}")
    print(f"   THREAT: {len(df[df['label']==1])}")

    X = df[FEATURES]
    y = df["label"]
    return X, y


# ══════════════════════════════════════════════════════
# STEP 2 — Train Model
# ══════════════════════════════════════════════════════
def train(X, y):
    print("\n🔀 Splitting data (80% train, 20% test)...")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=0.2,
        random_state=RANDOM_SEED,
        stratify=y
    )

    # Scale features
    print("📏 Scaling features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled  = scaler.transform(X_test)

    # Train Random Forest
    print("🌲 Training Random Forest model...")
    model = RandomForestClassifier(
        n_estimators=100,    # 100 trees
        max_depth=10,        # prevent overfitting
        random_state=RANDOM_SEED,
        n_jobs=-1            # use all CPU cores
    )
    model.fit(X_train_scaled, y_train)
    print("✅ Training complete!")

    return model, scaler, X_test_scaled, y_test


# ══════════════════════════════════════════════════════
# STEP 3 — Evaluate Model
# ══════════════════════════════════════════════════════
def evaluate(model, X_test, y_test):
    print("\n📊 Model Evaluation:")
    print("=" * 45)

    y_pred = model.predict(X_test)
    acc    = accuracy_score(y_test, y_pred)

    print(f"   Accuracy : {acc * 100:.2f}%")
    print("\n   Classification Report:")
    print(classification_report(
        y_test, y_pred,
        target_names=["SAFE", "THREAT"]
    ))

    cm = confusion_matrix(y_test, y_pred)
    print("   Confusion Matrix:")
    print(f"   True SAFE   predicted SAFE  : {cm[0][0]}")
    print(f"   True SAFE   predicted THREAT: {cm[0][1]}")
    print(f"   True THREAT predicted SAFE  : {cm[1][0]}")
    print(f"   True THREAT predicted THREAT: {cm[1][1]}")

    return acc


# ══════════════════════════════════════════════════════
# STEP 4 — Save Model
# ══════════════════════════════════════════════════════
def save_model(model, scaler):
    joblib.dump(model,  MODEL_FILE)
    joblib.dump(scaler, SCALER_FILE)
    print(f"\n💾 Model saved : {MODEL_FILE}")
    print(f"💾 Scaler saved: {SCALER_FILE}")


# ══════════════════════════════════════════════════════
# STEP 5 — Quick Test
# ══════════════════════════════════════════════════════
def quick_test(model, scaler):
    print("\n🧪 Quick Test — Sample Predictions:")
    print("=" * 45)

    # Test 1: Normal Zoom call (should be SAFE)
    safe_sample = pd.DataFrame([{
        "packet_size": 800,
        "protocol": 0,
        "upload_rate_kbps": 150,
        "unique_destinations": 4,
        "connection_count": 30,
        "bytes_sent_kb": 200,
        "avg_delay_ms": 20,
        "trusted_destination": 1,
        "port_suspicious": 0,
    }])

    # Test 2: Suspicious high upload (should be THREAT)
    threat_sample = pd.DataFrame([{
        "packet_size": 45000,
        "protocol": 1,
        "upload_rate_kbps": 3500,
        "unique_destinations": 30,
        "connection_count": 250,
        "bytes_sent_kb": 15000,
        "avg_delay_ms": 1.5,
        "trusted_destination": 0,
        "port_suspicious": 1,
    }])

    for name, sample in [("Normal Zoom call", safe_sample),
                          ("Suspicious upload", threat_sample)]:
        scaled  = scaler.transform(sample)
        pred    = model.predict(scaled)[0]
        proba   = model.predict_proba(scaled)[0]
        conf    = max(proba) * 100
        result  = "✅ SAFE" if pred == 0 else "🚨 THREAT"
        print(f"   {name:25s} → {result} ({conf:.1f}% confidence)")


# ══════════════════════════════════════════════════════
# MAIN
# ══════════════════════════════════════════════════════
if __name__ == "__main__":
    print("🤖 WebcamGuard — ML Model Trainer")
    print("=" * 45)

    # Step 1: Load
    X, y = load_data()
    if X is None:
        exit(1)

    # Step 2: Train
    model, scaler, X_test, y_test = train(X, y)

    # Step 3: Evaluate
    acc = evaluate(model, X_test, y_test)

    # Step 4: Save
    save_model(model, scaler)

    # Step 5: Quick test
    quick_test(model, scaler)

    print("\n" + "=" * 45)
    print(f"🎉 Model ready! Accuracy: {acc*100:.1f}%")
    print("   Next step: python ml_detector.py")
