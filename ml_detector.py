import os
import math
import csv
from datetime import datetime

try:
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report
    import numpy as np
    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

from dataset_generator import generate_synthetic_dataset, DATASET_PATH

SUSPICIOUS_EXTENSIONS = ['.exe', '.bat', '.vbs', '.ps1', '.sh', '.dll', '.msi', '.cmd', '.scr']
SUSPICIOUS_KEYWORDS = ['hack', 'crack', 'keygen', 'exploit', 'payload', 'rat', 'trojan', 'malware', 'bypass']

def load_dataset():
    if not os.path.exists(DATASET_PATH):
        generate_synthetic_dataset()
    X, y = [], []
    with open(DATASET_PATH, "r") as f:
        reader = csv.DictReader(f)
        for row in reader:
            X.append([
                float(row["log_size"]),
                int(row["suspicious_ext"]),
                int(row["suspicious_keyword"]),
                float(row["hour_modified"]),
                int(row["no_extension"])
            ])
            y.append(int(row["label"]))
    return X, y

def train_model():
    if not SKLEARN_AVAILABLE:
        return None, None
    X, y = load_dataset()
    X = np.array(X)
    y = np.array(y)
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    clf = RandomForestClassifier(n_estimators=100, random_state=42)
    clf.fit(X_train, y_train)
    print("\n[ML] Model trained on synthetic dataset")
    print(classification_report(y_test, clf.predict(X_test), target_names=["Normal", "Anomaly"]))
    return clf, X_test

def extract_features(files: list) -> list:
    features = []
    for f in files:
        try:
            size = os.path.getsize(f) if os.path.exists(f) else 0
            ext = os.path.splitext(f)[1].lower()
            mtime = os.path.getmtime(f) if os.path.exists(f) else 0
            hour = datetime.fromtimestamp(mtime).hour if mtime else 12
            is_suspicious_ext = 1 if ext in SUSPICIOUS_EXTENSIONS else 0
            name_lower = os.path.basename(f).lower()
            has_keyword = 1 if any(kw in name_lower for kw in SUSPICIOUS_KEYWORDS) else 0
            features.append([
                math.log1p(size),
                is_suspicious_ext,
                has_keyword,
                hour,
                1 if ext == '' else 0
            ])
        except Exception:
            features.append([0, 0, 0, 12, 0])
    return features

def detect_anomalies(files: list) -> list:
    results = []
    if not files:
        return results

    features = extract_features(files)

    if SKLEARN_AVAILABLE:
        import numpy as np

        # Train supervised model on synthetic dataset
        clf, _ = train_model()

        # Also run unsupervised IsolationForest
        iso = IsolationForest(contamination=0.15, random_state=42)
        X = np.array(features)
        iso.fit(X)
        iso_scores = iso.decision_function(X)
        iso_preds = iso.predict(X)

        if clf is not None:
            rf_preds = clf.predict(X)
            rf_proba = clf.predict_proba(X)[:, 1]
        else:
            rf_preds = [0] * len(files)
            rf_proba = [0.0] * len(files)
    else:
        iso_preds = [1] * len(files)
        iso_scores = [0.0] * len(files)
        rf_preds = [0] * len(files)
        rf_proba = [0.0] * len(files)

    for i, f in enumerate(files):
        feat = features[i]

        # Combine both models for final risk
        is_iso_anomaly = iso_preds[i] == -1
        is_rf_anomaly = rf_preds[i] == 1
        anomaly_probability = float(rf_proba[i])

        if is_iso_anomaly and is_rf_anomaly:
            risk = "High"
        elif is_iso_anomaly or is_rf_anomaly or feat[1] == 1 or feat[2] == 1:
            risk = "Medium"
        else:
            risk = "Low"

        results.append({
            "file": f,
            "risk": risk,
            "anomaly_score": round(float(iso_scores[i]), 4),
            "anomaly_probability": round(anomaly_probability, 4),
            "suspicious_ext": bool(feat[1]),
            "suspicious_name": bool(feat[2]),
        })

    return results

def classify_risk(score: int) -> str:
    if score >= 70:
        return "High"
    elif score >= 40:
        return "Medium"
    else:
        return "Low"