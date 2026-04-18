import os
import csv
import math
import random
from datetime import datetime, timedelta

SUSPICIOUS_EXTENSIONS = ['.exe', '.bat', '.vbs', '.ps1', '.sh', '.dll', '.msi', '.cmd', '.scr']
SUSPICIOUS_KEYWORDS = ['hack', 'crack', 'keygen', 'exploit', 'payload', 'rat', 'trojan', 'malware', 'bypass']
NORMAL_EXTENSIONS = ['.txt', '.pdf', '.docx', '.xlsx', '.png', '.jpg', '.mp4', '.mp3', '.csv', '.py']

DATASET_PATH = os.path.join(os.path.dirname(__file__), "data", "training_dataset.csv")

def generate_synthetic_dataset(n_normal=200, n_suspicious=80):
    os.makedirs(os.path.dirname(DATASET_PATH), exist_ok=True)
    rows = []

    # Generate normal file records
    for _ in range(n_normal):
        ext = random.choice(NORMAL_EXTENSIONS)
        size = random.randint(1024, 50_000_000)
        hour = random.randint(8, 20)
        has_keyword = 0
        is_suspicious_ext = 0
        no_extension = 0
        label = 0  # normal
        rows.append([
            round(math.log1p(size), 4),
            is_suspicious_ext,
            has_keyword,
            hour,
            no_extension,
            label
        ])

    # Generate suspicious file records
    for _ in range(n_suspicious):
        ext = random.choice(SUSPICIOUS_EXTENSIONS + NORMAL_EXTENSIONS)
        size = random.randint(512, 10_000_000)
        hour = random.randint(0, 6)  # suspicious: odd hours
        has_keyword = random.choice([0, 1])
        is_suspicious_ext = 1 if ext in SUSPICIOUS_EXTENSIONS else 0
        no_extension = 1 if ext == '' else 0
        label = 1  # anomaly
        rows.append([
            round(math.log1p(size), 4),
            is_suspicious_ext,
            has_keyword,
            hour,
            no_extension,
            label
        ])

    random.shuffle(rows)

    with open(DATASET_PATH, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["log_size", "suspicious_ext", "suspicious_keyword", "hour_modified", "no_extension", "label"])
        writer.writerows(rows)

    print(f"[+] Synthetic dataset saved: {DATASET_PATH} ({len(rows)} records)")
    return DATASET_PATH