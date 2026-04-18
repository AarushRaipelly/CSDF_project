import os
import json
import platform
import socket
from datetime import datetime

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")

def generate_report(data: dict):
    os.makedirs(REPORTS_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = os.path.join(REPORTS_DIR, f"forensic_report_{timestamp}.txt")

    score = data.get("score", 0)
    risk_level = data.get("risk_level", "Unknown")
    summary = data.get("summary", {})
    anomalies = data.get("anomalies", [])

    lines = [
        "=" * 60,
        "  CYBER FORENSIC ARTIFACT EXTRACTOR — REPORT",
        "=" * 60,
        f"  Hostname   : {socket.gethostname()}",
        f"  OS         : {platform.system()} {platform.release()}",
        f"  Timestamp  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"  Report ID  : {data.get('report_id', 'N/A')}",
        "=" * 60,
        "",
        "----- RISK ASSESSMENT -----",
        f"  Risk Score  : {score} / 100",
        f"  Risk Level  : {risk_level}",
        "",
        "----- SUMMARY -----",
    ]

    for k, v in summary.items():
        lines.append(f"  {k.replace('_', ' ').title():<28}: {v}")

    lines += ["", "----- BROWSER HISTORY (last 20) -----"]
    for entry in data.get("history", [])[:20]:
        lines.append(f"  {entry}")

    lines += ["", "----- SUSPICIOUS FILES -----"]
    for f in data.get("suspicious", []):
        lines.append(f"  {f}")

    lines += ["", "----- SUSPICIOUS DOMAINS -----"]
    for d in data.get("domains", []):
        lines.append(f"  {d}")

    lines += ["", "----- ML ANOMALIES (High Risk) -----"]
    high_risk = [a for a in anomalies if a.get("risk") == "High"]
    for a in high_risk[:30]:
        lines.append(f"  [{a['risk']}] {a['file']}  (score: {a['anomaly_score']})")

    lines += ["", "=" * 60, "  END OF REPORT", "=" * 60]

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

    print(f"\n[+] Report saved: {filename}")
    return filename