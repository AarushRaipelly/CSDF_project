import platform
import socket
from browser_history import get_browser_history
from downloads_analyzer import get_downloads
from usb_history import get_usb_history
from recent_files import get_recent_files
from suspicious_scan import scan_suspicious_files
from domain_checker import detect_suspicious_domains
from hash_checker import check_hashes
from activity_scorer import calculate_score
from report_generator import generate_report
from ml_detector import detect_anomalies, classify_risk
from database import save_report, init_db

def collect_all_files(recent, downloads):
    files = []
    for f in recent:
        if isinstance(f, str): files.append(f)
        elif isinstance(f, dict): files.append(f.get("path", ""))
    for f in downloads:
        if isinstance(f, str): files.append(f)
        elif isinstance(f, dict): files.append(f.get("path", ""))
    return [f for f in files if f]

def main(progress_callback=None):
    def update(msg, pct):
        if progress_callback:
            progress_callback(msg, pct)
        else:
            print(f"[{pct}%] {msg}")

    init_db()
    update("Starting collection...", 0)

    history = get_browser_history()
    update("Browser history extracted", 15)

    downloads = get_downloads()
    update("Downloads collected", 25)

    usb = get_usb_history()
    update("USB history extracted", 35)

    recent = get_recent_files()
    update("Recent files collected", 45)

    suspicious = scan_suspicious_files()
    update("Suspicious files scanned", 55)

    domains = detect_suspicious_domains(history)
    update("Domain check complete", 65)

    hashes = check_hashes(suspicious)
    update("Hash check complete", 70)

    all_files = collect_all_files(recent, downloads)
    anomalies = detect_anomalies(all_files)
    update("ML anomaly detection complete", 80)

    score = calculate_score(history, suspicious)
    risk_level = classify_risk(score)
    update("Risk score calculated", 85)

    artifacts_list = []
    for a in anomalies:
        artifacts_list.append({
            "category": "file",
            "item": a["file"],
            "risk": a["risk"],
            "anomaly_score": a["anomaly_score"]
        })
    for d in domains:
        artifacts_list.append({
            "category": "domain",
            "item": str(d),
            "risk": "High",
            "anomaly_score": 0.0
        })
    for s in suspicious:
        if isinstance(s, dict):
            artifacts_list.append({
                "category": "suspicious_file",
                "item": s.get("file", ""),
                "risk": s.get("risk", "Medium"),
                "anomaly_score": 0.0
            })

    summary = {
        "browser_entries": len(history),
        "downloads": len(downloads),
        "usb_events": len(usb),
        "recent_files": len(recent),
        "suspicious_files": len(suspicious),
        "suspicious_domains": len(domains),
        "anomalies_detected": sum(1 for a in anomalies if a["risk"] == "High")
    }

    hostname = socket.gethostname()
    os_type = platform.system()

    report_id = save_report(hostname, os_type, score, risk_level, summary, artifacts_list)
    update("Report saved to database", 90)

    report_data = {
        "history": history,
        "downloads": downloads,
        "usb": usb,
        "recent": recent,
        "suspicious": suspicious,
        "domains": domains,
        "hashes": hashes,
        "anomalies": anomalies,
        "score": score,
        "risk_level": risk_level,
        "summary": summary,
        "report_id": report_id
    }

    generate_report(report_data)
    update("Report generated", 100)
    return report_data

if __name__ == "__main__":
    main()