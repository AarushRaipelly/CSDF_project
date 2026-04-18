import sqlite3
import json
import os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "data", "forensics.db")

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            hostname TEXT,
            os_type TEXT,
            risk_score INTEGER,
            risk_level TEXT,
            summary TEXT
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id INTEGER,
            category TEXT,
            item TEXT,
            risk TEXT,
            anomaly_score REAL,
            FOREIGN KEY(report_id) REFERENCES reports(id)
        )
    ''')
    conn.commit()
    conn.close()

def save_report(hostname, os_type, risk_score, risk_level, summary_dict, artifacts_list):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    c.execute(
        "INSERT INTO reports (timestamp, hostname, os_type, risk_score, risk_level, summary) VALUES (?,?,?,?,?,?)",
        (timestamp, hostname, os_type, risk_score, risk_level, json.dumps(summary_dict))
    )
    report_id = c.lastrowid
    for item in artifacts_list:
        c.execute(
            "INSERT INTO artifacts (report_id, category, item, risk, anomaly_score) VALUES (?,?,?,?,?)",
            (report_id, item.get("category",""), item.get("item",""), item.get("risk","Low"), item.get("anomaly_score", 0.0))
        )
    conn.commit()
    conn.close()
    return report_id

def get_all_reports():
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, timestamp, hostname, os_type, risk_score, risk_level FROM reports ORDER BY id DESC")
    rows = c.fetchall()
    conn.close()
    return rows

def get_report_detail(report_id):
    init_db()
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM reports WHERE id=?", (report_id,))
    report = c.fetchone()
    c.execute("SELECT category, item, risk, anomaly_score FROM artifacts WHERE report_id=?", (report_id,))
    artifacts = c.fetchall()
    conn.close()
    return report, artifacts