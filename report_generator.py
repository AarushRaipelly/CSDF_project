import os
from datetime import datetime


def generate_report(system_info, history, downloads, usb, recent, suspicious,
                    domains, score, temp_files, terminal, network, trash, timeline):

    if not os.path.exists("reports"):
        os.makedirs("reports")

    report_name = f"reports/forensic_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"

    with open(report_name, "w", encoding="utf-8") as report:

        report.write("CYBER FORENSIC ARTIFACT ANALYSIS REPORT\n")
        report.write("======================================\n\n")

        report.write(f"Generated: {datetime.now()}\n\n")

        report.write("----- SYSTEM INFORMATION -----\n")
        for key, value in system_info.items():
            report.write(f"{key}: {value}\n")

        report.write("\n----- BROWSER HISTORY -----\n")
        for url in history[:20]:
            report.write(url + "\n")

        report.write("\n----- SUSPICIOUS DOMAINS -----\n")
        for domain in domains:
            report.write(domain + "\n")

        report.write("\n----- DOWNLOAD HISTORY -----\n")
        for file in downloads:
            report.write(file + "\n")

        report.write("\n----- USB DEVICE HISTORY -----\n")
        for device in usb:
            report.write(device + "\n")

        report.write("\n----- RECENT FILES -----\n")
        for file in recent:
            report.write(file + "\n")

        report.write("\n----- SUSPICIOUS FILES -----\n")
        for file in suspicious:
            report.write(file + "\n")

        report.write("\n----- TEMP FILES -----\n")
        for file in temp_files:
            report.write(file + "\n")

        report.write("\n----- TERMINAL HISTORY -----\n")
        for cmd in terminal:
            report.write(cmd + "\n")

        report.write("\n----- NETWORK CONFIGURATION -----\n")
        for line in network:
            report.write(line + "\n")

        report.write("\n----- TRASH / RECYCLE BIN FILES -----\n")
        for file in trash:
            report.write(file + "\n")

        report.write("\n----- FORENSIC TIMELINE -----\n")
        for event in timeline:
            report.write(event + "\n")

        report.write("\n----- RISK SCORE -----\n")
        report.write(f"Activity Risk Score: {score}\n")

    print(f"\nReport generated successfully: {report_name}")