from browser_history import get_browser_history
from downloads_analyzer import get_downloads
from usb_history import get_usb_history
from recent_files import get_recent_files
from suspicious_scan import scan_suspicious_files
from domain_checker import find_suspicious_domains
from activity_scorer import calculate_score

from system_info import get_system_info
from temp_files import get_temp_files
from terminal_history import get_terminal_history
from network_config import get_network_config
from trash_scanner import get_trash_files

from timeline_builder import build_timeline
from report_generator import generate_report


def main():

    print("Starting Cyber Forensic Artifact Collection...")

    system_info = get_system_info()

    history = get_browser_history()

    downloads = get_downloads()

    usb = get_usb_history()

    recent = get_recent_files()

    suspicious = scan_suspicious_files()

    domains = find_suspicious_domains(history)

    score = calculate_score(history, downloads, suspicious)

    temp_files = get_temp_files()

    terminal = get_terminal_history()

    network = get_network_config()

    trash = get_trash_files()

    timeline = build_timeline(history, downloads, suspicious)

    generate_report(
        system_info,
        history,
        downloads,
        usb,
        recent,
        suspicious,
        domains,
        score,
        temp_files,
        terminal,
        network,
        trash,
        timeline
    )


if __name__ == "__main__":
    main()