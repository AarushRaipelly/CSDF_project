import os
import math
import struct

# Known legitimate software locations - files here are less suspicious
TRUSTED_PATHS = [
    "program files", "program files (x86)", "windows", "system32",
    "syswow64", "microsoft", "windowsapps", "appdata\\local\\programs"
]

# Flagged extensions
SUSPICIOUS_EXTENSIONS = [".exe", ".bat", ".ps1", ".vbs", ".scr", ".cmd", ".dll", ".msi"]

# Known malware filename patterns
MALWARE_NAMES = [
    "hack", "crack", "keygen", "patch", "loader", "cheat",
    "exploit", "payload", "trojan", "malware", "ransomware",
    "bypass", "inject", "rootkit", "stealer", "grabber",
    "dumper", "miner", "bot", "rat", "spy", "logger"
]

# Extensions that should NEVER be executable-sized or in temp
DOCUMENT_EXTENSIONS = [".txt", ".pdf", ".jpg", ".jpeg", ".png", ".docx", ".xlsx"]

def get_file_entropy(filepath):
    """Calculate Shannon entropy — high entropy = possibly packed/encrypted"""
    try:
        with open(filepath, "rb") as f:
            data = f.read(8192)  # read first 8KB only
        if not data:
            return 0
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        entropy = 0
        for count in freq:
            if count:
                p = count / len(data)
                entropy -= p * math.log2(p)
        return round(entropy, 4)
    except Exception:
        return 0

def is_pe_executable(filepath):
    """Check if file is actually an executable by reading MZ header"""
    try:
        with open(filepath, "rb") as f:
            header = f.read(2)
        return header == b'MZ'
    except Exception:
        return False

def is_in_trusted_path(filepath):
    """Check if file is in a known legitimate software location"""
    lower = filepath.lower()
    return any(trusted in lower for trusted in TRUSTED_PATHS)

def has_double_extension(filename):
    """Detect double extensions like invoice.pdf.exe"""
    parts = filename.lower().split(".")
    if len(parts) >= 3:
        second_last = "." + parts[-2]
        if second_last in DOCUMENT_EXTENSIONS:
            return True
    return False

def has_malware_name(filename):
    """Check filename against known malware keyword patterns"""
    lower = filename.lower()
    return any(kw in lower for kw in MALWARE_NAMES)

def is_hidden_file(filepath):
    """Detect hidden files"""
    filename = os.path.basename(filepath)
    if filename.startswith("."):
        return True
    try:
        import ctypes
        attrs = ctypes.windll.kernel32.GetFileAttributesW(filepath)
        if attrs != -1 and (attrs & 2):  # FILE_ATTRIBUTE_HIDDEN = 2
            return True
    except Exception:
        pass
    return False

def is_in_suspicious_location(filepath):
    """Flag files found in temp or unusual locations"""
    lower = filepath.lower()
    suspicious_locations = [
        "\\temp\\", "\\tmp\\", "/tmp/", "/temp/",
        "\\appdata\\local\\temp",
        "\\recycle", "\\$recycle",
        "\\downloads\\"
    ]
    return any(loc in lower for loc in suspicious_locations)

def has_size_anomaly(filepath, ext):
    """Detect size anomalies — tiny executables or huge documents"""
    try:
        size = os.path.getsize(filepath)
        if ext in [".exe", ".dll", ".msi"] and size < 512:
            return True, "Suspiciously small executable"
        if ext in DOCUMENT_EXTENSIONS and size > 50_000_000:
            return True, "Suspiciously large document"
    except Exception:
        pass
    return False, ""

def scan_suspicious_files():
    suspicious_files = []
    scan_root = os.path.expanduser("~")

    try:
        for root, dirs, files in os.walk(scan_root):
            # Skip deep system directories to keep scan fast
            dirs[:] = [d for d in dirs if d.lower() not in [
                ".git", "node_modules", "__pycache__", "venv", ".venv"
            ]]

            for filename in files:
                filepath = os.path.join(root, filename)
                ext = os.path.splitext(filename)[1].lower()
                reasons = []

                try:
                    # ── Check 1: Double extension (high confidence malware indicator)
                    if has_double_extension(filename):
                        reasons.append("Double extension detected")

                    # ── Check 2: Malware keyword in filename
                    if has_malware_name(filename):
                        reasons.append("Suspicious keyword in name")

                    # ── Check 3: Executable in suspicious location
                    if ext in SUSPICIOUS_EXTENSIONS and is_in_suspicious_location(filepath):
                        reasons.append("Executable in suspicious location")

                    # ── Check 4: Hidden file with executable extension
                    if is_hidden_file(filepath) and ext in SUSPICIOUS_EXTENSIONS:
                        reasons.append("Hidden executable file")

                    # ── Check 5: File masquerading as document but is actually PE
                    if ext in DOCUMENT_EXTENSIONS and is_pe_executable(filepath):
                        reasons.append("Document extension hiding executable")

                    # ── Check 6: Size anomaly
                    size_flag, size_reason = has_size_anomaly(filepath, ext)
                    if size_flag:
                        reasons.append(size_reason)

                    # ── Check 7: High entropy executable (packed/encrypted)
                    if ext in SUSPICIOUS_EXTENSIONS and not is_in_trusted_path(filepath):
                        entropy = get_file_entropy(filepath)
                        if entropy > 7.2:
                            reasons.append(f"High entropy ({entropy}) — possibly packed")

                    # ── Check 8: Suspicious extension NOT in trusted path
                    if ext in SUSPICIOUS_EXTENSIONS and not is_in_trusted_path(filepath):
                        reasons.append(f"Suspicious extension ({ext}) outside trusted location")

                    # Only add if at least one reason found
                    if reasons:
                        suspicious_files.append({
                            "file": filepath,
                            "filename": filename,
                            "extension": ext,
                            "reasons": ", ".join(reasons),
                            "risk": "High" if len(reasons) >= 2 else "Medium"
                        })

                except Exception:
                    continue

                if len(suspicious_files) >= 50:
                    return suspicious_files

    except Exception:
        pass

    print(f"Suspicious file scan complete — {len(suspicious_files)} flagged")
    return suspicious_files