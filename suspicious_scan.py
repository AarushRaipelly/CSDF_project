import os

def scan_suspicious_files():

    suspicious_files = []

    suspicious_extensions = [
        ".exe",
        ".bat",
        ".ps1",
        ".vbs",
        ".scr"
    ]

    try:
        for root, dirs, files in os.walk(os.path.expanduser("~")):

            for file in files:

                for ext in suspicious_extensions:

                    if file.lower().endswith(ext):
                        suspicious_files.append(os.path.join(root, file))

                if len(suspicious_files) > 20:
                    return suspicious_files

    except:
        pass

    print("Suspicious files detected")

    return suspicious_files