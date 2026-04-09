from datetime import datetime

def build_timeline(history, downloads, suspicious):

    timeline = []

    try:
        now = datetime.now().strftime("%H:%M:%S")

        for url in history[:5]:
            timeline.append(f"{now} - Visited website: {url}")

        for file in downloads[:5]:
            timeline.append(f"{now} - Downloaded file: {file}")

        for file in suspicious[:5]:
            timeline.append(f"{now} - Suspicious file detected: {file}")

    except:
        pass

    return timeline