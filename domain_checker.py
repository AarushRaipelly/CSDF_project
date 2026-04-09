def find_suspicious_domains(history):

    suspicious_domains = []

    suspicious_keywords = [
        "torrent",
        "crack",
        "hack",
        "keygen",
        "malware",
        "phishing",
        "darkweb"
    ]

    try:

        for url in history:

            for word in suspicious_keywords:

                if word in url.lower():
                    suspicious_domains.append(url)

    except:
        pass

    return suspicious_domains