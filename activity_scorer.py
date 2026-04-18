def calculate_score(history, downloads, suspicious):

    score = 0

    try:

        # suspicious domains increase score
        score += len(history) * 1

        # downloaded files risk
        score += len(downloads) * 2

        # suspicious files risk
        score += len(suspicious) * 10

        if score > 100:
            score = 100

    except:
        pass

    return score
def calculate_score(history, suspicious, downloads=None):
    if downloads is None:
        downloads = []
    
    score = 0

    # Browser history — only flag if unusually high
    if len(history) > 500:
        score += 20
    elif len(history) > 200:
        score += 10
    elif len(history) > 50:
        score += 5

    # Downloads — moderate weight
    if len(downloads) > 50:
        score += 15
    elif len(downloads) > 20:
        score += 8

    # Suspicious files — only flag genuinely high counts
    if len(suspicious) > 20:
        score += 40
    elif len(suspicious) > 10:
        score += 25
    elif len(suspicious) > 5:
        score += 15
    elif len(suspicious) > 0:
        score += 5

    return min(score, 100)

# overwrite to handle dict list from new scanner
_orig_calculate_score = calculate_score
def calculate_score(history, suspicious, downloads=None):
    if downloads is None:
        downloads = []
    sus_list = [s for s in suspicious if isinstance(s, dict) and s.get("risk") == "High"]
    med_list = [s for s in suspicious if isinstance(s, dict) and s.get("risk") == "Medium"]
    sus_str  = [s for s in suspicious if isinstance(s, str)]
    
    score = 0
    if len(history) > 500:
        score += 20
    elif len(history) > 200:
        score += 10
    elif len(history) > 50:
        score += 5

    score += len(sus_list) * 15   # High risk files
    score += len(med_list) * 5    # Medium risk files
    score += len(sus_str)  * 8    # Legacy string format

    return min(score, 100)