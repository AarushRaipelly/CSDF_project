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