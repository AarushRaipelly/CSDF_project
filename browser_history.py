import os
import sqlite3
import shutil
import tempfile

def get_browser_history():

    history_list = []

    try:
        user_profile = os.environ["USERPROFILE"]

        chrome_folder = os.path.join(
            user_profile,
            "AppData",
            "Local",
            "Google",
            "Chrome",
            "User Data"
        )

        if not os.path.exists(chrome_folder):
            print("Chrome folder not found")
            return history_list

        for folder in os.listdir(chrome_folder):

            if "Profile" in folder or folder == "Default":

                history_path = os.path.join(
                    chrome_folder,
                    folder,
                    "History"
                )

                if os.path.exists(history_path):

                    temp_file = os.path.join(
                        tempfile.gettempdir(),
                        f"chrome_history_{folder}.db"
                    )

                    shutil.copy2(history_path, temp_file)

                    conn = sqlite3.connect(temp_file)
                    cursor = conn.cursor()

                    cursor.execute("""
                    SELECT url
                    FROM urls
                    ORDER BY last_visit_time DESC
                    LIMIT 10
                    """)

                    rows = cursor.fetchall()

                    for row in rows:
                        url = row[0]
                        if url.startswith("http"):
                            history_list.append(url)

                    conn.close()

        print("Browser history extracted")

    except Exception as e:
        print("Error extracting history:", e)

    return history_list