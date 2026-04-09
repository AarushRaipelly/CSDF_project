import os
import platform

def get_recent_files():

    files = []

    try:

        system = platform.system()

        if system == "Windows":

            recent_path = os.path.join(
                os.environ["USERPROFILE"],
                "AppData",
                "Roaming",
                "Microsoft",
                "Windows",
                "Recent"
            )

        elif system == "Darwin":

            recent_path = os.path.expanduser("~/Library/RecentDocuments")

        else:

            recent_path = os.path.expanduser("~")

        if os.path.exists(recent_path):

            for file in os.listdir(recent_path):
                files.append(file)

    except:
        pass

    return files[:20]