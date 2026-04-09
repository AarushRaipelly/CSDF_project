import os
import platform

def get_trash_files():

    files = []

    system = platform.system()

    try:

        if system == "Windows":

            recycle_path = "C:\\$Recycle.Bin"

        elif system == "Darwin":

            recycle_path = os.path.expanduser("~/.Trash")

        else:

            recycle_path = os.path.expanduser("~/.local/share/Trash/files")

        if os.path.exists(recycle_path):

            for root, dirs, filenames in os.walk(recycle_path):
                for f in filenames:
                    files.append(f)

    except:
        pass

    return files[:20]