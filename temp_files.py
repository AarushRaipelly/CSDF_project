import os
import tempfile

def get_temp_files():

    temp_dir = tempfile.gettempdir()

    files = []

    try:
        for root, dirs, filenames in os.walk(temp_dir):
            for f in filenames:
                files.append(os.path.join(root, f))

    except:
        pass

    return files[:20]