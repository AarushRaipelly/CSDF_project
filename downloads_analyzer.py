import os

def get_downloads():

    downloads = []

    try:

        download_path = os.path.join(
            os.path.expanduser("~"),
            "Downloads"
        )

        if os.path.exists(download_path):

            for file in os.listdir(download_path):
                downloads.append(file)

    except:
        pass

    return downloads[:20]