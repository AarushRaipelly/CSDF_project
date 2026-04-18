import hashlib
import os

def calculate_hash(file_path):

    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(4096)
                if not chunk:
                    break
                sha256.update(chunk)

        return sha256.hexdigest()

    except Exception as e:
        print("Error hashing file:", file_path)
        return None


def hash_files(file_list):

    hash_results = {}

    for file_path in file_list:

        if isinstance(file_path, dict):
            file_path = file_path.get("file")

        if not file_path:
            continue

        if os.path.exists(file_path):

            file_hash = calculate_hash(file_path)

            if file_hash:
                hash_results[file_path] = file_hash

    print("File hashing completed")

    return hash_results


def check_hashes(file_list):
    return [{"file": k, "sha256": v, "md5": ""} for k, v in hash_files(file_list).items()]