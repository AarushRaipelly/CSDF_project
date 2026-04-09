import subprocess
import platform


def get_network_config():

    network_info = []

    try:

        system = platform.system()

        if system == "Windows":
            result = subprocess.check_output("ipconfig /all", shell=True, text=True)

        elif system == "Linux" or system == "Darwin":
            result = subprocess.check_output("ifconfig", shell=True, text=True)

        network_info = result.splitlines()

    except Exception as e:
        network_info.append("Error retrieving network configuration")

    return network_info