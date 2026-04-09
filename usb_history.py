import platform
import subprocess

def get_usb_history():

    devices = []

    try:

        system = platform.system()

        if system == "Windows":

            command = "wmic path Win32_USBHub get DeviceID"

            output = subprocess.check_output(command, shell=True).decode()

            lines = output.split("\n")

            for line in lines:
                line = line.strip()

                if line and "DeviceID" not in line:
                    devices.append(line)

        else:
            devices.append("USB history collection not supported on this OS yet")

    except:
        devices.append("Unable to retrieve USB history")

    return devices[:20]