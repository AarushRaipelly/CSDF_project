import os
import platform

def get_terminal_history():

    commands = []

    system = platform.system()

    try:

        if system == "Windows":

            history_path = os.path.join(
                os.environ["USERPROFILE"],
                "AppData",
                "Roaming",
                "Microsoft",
                "Windows",
                "PowerShell",
                "PSReadLine",
                "ConsoleHost_history.txt"
            )

        else:

            history_path = os.path.expanduser("~/.bash_history")

        if os.path.exists(history_path):

            with open(history_path, "r", encoding="utf-8", errors="ignore") as f:

                lines = f.readlines()

                for line in lines[-20:]:
                    commands.append(line.strip())

    except:
        pass

    return commands