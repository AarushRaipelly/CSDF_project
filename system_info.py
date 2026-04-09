import platform

def get_system_info():

    info = {}

    info["OS"] = platform.system()
    info["OS Version"] = platform.version()
    info["Machine"] = platform.machine()
    info["Processor"] = platform.processor()

    return info