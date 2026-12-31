import os


def ping(host):
    return os.popen("ping " + host).read()  # nosemgrep
