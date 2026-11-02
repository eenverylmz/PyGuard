import subprocess


def ping():
    host = input("host: ")
    subprocess.run(["ping", host])
