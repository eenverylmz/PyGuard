import os


def ping():
    host = input("host: ")
    os.system("ping " + host)
