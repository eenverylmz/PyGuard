import requests
from flask import request


def fetch():
    target = request.values.get("to")
    return requests.get(target)
