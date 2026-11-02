import requests

API = "https://example.com/api"


def fetch():
    return requests.get(API + "/health")
