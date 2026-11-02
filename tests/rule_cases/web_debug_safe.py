import os

from flask import Flask

DEBUG = os.environ.get("APP_DEBUG") == "1"
app = Flask(__name__)
app.run(debug=False)


def helper():
    DEBUG = True
    return DEBUG
