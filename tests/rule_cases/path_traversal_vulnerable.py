from flask import request


def download():
    target = request.args["f"]
    return open(target).read()
