BASE = "/srv/app/"


def download():
    target = BASE + "index.html"
    return open(target).read()
