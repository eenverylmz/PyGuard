from flask import redirect


def go(next_url):
    return redirect(next_url)
