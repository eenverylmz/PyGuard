from flask import request


def find(cursor):
    user = request.form["user"]
    cursor.execute(f"SELECT * FROM users WHERE name = '{user}'")
