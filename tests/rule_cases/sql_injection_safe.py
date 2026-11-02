from flask import request


def find(cursor):
    user = request.form["user"]
    cursor.execute("SELECT * FROM users WHERE name = ?", (user,))
