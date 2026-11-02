import sqlite3
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    db = sqlite3.connect("shop.db")
    query = "SELECT name, email FROM users WHERE id = " + user_id
    return {"user": db.execute(query).fetchone()}


@app.route("/ping")
def ping():
    host = request.args.get("host")
    output = subprocess.check_output("ping -c 1 " + host, shell=True)
    return output.decode()
