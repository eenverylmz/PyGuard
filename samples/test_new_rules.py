import sqlite3
import requests
import jwt
import xml.etree.ElementTree as ET

# SQL Injection
conn = sqlite3.connect("db.sqlite3")
cursor = conn.cursor()
user_id = input("ID: ")
cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)

# Path Traversal
filename = input("File: ")
open(filename, "r")

# SSRF
url = input("URL: ")
requests.get(url)

# XML Injection
data = input("XML: ")
ET.fromstring(data)

# Insecure JWT
token = jwt.decode(token, options={"verify_signature": False})
