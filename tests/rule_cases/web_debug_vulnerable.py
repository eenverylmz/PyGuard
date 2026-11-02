from flask import Flask

DEBUG = True
app = Flask(__name__)
app.config["DEBUG"] = True
app.run(debug=True)
