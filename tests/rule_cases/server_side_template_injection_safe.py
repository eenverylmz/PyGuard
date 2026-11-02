from flask import render_template_string, request


def hello():
    template = "Hello {{ name }}"
    return render_template_string(template, name=request.args["name"])
