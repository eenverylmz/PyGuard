from django.utils.html import format_html
from django.utils.safestring import mark_safe


def banner(request):
    return mark_safe(format_html("<b>{}</b>", request.GET["name"])) + mark_safe("<hr>")
