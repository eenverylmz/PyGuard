from django.utils.safestring import mark_safe


def banner(request):
    name = request.GET["name"]
    return mark_safe("<b>" + name + "</b>")
