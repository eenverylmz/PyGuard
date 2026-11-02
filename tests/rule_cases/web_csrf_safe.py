from django.views.decorators.csrf import csrf_protect


@csrf_protect
def webhook(request):
    return None


class Config:
    WTF_CSRF_ENABLED = True
