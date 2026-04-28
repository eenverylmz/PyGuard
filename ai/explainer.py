"""
PyGuard AI Explainer
--------------------
Geriye dönük uyumluluk için korunmuştur.
Tüm AI çağrıları ai/client.py üzerinden yapılır.
"""

from ai.client import explain_single


def explain_vulnerability(vuln) -> str:
    """
    Tek bir Vulnerability nesnesi için AI açıklaması üretir.
    Döner: string (açıklama veya hata mesajı)
    """
    return explain_single(vuln)