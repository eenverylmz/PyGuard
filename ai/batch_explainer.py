"""
PyGuard AI Batch Explainer
--------------------------
Geriye dönük uyumluluk için korunmuştur.
Tüm AI çağrıları ai/client.py üzerinden yapılır.
"""

from ai.client import explain_batch


def explain_findings_batch(findings, model_name: str = None) -> list[dict]:
    """
    Birden fazla Vulnerability nesnesi için batch AI açıklaması üretir.
    model_name parametresi artık görmezden gelinir — model .env'den okunur.
    """
    return explain_batch(findings)