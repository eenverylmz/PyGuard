import ast
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG015"

# XXE ve XML injection riski taşıyan fonksiyonlar
_DANGEROUS_XML = {
    "xml.etree.ElementTree.parse",
    "xml.etree.ElementTree.fromstring",
    "xml.etree.ElementTree.XML",
    "lxml.etree.parse",
    "lxml.etree.fromstring",
    "lxml.etree.XML",
    "minidom.parseString",
    "minidom.parse",
    "xml.dom.minidom.parseString",
    "xml.dom.minidom.parse",
    "xml.sax.parse",
    "xml.sax.parseString",
    "xmltodict.parse",
}

# Güvenli alternatifler — bunları raporlama
_SAFE_XML = {
    "defusedxml",
}


def check(node, ctx=None):
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    if not isinstance(node, ast.Call):
        return findings

    call_name = resolve_call_name(node, aliases)

    if call_name in _DANGEROUS_XML:
        findings.append(
            Vulnerability(
                rule_id=RULE_ID,
                name="XML External Entity (XXE) Injection",
                severity="high",
                description=(
                    f"{call_name} is vulnerable to XML External Entity (XXE) attacks by default. "
                    "Use defusedxml library instead: pip install defusedxml"
                ),
                line=getattr(node, "lineno", 1),
                cwe="CWE-611",
                confidence=0.6,
                code="",
            )
        )

    return findings
