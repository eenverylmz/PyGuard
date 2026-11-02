import ast
from core.result import Vulnerability
from core.AST_parser import resolve_call_name

RULE_ID = "PYG016"

_JWT_DECODE_FUNCTIONS = {
    "jwt.decode",
    "JWT.decode",
}

_JWT_ENCODE_FUNCTIONS = {
    "jwt.encode",
    "JWT.encode",
}

def _has_none_algorithm(node: ast.Call) -> bool:
    """
    jwt.encode/decode çağrısında algorithms=["none"] veya algorithm="none" var mı?
    """
    for kw in node.keywords:
        if kw.arg in ("algorithm", "algorithms"):
            val = kw.value
            # algorithm="none"
            if isinstance(val, ast.Constant) and str(val.value).lower() == "none":
                return True
            # algorithms=["none"]
            if isinstance(val, ast.List):
                for elt in val.elts:
                    if isinstance(elt, ast.Constant) and str(elt.value).lower() == "none":
                        return True
    return False


def _has_verify_false(node: ast.Call) -> bool:
    """
    jwt.decode(..., options={"verify_signature": False}) veya verify=False var mı?
    """
    for kw in node.keywords:
        if kw.arg == "verify":
            if isinstance(kw.value, ast.Constant) and kw.value.value is False:
                return True
        if kw.arg == "options":
            if isinstance(kw.value, ast.Dict):
                for k, v in zip(kw.value.keys, kw.value.values):
                    if (
                        isinstance(k, ast.Constant)
                        and k.value in ("verify_signature", "verify_exp", "verify_aud")
                        and isinstance(v, ast.Constant)
                        and v.value is False
                    ):
                        return True
    return False


def check(node, ctx=None):
    findings = []
    ctx = ctx or {}
    aliases = ctx.get("import_aliases", {})

    if not isinstance(node, ast.Call):
        return findings

    call_name = resolve_call_name(node, aliases)

    if call_name in _JWT_DECODE_FUNCTIONS or call_name in _JWT_ENCODE_FUNCTIONS:
        if _has_none_algorithm(node):
            findings.append(
                Vulnerability(
                    rule_id=RULE_ID,
                    name="Insecure JWT Algorithm (none)",
                    severity="critical",
                    description=(
                        "JWT token uses 'none' algorithm which disables signature verification. "
                        "Always use a strong algorithm such as RS256 or HS256."
                    ),
                    line=getattr(node, "lineno", 1),
                    cwe="CWE-347",
                    confidence=0.95,
                    code="",
                )
            )

        if call_name in _JWT_DECODE_FUNCTIONS and _has_verify_false(node):
            findings.append(
                Vulnerability(
                    rule_id=RULE_ID,
                    name="JWT Signature Verification Disabled",
                    severity="critical",
                    description=(
                        "JWT signature verification is explicitly disabled. "
                        "This allows attackers to forge tokens. "
                        "Never set verify=False or verify_signature=False in production."
                    ),
                    line=getattr(node, "lineno", 1),
                    cwe="CWE-347",
                    confidence=0.95,
                    code="",
                )
            )

    return findings
