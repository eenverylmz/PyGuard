import ast
from core.result import Vulnerability

RULE_ID = "PYG003"

SAFE_LOADERS = {
    "SafeLoader",
    "CSafeLoader"
}

UNSAFE_LOADERS = {
    "Loader",
    "FullLoader",
    "UnsafeLoader"
}

def _loader_name(expr):
    if isinstance(expr, ast.Attribute):
        return expr.attr
    if isinstance(expr, ast.Name):
        return expr.id
    return None

def check(node):
    findings = []

    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name) and node.func.value.id == "yaml":
            func = node.func.attr

            if func == "safe_load":
                return findings

            if func == "load":
                loader_kw = None
                for kw in node.keywords:
                    if kw.arg == "Loader":
                        loader_kw = kw.value
                        break

                if loader_kw is None:
                    findings.append(
                        Vulnerability(
                            rule_id=RULE_ID,
                            name="Unsafe yaml.load() usage",
                            severity="high",
                            description="yaml.load() without specifying a safe Loader can lead to code execution. Prefer yaml.safe_load or SafeLoader.",
                            line=getattr(node, "lineno", 1),
                            cwe="CWE 94",
                            code=""
                        )
                    )
                    return findings

                lname = _loader_name(loader_kw)

                if lname in UNSAFE_LOADERS or lname is None:
                    findings.append(
                        Vulnerability(
                            rule_id=RULE_ID,
                            name="Unsafe yaml.load() usage",
                            severity="high",
                            description="yaml.load() with an unsafe Loader may lead to code execution. Prefer yaml.safe_load or SafeLoader.",
                            line=getattr(node, "lineno", 1),
                            cwe="CWE 94",
                            code=""
                        )
                    )
                    return findings

                if lname in SAFE_LOADERS:
                    return findings

    return findings
