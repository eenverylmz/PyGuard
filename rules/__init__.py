import pkgutil
import importlib

def load_rule_checks():
    checks = []

    package_name = __name__
    package = importlib.import_module(package_name)

    for _, module_name, is_pkg in pkgutil.iter_modules(package.__path__):
        if is_pkg:
            continue
        if module_name.startswith("__"):
            continue

        full_name = f"{package_name}.{module_name}"
        mod = importlib.import_module(full_name)

        check_fn = getattr(mod, "check", None)
        if callable(check_fn):
            checks.append(check_fn)

    return checks
