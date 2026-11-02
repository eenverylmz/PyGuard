"""Project configuration from the nearest .pyguard.toml."""
import os

from core.analyzer import _normalize_cwe, _resolve_rule_id

try:
    import tomllib
except ImportError:  # below 3.11 the extension must keep scanning; only a real config file needs the parser
    tomllib = None

CONFIG_NAME = ".pyguard.toml"
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class FilteredFindings(list):
    """A plain list of the kept findings, plus how many apply_config removed."""
    hidden = 0


def validate_config(cfg: dict, source: str):
    """Raise ValueError on anything that would otherwise silently change what gets reported."""
    for key, value in cfg.items():
        if key in ("disable", "exclude"):
            valid = isinstance(value, list) and all(isinstance(item, str) for item in value)
        elif key == "min_confidence":
            valid = type(value) in (int, float) and 0 <= value <= 1
        elif key == "severity":
            valid = isinstance(value, str) and value in SEVERITY_RANK
        else:
            raise ValueError(f"{source}: unknown key '{key}'")
        if not valid:
            raise ValueError(f"{source}: invalid value for '{key}': {value!r}")


def find_config(start_path: str):
    """Return the nearest .pyguard.toml path at or above start_path, or None. The walk stops
    at the repo root, so a file in a directory above the repo never applies."""
    path = os.path.abspath(start_path)
    directory = os.path.dirname(path) if os.path.isfile(path) else path
    while True:
        candidate = os.path.join(directory, CONFIG_NAME)
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(directory)
        if parent == directory or os.path.exists(os.path.join(directory, ".git")):
            return None
        directory = parent


def load_config(start_path: str) -> dict:
    """Return the nearest .pyguard.toml as a dict, or {} if there is none."""
    candidate = find_config(start_path)
    if candidate is None:
        return {}
    if tomllib is None:
        raise ValueError(f"{candidate}: reading the config needs Python 3.11 or newer")
    try:
        with open(candidate, "rb") as f:
            cfg = tomllib.load(f)
    except (ValueError, OSError) as e:  # TOMLDecodeError is a ValueError
        raise ValueError(f"{candidate}: {e}") from e
    validate_config(cfg, candidate)
    return cfg


def apply_config(findings: list, cfg: dict) -> FilteredFindings:
    """Filter by disable, min_confidence and severity. PYGERR always stays: a file that
    could not be analyzed must never look clean. `disable` takes what inline directives
    take: current or retired rule IDs and CWE-n, in any case."""
    disabled = {_resolve_rule_id(rule.upper()) for rule in cfg.get("disable", ())} - {""}
    min_confidence = cfg.get("min_confidence", 0)
    floor = SEVERITY_RANK[cfg.get("severity", "low")]
    kept = FilteredFindings(
        v for v in findings
        if v.rule_id == "PYGERR" or (
            v.rule_id not in disabled
            and _normalize_cwe(v.cwe) not in disabled
            and (v.confidence or 0.0) >= min_confidence  # same rule as analyzer._filter_by_confidence
            and SEVERITY_RANK.get(v.severity, floor) >= floor
        )
    )
    kept.hidden = len(findings) - len(kept)
    return kept
