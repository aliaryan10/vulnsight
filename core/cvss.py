"""
core/cvss.py - CVSS v3.1 base-score calculator and vector parser.

Implements the official FIRST specification (CVSS v3.1, section 7.1) so that
every vector in the system - real NVD vectors and the vectors of synthetic
vulnerabilities - produces a correct, reproducible base score.

    >>> base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    9.8
"""
from __future__ import annotations

import math

WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR_WEIGHTS = {"U": {"N": 0.85, "L": 0.62, "H": 0.27},      # scope unchanged
              "C": {"N": 0.85, "L": 0.68, "H": 0.5}}       # scope changed

LABELS = {
    "AV": ("Attack vector", {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}),
    "AC": ("Attack complexity", {"L": "Low", "H": "High"}),
    "PR": ("Privileges required", {"N": "None", "L": "Low", "H": "High"}),
    "UI": ("User interaction", {"N": "None", "R": "Required"}),
    "S": ("Scope", {"U": "Unchanged", "C": "Changed"}),
    "C": ("Confidentiality", {"H": "High", "L": "Low", "N": "None"}),
    "I": ("Integrity", {"H": "High", "L": "Low", "N": "None"}),
    "A": ("Availability", {"H": "High", "L": "Low", "N": "None"}),
}
METRICS = list(LABELS)


def roundup(value: float) -> float:
    """CVSS v3.1 'Roundup': smallest number with one decimal >= value."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def parse_vector(vector: str) -> dict:
    """'CVSS:3.1/AV:N/...' -> {'AV': 'N', ...}. Raises ValueError if incomplete."""
    parts = dict(p.split(":", 1) for p in (vector or "").strip().split("/") if ":" in p)
    parts.pop("CVSS", None)
    missing = [m for m in METRICS if m not in parts]
    if missing:
        raise ValueError(f"CVSS vector is missing {', '.join(missing)}")
    return {m: parts[m] for m in METRICS}


def base_score(vector: str) -> float:
    m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - WEIGHTS["C"][m["C"]]) * (1 - WEIGHTS["I"][m["I"]]) * (1 - WEIGHTS["A"][m["A"]])
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = (8.22 * WEIGHTS["AV"][m["AV"]] * WEIGHTS["AC"][m["AC"]]
                      * PR_WEIGHTS["C" if changed else "U"][m["PR"]] * WEIGHTS["UI"][m["UI"]])
    if impact <= 0:
        return 0.0
    if changed:
        return roundup(min(1.08 * (impact + exploitability), 10))
    return roundup(min(impact + exploitability, 10))


def severity(score: float | None) -> str:
    """Official CVSS v3 qualitative rating."""
    if score is None or score <= 0:
        return "Info"
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def explain(vector: str) -> list[tuple[str, str]]:
    """Human-readable metric list for the vulnerability page."""
    try:
        m = parse_vector(vector)
    except ValueError:
        return []
    return [(LABELS[k][0], LABELS[k][1].get(v, v)) for k, v in m.items()]
