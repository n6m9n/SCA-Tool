"""
cvss.py
-------
CVSS v3.x base-score computation from a vector string.

Computes a numeric CVSS base score from a vector string like
"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H". Used wherever NVD/OSV ships
the vector instead of a numeric score.

Reference: https://www.first.org/cvss/v3.1/specification-document
"""

from __future__ import annotations

import math


_CVSS_METRIC_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_unchanged": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_changed":   {"N": 0.85, "L": 0.68, "H": 0.50},
    "UI": {"N": 0.85, "R": 0.62},
    "C":  {"H": 0.56, "L": 0.22, "N": 0.0},
    "I":  {"H": 0.56, "L": 0.22, "N": 0.0},
    "A":  {"H": 0.56, "L": 0.22, "N": 0.0},
}

_REQUIRED_METRICS = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}


def compute_cvss3_base_score(vector: str) -> float | None:
    """
    Compute the CVSS v3.x base score from a vector string.

    Returns the base score (0.0-10.0, rounded up to one decimal) or
    None if the input is not a valid CVSS v3.x vector.
    """
    if not isinstance(vector, str) or not vector.startswith("CVSS:3"):
        return None

    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v

    if not _REQUIRED_METRICS.issubset(metrics):
        return None

    try:
        scope_changed = metrics["S"] == "C"
        pr_table = _CVSS_METRIC_WEIGHTS["PR_changed" if scope_changed else "PR_unchanged"]
        av = _CVSS_METRIC_WEIGHTS["AV"][metrics["AV"]]
        ac = _CVSS_METRIC_WEIGHTS["AC"][metrics["AC"]]
        pr = pr_table[metrics["PR"]]
        ui = _CVSS_METRIC_WEIGHTS["UI"][metrics["UI"]]
        c  = _CVSS_METRIC_WEIGHTS["C"][metrics["C"]]
        i  = _CVSS_METRIC_WEIGHTS["I"][metrics["I"]]
        a  = _CVSS_METRIC_WEIGHTS["A"][metrics["A"]]
    except KeyError:
        return None

    exploitability = 8.22 * av * ac * pr * ui
    impact_sub = 1 - (1 - c) * (1 - i) * (1 - a)

    if scope_changed:
        impact = 7.52 * (impact_sub - 0.029) - 3.25 * (impact_sub - 0.02) ** 15
    else:
        impact = 6.42 * impact_sub

    if impact <= 0:
        return 0.0

    raw = (impact + exploitability) if not scope_changed else 1.08 * (impact + exploitability)
    score = min(raw, 10.0)
    return math.ceil(score * 10) / 10


def severity_bucket(score: float) -> str:
    """Map a CVSS base score to NVD's severity buckets."""
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"
