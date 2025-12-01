from typing import List
from .rules import Finding


def compute_score(findings: List[Finding]) -> int:
    """
    Compute a simple risk score from 0 to 100.

    - Start from 100.
    - Subtract points depending on type.
    - Clamp between 0 and 100.
    """

    score = 100

    for f in findings:
        if f.type == "credit_card":
            score -= 40  # very sensitive
        elif f.type == "email":
            score -= 10
        elif f.type == "phone":
            score -= 10
        elif f.type == "id":
            score -= 25
        else:
            # unknown sensitive type: subtract a bit
            score -= 5

    # clamp
    if score < 0:
        score = 0
    if score > 100:
        score = 100

    return score


def label_score(score: int) -> str:
    """
    Convert numeric score into a human-friendly label.
    """

    if score >= 80:
        return "Safe"
    elif score >= 50:
        return "Warning"
    else:
        return "High-Risk"
