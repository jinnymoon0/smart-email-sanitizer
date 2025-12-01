from dataclasses import dataclass
from typing import List

from .rules import Finding, run_all_rules
from .scoring import compute_score, label_score


@dataclass
class SanitizationResult:
    original_text: str
    sanitized_text: str
    findings: List[Finding]
    score: int
    score_label: str


def sanitize_text(
    text: str,
    mask_char: str = "*",
    partial_mask: bool = True,
) -> SanitizationResult:
    """
    Main entry point for sanitizing email text.

    - Runs all detection rules
    - Computes a security score
    - Applies masking to sensitive values
    """

    findings = run_all_rules(text)
    score = compute_score(findings)
    label = label_score(score)

    sanitized = _apply_masking(text, findings, mask_char, partial_mask)

    return SanitizationResult(
        original_text=text,
        sanitized_text=sanitized,
        findings=findings,
        score=score,
        score_label=label,
    )


# -------------------------------
# Masking helpers
# -------------------------------

def _apply_masking(
    text: str,
    findings: List[Finding],
    mask_char: str,
    partial_mask: bool,
) -> str:
    """
    Apply masking to the text based on findings.

    Strategy:
    - Sort findings by start position
    - Build the sanitized string from left to right
    - For overlapping findings, keep the first and skip later ones
    """

    if not findings:
        return text

    findings = sorted(findings, key=lambda f: f.start)

    result_parts = []
    current_index = 0

    for f in findings:
        # If this finding overlaps with already-masked text, skip it
        if f.start < current_index:
            continue

        # Add unchanged part before this finding
        result_parts.append(text[current_index:f.start])

        # Add masked version of the finding
        masked_value = _mask_value(f, mask_char, partial_mask)
        result_parts.append(masked_value)

        current_index = f.end

    # Add any remaining text after the last finding
    result_parts.append(text[current_index:])

    return "".join(result_parts)


def _mask_value(finding: Finding, mask_char: str, partial_mask: bool) -> str:
    """
    Return a masked version of the finding value.

    Different types can have different masking strategies.
    """

    value = finding.value

    if finding.type == "credit_card":
        return _mask_credit_card(value, mask_char, partial_mask)
    elif finding.type == "email":
        return _mask_email(value, mask_char, partial_mask)
    elif finding.type == "phone":
        return _mask_phone(value, mask_char, partial_mask)
    elif finding.type == "id":
        return _mask_id(value, mask_char, partial_mask)
    else:
        # Fallback: full mask with same length
        return mask_char * len(value)


def _mask_credit_card(value: str, mask_char: str, partial_mask: bool) -> str:
    """
    Mask credit card numbers.
    Example:
      "4532 0151 1283 0366" -> "**** **** **** 0366"
    """

    # Work from right to left, keep last 4 digits
    digits_seen = 0
    chars = list(value)

    for i in range(len(chars) - 1, -1, -1):
        if chars[i].isdigit():
            digits_seen += 1
            if digits_seen > 4 or not partial_mask:
                chars[i] = mask_char

    return "".join(chars)


def _mask_email(value: str, mask_char: str, partial_mask: bool) -> str:
    """
    Mask email addresses.
    Example:
      "user@example.com" -> "u***@example.com"
    """

    if "@" not in value:
        return mask_char * len(value)

    local, domain = value.split("@", 1)

    if not local:
        return mask_char * len(value)

    if partial_mask:
        # keep first character, mask the rest of local-part
        visible = local[0]
        masked_local = visible + (mask_char * max(0, len(local) - 1))
    else:
        masked_local = mask_char * len(local)

    return f"{masked_local}@{domain}"


def _mask_phone(value: str, mask_char: str, partial_mask: bool) -> str:
    """
    Mask phone numbers, preserving formatting.
    Example:
      "010-1234-5678" -> "010-****-5678"
    """

    chars = list(value)

    # Collect indices of all digits
    digit_indices = [i for i, ch in enumerate(chars) if ch.isdigit()]

    if not digit_indices:
        return mask_char * len(value)

    # Keep last 4 digits visible when partial_mask is True
    keep_count = 4 if partial_mask and len(digit_indices) > 4 else 0

    for idx in digit_indices[:-keep_count]:
        chars[idx] = mask_char

    return "".join(chars)


def _mask_id(value: str, mask_char: str, partial_mask: bool) -> str:
    """
    Mask ID-like tokens.
    Example:
      "ABCD1234" -> "A*******" (if partial)
    """

    if not value:
        return value

    if partial_mask and len(value) > 1:
        return value[0] + (mask_char * (len(value) - 1))
    else:
        return mask_char * len(value)
