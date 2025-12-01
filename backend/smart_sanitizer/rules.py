import re
from dataclasses import dataclass


@dataclass
class Finding:
    type: str      # e.g. "credit_card", "email", "phone", "id"
    value: str     # the exact matched text
    start: int     # start index in the original text
    end: int       # end index in the original text
    rule_name: str # internal rule name, e.g. "credit_card_luhn"


# -------------------------------
# Regex patterns
# -------------------------------

# Very loose: 13–19 digits with optional spaces/hyphens
CREDIT_CARD_REGEX = re.compile(
    r"\b(?:\d[ -]*?){13,19}\b"
)

# Generic phone numbers
# Examples:
#  +1-202-555-0123
#  010-1234-5678
#  (02) 123-4567
PHONE_REGEX = re.compile(
    r"\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?){2,4}\d\b"
)

# Emails
EMAIL_REGEX = re.compile(
    r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"
)

# Simple ID-like token:
#  - 6–15 characters
#  - uppercase letters and digits
# You can later add more specific formats via custom rules.
ID_REGEX = re.compile(
    r"\b[A-Z0-9]{6,15}\b"
)


# -------------------------------
# Luhn Algorithm for validation
# -------------------------------

def luhn_check(number: str) -> bool:
    """Return True if the credit card number passes Luhn check."""
    digits = [int(d) for d in number[::-1]]

    total = 0
    for i, d in enumerate(digits):
        if i % 2 == 1:  # double every second digit
            doubled = d * 2
            if doubled > 9:
                doubled -= 9
            total += doubled
        else:
            total += d

    return total % 10 == 0


# -----------------------------------------------
# Detect credit card numbers (with Luhn check)
# -----------------------------------------------

def find_credit_cards(text: str):
    findings = []

    for match in CREDIT_CARD_REGEX.finditer(text):
        # Remove hyphens/spaces
        digits_only = re.sub(r"\D", "", match.group())

        # Only validate if 13–19 digits
        if 13 <= len(digits_only) <= 19:
            if luhn_check(digits_only):
                findings.append(
                    Finding(
                        type="credit_card",
                        value=match.group(),
                        start=match.start(),
                        end=match.end(),
                        rule_name="credit_card_luhn"
                    )
                )

    return findings


# -----------------------------------------------
# Detect emails
# -----------------------------------------------

def find_emails(text: str):
    findings = []

    for match in EMAIL_REGEX.finditer(text):
        findings.append(
            Finding(
                type="email",
                value=match.group(),
                start=match.start(),
                end=match.end(),
                rule_name="email_basic"
            )
        )

    return findings


# -----------------------------------------------
# Detect phone numbers
# -----------------------------------------------

def find_phone_numbers(text: str):
    findings = []

    for match in PHONE_REGEX.finditer(text):
        findings.append(
            Finding(
                type="phone",
                value=match.group(),
                start=match.start(),
                end=match.end(),
                rule_name="phone_generic"
            )
        )

    return findings


# -----------------------------------------------
# Detect ID-like tokens
# -----------------------------------------------

def find_ids(text: str):
    findings = []

    for match in ID_REGEX.finditer(text):
        findings.append(
            Finding(
                type="id",
                value=match.group(),
                start=match.start(),
                end=match.end(),
                rule_name="id_simple"
            )
        )

    return findings


# -------------------------------------------
# Run all rules (we'll add custom rules later)
# -------------------------------------------

def run_all_rules(text: str):
    findings = []
    findings.extend(find_credit_cards(text))
    findings.extend(find_emails(text))
    findings.extend(find_phone_numbers(text))
    findings.extend(find_ids(text))

    # Sort by position in the text
    findings.sort(key=lambda f: f.start)
    return findings
