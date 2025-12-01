from backend.smart_sanitizer.rules import luhn_check


def test_valid_credit_card_number():
    # This is a valid test Visa number (commonly used in docs)
    assert luhn_check("4532015112830366") is True


def test_invalid_credit_card_number():
    # Change last digit to break the checksum
    assert luhn_check("4532015112830367") is False
