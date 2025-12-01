from backend.smart_sanitizer.engine import sanitize_text


def test_sanitize_text_masks_credit_card_and_email():
    sample = "My card is 4532 0151 1283 0366 and my email is test@example.com."
    result = sanitize_text(sample)

    # It should detect at least one credit card and one email
    types = {f.type for f in result.findings}
    assert "credit_card" in types
    assert "email" in types

    # Original text must contain the raw data
    assert "4532 0151 1283 0366" in result.original_text
    assert "test@example.com" in result.original_text

    # Sanitized text should NOT contain the raw card or email
    assert "4532 0151 1283 0366" not in result.sanitized_text
    assert "test@example.com" not in result.sanitized_text

    # But sanitized text should still contain something that looks similar
    assert "0366" in result.sanitized_text
    assert "@example.com" in result.sanitized_text
