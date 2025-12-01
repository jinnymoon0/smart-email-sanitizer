# Smart Email Sanitizer 📨🛡️

A cross-platform (macOS / Linux / Android via Termux) Python tool that:

- Analyzes email text
- Detects sensitive data:
  - Credit card numbers (with Luhn check)
  - Email addresses
  - Phone numbers
  - Simple ID-like tokens
- Masks or rewrites sensitive parts
- Computes a security score (0–100: `Safe` / `Warning` / `High-Risk`)
- Exposes:
  - A CLI tool (`email-sanitizer`)
  - A FastAPI HTTP API
  - A simple local web UI

---

## Features

- 🔍 **Detection**
  - Credit cards (validated with Luhn algorithm)
  - Emails
  - Phone numbers (generic international pattern)
  - ID-like tokens (e.g., `ABCD1234`)

- 🧼 **Sanitization**
  - Credit cards: mask all but last 4 digits
  - Emails: mask local-part, keep domain
  - Phones: mask most digits, keep last 4
  - IDs: partial or full masking

- 🔢 **Risk Scoring**
  - Start from 100
  - Subtract per finding type (e.g., credit cards are high-risk)
  - Map to:
    - `Safe` (80–100)
    - `Warning` (50–79)
    - `High-Risk` (0–49)

- 🧪 **Tests**
  - Pytest tests for:
    - Luhn validation
    - Sanitization behavior

---

## Installation (local, editable)

Requirements: Python 3.10+ and `git`.

```bash
git clone https://github.com/<YOUR_USERNAME>/smart-email-sanitizer.git
cd smart-email-sanitizer

python3 -m venv venv
source venv/bin/activate  # (On macOS/Linux)
# or: venv\Scripts\activate  # (On Windows)

pip install -e .
