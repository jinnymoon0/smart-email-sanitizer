# Smart Email Sanitizer

A cross-platform (Mac / Linux / Android via Termux) Python tool that:
- Analyzes email text
- Detects sensitive data (credit card numbers, phone numbers, emails, IDs)
- Masks or rewrites sensitive parts
- Outputs a security score (0–100: Safe / Warning / High-Risk)
- Supports custom DLP rules via JSON config

## Tech Stack

- Python 3
- CLI tool (`email-sanitizer`)
- FastAPI-based local API (optional)
- Works on:
  - macOS
  - Linux
  - Android (Termux)

## Project Status

🚧 Under active development.
