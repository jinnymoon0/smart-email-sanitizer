import sys
import os
import argparse

# --- Make sure project root is on sys.path ---
CURRENT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(CURRENT_DIR)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from backend.smart_sanitizer.engine import sanitize_text


def main():
    parser = argparse.ArgumentParser(
        description="Smart Email Sanitizer - CLI"
    )

    parser.add_argument(
        "--mode",
        choices=["analyze", "rewrite"],
        default="analyze",
        help="Choose 'analyze' to see findings/score, or 'rewrite' to output sanitized text.",
    )

    parser.add_argument(
        "--text",
        help="Email text to analyze. If not provided, the tool will read from stdin.",
    )

    # (Later we can add: --rules for custom DLP config)
    args = parser.parse_args()

    # Get input text: from --text or stdin
    if args.text is not None:
        text = args.text
    else:
        # Read everything from stdin
        text = sys.stdin.read()

    if not text.strip():
        print("No input text provided. Use --text or pipe text via stdin.", file=sys.stderr)
        sys.exit(1)

    # Run sanitizer
    result = sanitize_text(text)

    if args.mode == "analyze":
        _print_analysis(result)
    else:
        # rewrite mode: only print sanitized text
        print(result.sanitized_text)


def _print_analysis(result):
    """
    Pretty-print the analysis:
    - Score & label
    - Findings list
    """
    print("=== Smart Email Sanitizer ===")
    print(f"Security score: {result.score} ({result.score_label})")
    print()

    if not result.findings:
        print("No sensitive data detected.")
        return

    print("Findings:")
    for f in result.findings:
        # Show type, rule, and snippet
        print(f"- [{f.type}] ({f.rule_name}) at {f.start}-{f.end}: {repr(f.value)}")


if __name__ == "__main__":
    main()
