#!/usr/bin/env python3
"""Extract a single version's section from CHANGELOG.md.

Usage:
    python scripts/extract_changelog.py 0.7.0          # prints notes to stdout
    python scripts/extract_changelog.py v0.7.0 --check # exit 1 if not found

Used by the release workflow to turn the changelog entry for a tag into the
GitHub Release body, so release notes stay single-sourced in CHANGELOG.md.
"""

import argparse
import re
import sys
from pathlib import Path

CHANGELOG = Path(__file__).resolve().parent.parent / "CHANGELOG.md"


def extract(version: str) -> str | None:
    """Return the body of the ``## [version] ...`` section, or None if absent."""
    version = version.lstrip("vV").strip()
    if not CHANGELOG.exists():
        return None
    text = CHANGELOG.read_text(encoding="utf-8")

    # Match "## [0.7.0] - date" up to the next "## " heading (or EOF).
    pattern = re.compile(
        r"^##\s*\[" + re.escape(version) + r"\].*?$(.*?)(?=^##\s|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(text)
    if not match:
        return None
    return match.group(1).strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract a CHANGELOG section.")
    parser.add_argument("version", help="Version or tag, e.g. 0.7.0 or v0.7.0")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if the version section is missing.",
    )
    args = parser.parse_args()

    notes = extract(args.version)
    if notes is None:
        sys.stderr.write(
            f"No CHANGELOG section found for version '{args.version}'.\n"
        )
        return 1 if args.check else 0

    sys.stdout.write(notes + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
