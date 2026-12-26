"""Command line interface for grok-second-opinion."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .core import (
    DEFAULT_MAX_DIFF_CHARS,
    DEFAULT_MODEL,
    DEFAULT_TIMEOUT_SECONDS,
    ApiError,
    DiffTooLargeError,
    build_payload,
    build_prompt,
    check_diff_size,
    parse_response_text,
    redact_secrets,
    render_markdown,
    review_diff,
)

MAX_RESPONSE_CHARS = 1_000_000


def _positive_int(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return number


def _read_diff(path: str | None, max_chars: int) -> str:
    # Read at most one character past the limit, so an oversized input
    # is rejected without loading it all into memory.
    limit = max_chars + 1
    if path and path != "-":
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    return sys.stdin.read(limit)


def _read_response(path: str) -> str:
    if path != "-":
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read(MAX_RESPONSE_CHARS + 1)
    return sys.stdin.read(MAX_RESPONSE_CHARS + 1)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="grok-second-opinion",
        description=(
            "Send a git diff to Grok (xAI) for an adversarial second "
            "review: real defects, exact failing inputs, suggested fixes."
        ),
    )
    parser.add_argument(
        "diff_file",
        nargs="?",
        help="path to a diff file, or '-' / omitted to read from stdin",
    )
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Grok model id")
    parser.add_argument(
        "--json", action="store_true", help="print the review as JSON"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the API payload and exit, without a key or network",
    )
    parser.add_argument(
        "--prompt",
        action="store_true",
        help=(
            "free path: print a paste-ready prompt for Grok chat or the "
            "console Playground, without a key or network"
        ),
    )
    parser.add_argument(
        "--parse-response",
        metavar="FILE",
        help=(
            "free path: parse a pasted Grok reply from FILE ('-' for "
            "stdin) and render the review"
        ),
    )
    parser.add_argument(
        "--max-diff-chars",
        type=_positive_int,
        default=DEFAULT_MAX_DIFF_CHARS,
        help=f"reject diffs larger than this (default {DEFAULT_MAX_DIFF_CHARS})",
    )
    parser.add_argument(
        "--timeout",
        type=_positive_int,
        default=DEFAULT_TIMEOUT_SECONDS,
        help=f"API timeout in seconds (default {DEFAULT_TIMEOUT_SECONDS})",
    )
    args = parser.parse_args(argv)
    modes = sum(bool(mode) for mode in (args.dry_run, args.prompt, args.parse_response))
    if modes > 1:
        parser.error("--dry-run, --prompt and --parse-response are mutually exclusive")
    if args.parse_response and args.diff_file:
        parser.error("--parse-response takes the reply file; do not pass a diff file")

    if args.parse_response:
        try:
            text = _read_response(args.parse_response)
        except OSError as error:
            print(f"error: could not read Grok response: {error}", file=sys.stderr)
            return 2
        if len(text) > MAX_RESPONSE_CHARS:
            print("error: Grok response exceeded the 1 MB safety limit.", file=sys.stderr)
            return 2
        try:
            review = parse_response_text(text)
        except ApiError as error:
            print(f"error: {error}", file=sys.stderr)
            return 1
        if args.json:
            print(json.dumps(review, indent=2, ensure_ascii=False))
        else:
            print(render_markdown(review), end="")
        return 0

    if not args.prompt and not args.model.startswith("grok-"):
        print(
            f"warning: model '{args.model}' does not look like a Grok model id.",
            file=sys.stderr,
        )

    try:
        diff = _read_diff(args.diff_file, args.max_diff_chars)
    except OSError as error:
        print(f"error: could not read diff: {error}", file=sys.stderr)
        return 2

    redacted = redact_secrets(diff)
    if redacted.redactions:
        print(
            f"warning: redacted {redacted.redactions} obvious secret(s) "
            "from the diff before sending.",
            file=sys.stderr,
        )

    try:
        check_diff_size(redacted.text, args.max_diff_chars)
    except DiffTooLargeError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    if args.dry_run:
        print(json.dumps(build_payload(redacted.text, args.model), indent=2))
        return 0

    if args.prompt:
        print(build_prompt(redacted.text), end="")
        return 0

    api_key = os.environ.get("XAI_API_KEY", "").strip()
    if not api_key:
        print(
            "error: XAI_API_KEY is not set. Use the free path instead: "
            "--prompt to generate a prompt for Grok chat, then "
            "--parse-response to parse its reply. Or create a paid API "
            "key at https://console.x.ai and export it.",
            file=sys.stderr,
        )
        return 2

    try:
        review, _ = review_diff(
            diff,
            api_key,
            model=args.model,
            max_chars=args.max_diff_chars,
            timeout=args.timeout,
        )
    except (ApiError, DiffTooLargeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(review, indent=2, ensure_ascii=False))
    else:
        print(render_markdown(review), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
