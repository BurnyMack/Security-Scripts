"""The shared entry point for the analysis tools.

A tool builds its parser with :func:`build_tool_parser`, adds its own
arguments, and hands :func:`run` a function that returns findings. Parse
failures on hostile input become a message on stderr and exit code 1.
"""

from __future__ import annotations

import argparse
import csv
import logging
import struct
import zipfile
import zlib
from collections.abc import Callable, Sequence

from .cli import EXIT_ERROR, EXIT_OK, build_parser
from .findings import emit_findings, sanitize_text
from .log import configure
from .safeio import DEFAULT_MAX_BYTES, InputError

# What malformed data can raise from a parser. Run with -v to see the traceback.
_PARSE_ERRORS = (
    OSError,
    ValueError,
    KeyError,
    TypeError,
    AttributeError,
    IndexError,
    OverflowError,
    RecursionError,
    struct.error,
    zlib.error,
    zipfile.BadZipFile,
    csv.Error,
)

Body = Callable[[argparse.Namespace, logging.Logger], list]


def positive_int(text: str) -> int:
    """argparse type for counts and sizes, which must be at least 1."""
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


def build_tool_parser(description: str, prog: str) -> argparse.ArgumentParser:
    """A parser with the common flags plus ``--max-bytes``."""
    parser = build_parser(description, prog=prog)
    parser.add_argument(
        "--max-bytes",
        type=positive_int,
        default=DEFAULT_MAX_BYTES,
        help=f"largest input or expanded member to read (default: {DEFAULT_MAX_BYTES})",
    )
    return parser


def run(parser: argparse.ArgumentParser, body: Body, argv: Sequence[str] | None = None) -> int:
    """Parse arguments, run ``body`` and print the findings it returns."""
    args = parser.parse_args(argv)
    logger = configure(args, name=parser.prog)
    try:
        findings = body(args, logger)
    except InputError as exc:
        logger.error("%s", sanitize_text(str(exc)))
        return EXIT_ERROR
    except _PARSE_ERRORS as exc:
        logger.error("could not process input: %s: %s", type(exc).__name__, sanitize_text(str(exc)))
        logger.debug("details", exc_info=True)
        return EXIT_ERROR
    emit_findings(findings, args.output_format)
    return EXIT_OK
