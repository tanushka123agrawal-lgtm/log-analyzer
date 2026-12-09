"""Summarize recurring application errors in local log files."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import nullcontext
from dataclasses import dataclass
import gzip
import json
from pathlib import Path
import re
import sys
from typing import Iterable, TextIO


LEVELS = {
    "DEBUG": 10, "INFO": 20, "WARN": 30, "WARNING": 30,
    "ERROR": 40, "CRITICAL": 50, "FATAL": 50,
}
CANONICAL = {"WARN": "WARNING", "FATAL": "CRITICAL"}
LEVEL_PREFIX = re.compile(
    r"^(?:"
    r"(?:\[?\d{4}-\d{2}-\d{2}[T ]\d\d:\d\d:\d\d"
    r"(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?\]?\s+)?"
    r"\[?(?P<level>DEBUG|INFO|WARNING|WARN|ERROR|CRITICAL|FATAL)\]?"
    r"(?=\s|:|$)\s*:?\s*)"
)
LOGGER_PREFIX = re.compile(r"^(?:\[(?P<logger>[\w.-]+)\]\s+)")
UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]+={0,2}", re.I)
SECRET_FIELD = re.compile(
    r"""(?i)\b(password|passwd|secret|token|access[_-]?token|api[_-]?key)"""
    r"""(["']?\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&}]+)"""
)
ID_FIELD = re.compile(
    r"(?i)\b((?:(?:req(?:uest)?|trace|span|session|correlation|order|user)[_-]?)?id)"
    r"([=:]\s*)[A-Za-z0-9-]{4,}"
)
LONG_HEX = re.compile(r"\b(?:0x[a-f\d]+|[a-f\d]{16,})\b", re.I)
VARIABLE_MEASUREMENT = re.compile(r"\b\d+(?:\.\d+)?\s*(ms|seconds?)\b", re.I)
LONG_NUMBER = re.compile(r"\b\d{5,}\b")
WHITESPACE = re.compile(r"\s+")
TIMESTAMP = re.compile(r"\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?\b")


@dataclass(frozen=True)
class Event:
    level: str
    message: str
    logger: str = ""


def parse_line(line: str) -> Event | None:
    payload = line.strip()
    if not payload:
        return None
    if payload.startswith("{"):
        try:
            record = json.loads(payload)
        except (ValueError, RecursionError):
            return None
        if not isinstance(record, dict):
            return None
        level = record.get("level", record.get("severity", record.get("levelname")))
        message = record.get("message", record.get("msg"))
        logger = record.get("logger", record.get("service", ""))
        if not isinstance(level, str) or not isinstance(message, str) or not message.strip():
            return None
        level = level.upper()
        if level not in LEVELS:
            return None
        return Event(CANONICAL.get(level, level), message, logger if isinstance(logger, str) else "")
    found = LEVEL_PREFIX.match(payload)
    if not found:
        return None
    level = found["level"]
    message = payload[found.end():]
    logger = LOGGER_PREFIX.match(message)
    if logger:
        return Event(CANONICAL.get(level, level), message[logger.end():], logger["logger"])
    return Event(CANONICAL.get(level, level), message) if message else None


def normalize(message: str) -> str:
    """Mask common variable values while preserving useful short codes, e.g. HTTP 503."""
    for expression, substitute in (
        (BEARER, "<redacted>"),
        (SECRET_FIELD, r"\1\2<redacted>"),
        (EMAIL, "<email>"),
        (UUID, "<uuid>"),
        (IPV4, "<ip>"),
        (TIMESTAMP, "<timestamp>"),
        (ID_FIELD, r"\1\2<id>"),
        (LONG_HEX, "<hex>"),
        (VARIABLE_MEASUREMENT, r"<duration> \1"),
        (LONG_NUMBER, "<number>"),
    ):
        message = expression.sub(substitute, message)
    return WHITESPACE.sub(" ", message).strip()


def read_records(source: TextIO, max_line_chars: int) -> Iterable[str | None]:
    """Yield one record or None for an oversize physical line without loading it all."""
    while True:
        line = source.readline(max_line_chars + 1)
        if not line:
            return
        if len(line) <= max_line_chars:
            yield line
            continue
        while line and not line.endswith("\n"):
            line = source.readline(max_line_chars + 1)
        yield None


def analyze(
    sources: Iterable[TextIO], min_level: str = "ERROR", top: int = 10,
    max_groups: int = 10000, max_line_chars: int = 65536,
) -> dict:
    counts: Counter[tuple[str, str, str]] = Counter()
    summary = dict(lines=0, parsed=0, unparsed=0, oversized=0, blank=0,
                   matched=0, untracked_events=0)
    matched_levels: Counter[str] = Counter()
    cutoff = LEVELS[min_level]
    for source in sources:
        for line in read_records(source, max_line_chars):
            summary["lines"] += 1
            if line is None:
                summary["oversized"] += 1
                continue
            if not line.strip():
                summary["blank"] += 1
                continue
            event = parse_line(line)
            if event is None:
                summary["unparsed"] += 1
                continue
            summary["parsed"] += 1
            if LEVELS[event.level] < cutoff:
                continue
            summary["matched"] += 1
            matched_levels[event.level] += 1
            key = (event.level, normalize(event.logger)[:120], normalize(event.message)[:240])
            if len(counts) < max_groups or key in counts:
                counts[key] += 1
            else:
                summary["untracked_events"] += 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:top]
    return {
        "summary": {
            **summary, "tracked_patterns": len(counts),
            "matched_by_level": dict(sorted(matched_levels.items())),
        },
        "patterns": [
            {"count": count, "level": level, "logger": logger, "pattern": message}
            for (level, logger, message), count in ranked
        ],
    }


def files_for(paths: list[str]) -> Iterable[TextIO]:
    for name in paths:
        target = Path(name)
        if name == "-":
            context = nullcontext(sys.stdin)
        elif target.suffix.lower() == ".gz":
            context = gzip.open(target, "rt", encoding="utf-8", errors="replace")
        else:
            context = target.open("rt", encoding="utf-8", errors="replace")
        with context as handle:
            yield handle


def display_text(report: dict) -> str:
    summary = report["summary"]
    out = [
        f"Lines: {summary['lines']} | Parsed: {summary['parsed']} | Matched: {summary['matched']}",
        f"Unparsed: {summary['unparsed']} | Oversized: {summary['oversized']} | Blank: {summary['blank']}",
    ]
    if summary["untracked_events"]:
        out.append(f"Group limit reached: {summary['untracked_events']} events were not assigned a pattern.")
    out.extend(("", "Top groups (including single occurrences):"))
    if not report["patterns"]:
        out.append("No matching log events.")
    for item in report["patterns"]:
        logger = f" [{item['logger']}]" if item["logger"] else ""
        # Preserve readable text while escaping terminal control characters.
        pattern = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in item["pattern"])
        logger = "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in logger)
        out.append(f"{item['count']:>6}  {item['level']}{logger}  {pattern}")
    return "\n".join(out)


def positive_integer(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return parsed


def main(argv: list[str] | None = None) -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("files", nargs="+", help="UTF-8 text or .gz files; use - once for stdin")
    cli.add_argument("--format", choices=("text", "json"), default="text")
    cli.add_argument("--min-level", type=str.upper, choices=sorted(LEVELS), default="ERROR")
    cli.add_argument("--top", type=positive_integer, default=10)
    cli.add_argument("--max-groups", type=positive_integer, default=10000)
    cli.add_argument("--max-line-chars", type=positive_integer, default=65536)
    args = cli.parse_args(argv)
    if args.files.count("-") > 1:
        cli.error("stdin (-) can only be supplied once")
    try:
        report = analyze(files_for(args.files), args.min_level, args.top, args.max_groups, args.max_line_chars)
    except (OSError, EOFError) as exc:
        print(f"Could not read input: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=True) if args.format == "json" else display_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
