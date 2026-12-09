# Python Log Analyzer

Group recurring warnings and errors in local application logs without loading an entire log file into memory. Give the tool plain text, JSON Lines, gzip files, or stdin, and get a ranked report that helps identify patterns worth investigating.

## Quick start

Requires **Python 3.10+** and no third-party packages. From the repository root, run:

```bash
python -m log_analyzer examples/application.log
python -m log_analyzer examples/application.log --format json --top 5
python -m log_analyzer server.log archive.log.gz --min-level WARNING
```

The synthetic example contains five errors. Three checkout entries collapse into this pattern, while two inventory entries are grouped separately:

```text
     3  ERROR [checkout]  HTTP 503 after <duration> ms request_id=<id>
     2  ERROR [inventory]  Sync failed order_id=<id>
```

To analyze logs piped in from another local command, use `-` as an input name. On Windows, use `py -3` instead of `python` if that's how you launch Python.

## Supported inputs

- **Text:** `2026-01-01T09:00:01Z ERROR [checkout] HTTP 503`. The timestamp and bracketed logger are optional. A level at the start of the record, or immediately after the timestamp, is required.
- **JSON Lines:** `{"level":"ERROR","logger":"checkout","message":"HTTP 503"}`. Each event occupies one line. Also recognizes `severity`/`levelname`, `service`, and `msg` as fallback field names.
- **Rotated archives:** Any file with a `.gz` suffix is decompressed as it is read. Other files are treated as UTF-8 text.

## How it works

1. The reader processes one physical line at a time. It skips and counts malformed or oversized records rather than stopping at the first error.
2. The parser extracts the level, logger and message. Severity defaults to `ERROR` and above; pass `--min-level WARNING` to include warnings.
3. The analyzer normalizes common identifiers, timestamps, and latency measurements while preserving short codes such as HTTP 503. It groups events by severity, logger, and normalized message.
4. The report shows the most frequent tracked groups and separate counts for parsed, unparsed, blank, oversized, and matching records. Its machine-readable output is useful for later processing.

**Limits and privacy:** By default, the reader skips lines larger than 65,536 characters (including the newline) and stores up to 10,000 distinct patterns. Adjust with `--max-line-chars` and `--max-groups`. Once the group limit is reached, counts for already tracked groups stay exact, but later new patterns are not tracked or ranked. Message and logger keys use the first 240 and 120 characters after normalization, respectively, so otherwise different long records with identical prefixes can group together. Stack-trace lines without a level are counted as unparsed, not merged with prior records. The tool runs offline and masks some common identifier and secret formats, but **is not a general redaction tool**. Review outputs before sharing and use only synthetic samples in the repository.

## Run tests

```bash
python -m unittest discover -s tests -v
```

The tests cover input formats, normalization, ranking, limits, stdin, gzip archives, and missing files.
