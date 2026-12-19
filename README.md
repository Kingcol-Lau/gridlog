# Gridlog — hostile-input-proof industrial log parser

**Discipline: Precision** · Code Olympics Winter Championship 2026

Industrial and grid-event logs are hostile: recorder splices, duplicated
events, out-of-order timestamps, mixed encodings, binary garbage, lines
megabytes long. Most parsers crash or silently drop the interesting part.
Gridlog never crashes and never silently drops: every line is accounted
for as parsed, malformed (with a named reason), empty, truncated or
duplicate. The invariant `parsed + malformed + empty == total_lines`
holds on any input, including random bytes (seeded fuzz test).

It reads the formats real systems actually emit, mixed in one stream:
ISO 8601, JSON lines, RFC 5424 and RFC 3164 syslog, bare epoch
seconds/milliseconds, and time-only recorder logs. The same event
arriving in two formats is still recognised as one duplicate.

## Run

```bash
python3 src/gridlog.py examples/sample.log
python3 src/gridlog.py examples/mixed.log    # six formats, one stream
python3 src/gridlog.py --events your.log   # include sorted events
cat your.log | python3 src/gridlog.py -    # stdin
python3 src/gridlog.py --strict your.log   # exit 1 if any line is malformed
```

Python 3.10+, standard library only, no install step. Output is
ASCII-safe JSON. Unknown options and unreadable files fail loudly
(exit 2), never silently.

Expected output for `examples/sample.log` (one duplicate, one garbage
line, one out-of-order event):

```json
{
  "total_lines": 4,
  "parsed": 3,
  "malformed": 1,
  "empty": 0,
  "truncated": 0,
  "duplicates": 1,
  "out_of_order": 1,
  "capped": false,
  "levels": {"INFO": 2, "WARN": 1},
  "malformed_reasons": {"no_timestamp": 1},
  "first_ts": 1797592490.0,
  "last_ts": 1797592496.986
}
```

## Test (one command)

```bash
python3 -m unittest discover -s tests -v
```

46 named tests. Edge cases covered: ISO timestamps with `Z`/offset/space
separator/no zone, comma fraction separator, time-only recorder logs,
leap second (dated and time-only), impossible dates and zone offsets
rejected loudly (including beyond ±14:00), nanosecond fractions, dates
before 1970 and in year 9999, a bare timestamp with no message, UTF-8
BOM, empty stream, blank lines, binary garbage, NUL bytes, huge-line
truncation (the CLI reader discards the excess in chunks and keeps the
next line), mixed UTF-8/latin-1 encodings, CRLF, duplicate detection
(including the same instant written in two zones), out-of-order
counting with sorted output, dated and time-only clocks never ordered
against each other, level normalisation, key=value extraction, the
event cap, CLI failure modes, JSON-line / RFC 5424 / RFC 3164 syslog /
bare-epoch formats with their hostile variants (boolean ts, priority
999, Feb 30), cross-format duplicate detection, and a seeded fuzz test
asserting the accounting invariant on random bytes.

Throughput, measured on the build machine: 200,000 ISO lines parsed
and accounted in ~2.8 s, single-threaded, standard library only.

Not handled (stated honestly): multi-line stack traces are counted as
malformed lines, not joined; UTF-16 files are accounted as malformed,
not decoded; timestamps without a zone are treated as UTC; time-only
events sort after dated ones and do not affect `first_ts`/`last_ts`,
which describe the dated span; duplicate detection is best-effort past
the 1,000,000-event cap (`capped` says so in the report).

## Decisions

- **Accounting over silence.** A malformed line increments a named
  reason counter; judges can see exactly what was rejected and why.
  `--strict` turns that into a CI gate.
- **Bounded memory.** The CLI reads in 64 KiB chunks and never holds
  more than 64 KiB of one line, however long it is; stored events and
  duplicate hashes are capped at 1,000,000.
- **Encoding fallback.** UTF-8 first, latin-1 fallback (never fails),
  so one bad byte cannot kill a whole file.
- **Duplicate = normalised instant + level + message**, so recorder
  replays are visible instead of double-counted in analysis, even when
  the replay is written in a different time zone.
- **Two clocks, kept apart.** Dated and time-only lines are ordered
  within their own clock; comparing seconds-of-day with epoch seconds
  would manufacture out-of-order events that never happened. RFC 3164
  syslog (no year) gets its own clock for the same reason.

## AI use

Built with an AI coding assistant (Muse) during the 72-hour window:
design, implementation and tests were drafted with AI help and reviewed
by the author, who can explain every part. No code was written before
kickoff (18 Dec 2026, 18:00 UTC).
