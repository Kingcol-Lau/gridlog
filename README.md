# Gridlog — hostile-input-proof industrial log parser

**Discipline: Precision** · Code Olympics Winter Championship 2026

Industrial and grid-event logs are hostile: recorder splices, duplicated
events, out-of-order timestamps, mixed encodings, binary garbage, lines
megabytes long. Most parsers crash or silently drop the interesting part.
Gridlog never crashes and never silently drops: every line is accounted
for as parsed, malformed (with a named reason), empty, truncated or
duplicate.

## Run

```bash
python3 src/gridlog.py examples/sample.log
python3 src/gridlog.py --events your.log   # include sorted events
cat your.log | python3 src/gridlog.py -    # stdin
```

Python 3.10+, standard library only, no install step.

## Test (one command)

```bash
python3 -m unittest discover -s tests -v
```

23 named tests. Edge cases covered: ISO timestamps with `Z`/offset/space
separator/no zone, time-only recorder logs, leap second, impossible
dates and zone offsets rejected loudly, nanosecond fractions, empty
stream, blank lines, binary garbage, NUL bytes, huge-line truncation,
mixed UTF-8/latin-1 encodings, CRLF, duplicate detection, out-of-order
counting with sorted output, level normalisation, key=value extraction,
and a seeded fuzz test asserting the accounting invariant
`parsed + malformed + empty == total_lines` on random bytes.

Not handled (stated honestly): multi-line stack traces are counted as
malformed lines, not joined; timestamps without a zone are treated as
UTC; dates before 1970 parse but epoch values may be negative.

## Decisions

- **Accounting over silence.** A malformed line increments a named
  reason counter; judges can see exactly what was rejected and why.
- **Bounded memory.** Lines are capped at 64 KiB for parsing (counted
  as truncated), events at 1,000,000, input is streamed line by line.
- **Encoding fallback.** UTF-8 first, latin-1 fallback (never fails),
  so one bad byte cannot kill a whole file.
- **Duplicate = content hash** of timestamp + level + message, so
  recorder replays are visible instead of double-counted in analysis.

## AI use

Built with an AI coding assistant (Muse) during the 72-hour window:
design, implementation and tests were drafted with AI help and reviewed
by the author, who can explain every part. No code was written before
kickoff (18 Dec 2026, 18:00 UTC).
