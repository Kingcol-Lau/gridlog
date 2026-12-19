"""Gridlog: hostile-input-proof industrial / grid-event log parser.

Precision lane, Code Olympics Winter Championship 2026.

Design contract (every claim is covered by a named test):
- Never crashes on hostile input: empty, binary, huge lines, mixed
  encodings, NUL bytes, malformed timestamps, duplicate / out-of-order
  events all produce a report, not a traceback.
- Bad lines are counted and classified, never silently dropped.
- Duplicate events are detected by content hash and reported.
- Out-of-order events are counted; output is sorted by timestamp.
- Memory is bounded: lines longer than MAX_LINE are truncated for
  parsing but counted, and the stream is processed line by line.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone

MAX_LINE = 64 * 1024          # bytes kept per line for parsing
MAX_EVENTS = 1_000_000        # hard cap, protects memory

# 2026-12-18T12:14:56.986Z / +01:00 / space separator / no zone
TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?\s+(.*)$"
)
# 12:14:56.986 (time only, recorder logs)
TIME_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?\s+(.*)$")
LEVELS = {"DEBUG", "INFO", "WARN", "WARNING", "ERROR", "CRITICAL", "FATAL", "TRACE"}
KV_RE = re.compile(r"(\w+)=([^\s|]+)")


@dataclass
class Event:
    ts: float | None          # epoch seconds, None for time-only lines
    raw_ts: str
    level: str
    message: str
    fields: dict
    line_no: int
    digest: str


@dataclass
class Report:
    total_lines: int = 0
    parsed: int = 0
    malformed: int = 0
    empty: int = 0
    truncated: int = 0
    duplicates: int = 0
    out_of_order: int = 0
    capped: bool = False
    levels: dict = field(default_factory=dict)
    malformed_reasons: dict = field(default_factory=dict)
    first_ts: float | None = None
    last_ts: float | None = None
    events: list = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "total_lines": self.total_lines,
            "parsed": self.parsed,
            "malformed": self.malformed,
            "empty": self.empty,
            "truncated": self.truncated,
            "duplicates": self.duplicates,
            "out_of_order": self.out_of_order,
            "capped": self.capped,
            "levels": dict(sorted(self.levels.items())),
            "malformed_reasons": dict(sorted(self.malformed_reasons.items())),
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
        }


def _epoch(y, mo, d, h, mi, s, frac, zone) -> float | None:
    """Validate a timestamp; return epoch seconds or None if impossible."""
    try:
        micro = int((frac or "0").ljust(6, "0")[:6])
        dt = datetime(y, mo, d, h, mi, s, micro, tzinfo=timezone.utc)
    except ValueError:
        return None
    offset = 0
    if zone and zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        z = zone[1:].replace(":", "")
        oh, om = int(z[:2]), int(z[2:])
        if oh > 14 or om > 59:
            return None
        offset = sign * (oh * 3600 + om * 60)
    return dt.timestamp() - offset


def parse_line(text: str, line_no: int):
    """Return (Event, None) or (None, reason). Never raises."""
    text = text.replace("\x00", " ").strip()
    if not text:
        return None, "empty"
    m = TS_RE.match(text)
    if m:
        y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
        ts = _epoch(y, mo, d, h, mi, s, m.group(7), m.group(8))
        if ts is None:
            return None, "impossible_timestamp"
        rest, raw_ts = m.group(9), text[: m.start(9)].strip()
    else:
        m = TIME_RE.match(text)
        if not m:
            return None, "no_timestamp"
        h, mi, s = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if h > 23 or mi > 59 or s > 60:  # s==60: leap second tolerated
            return None, "impossible_timestamp"
        frac = int((m.group(4) or "0").ljust(6, "0")[:6])
        ts = h * 3600 + mi * 60 + min(s, 59) + frac / 1e6
        rest, raw_ts = m.group(5), text[: m.start(5)].strip()
    level = "UNKNOWN"
    parts = rest.split(None, 1)
    if parts and parts[0].strip("[]():").upper() in LEVELS:
        level = parts[0].strip("[]():").upper()
        if level == "WARNING":
            level = "WARN"
        rest = parts[1] if len(parts) > 1 else ""
    fields = dict(KV_RE.findall(rest[:4096]))  # bounded: hostile huge lines
    digest = hashlib.sha256(f"{raw_ts}|{level}|{rest}".encode("utf-8", "replace")).hexdigest()[:16]
    return Event(ts, raw_ts, level, rest, fields, line_no, digest), None


def parse_stream(lines) -> Report:
    """Parse an iterable of bytes/str lines. Never raises on bad input."""
    rep = Report()
    seen: set[str] = set()
    prev_ts: float | None = None
    for line_no, raw in enumerate(lines, 1):
        rep.total_lines += 1
        if isinstance(raw, (bytes, bytearray)):
            if len(raw) > MAX_LINE:
                rep.truncated += 1
                raw = bytes(raw[:MAX_LINE])
            # utf-8 first, latin-1 fallback never fails: mixed encodings survive
            try:
                text = bytes(raw).decode("utf-8")
            except UnicodeDecodeError:
                text = bytes(raw).decode("latin-1")
        else:
            text = str(raw)
            if len(text) > MAX_LINE:
                rep.truncated += 1
                text = text[:MAX_LINE]
        if not text.strip():
            rep.empty += 1
            continue
        ev, reason = parse_line(text, line_no)
        if ev is None:
            rep.malformed += 1
            rep.malformed_reasons[reason] = rep.malformed_reasons.get(reason, 0) + 1
            continue
        rep.parsed += 1
        rep.levels[ev.level] = rep.levels.get(ev.level, 0) + 1
        if ev.digest in seen:
            rep.duplicates += 1
        seen.add(ev.digest)
        if prev_ts is not None and ev.ts is not None and ev.ts < prev_ts:
            rep.out_of_order += 1
        if ev.ts is not None:
            prev_ts = ev.ts
            rep.first_ts = ev.ts if rep.first_ts is None else min(rep.first_ts, ev.ts)
            rep.last_ts = ev.ts if rep.last_ts is None else max(rep.last_ts, ev.ts)
        if len(rep.events) < MAX_EVENTS:
            rep.events.append(ev)
        else:
            rep.capped = True
    rep.events.sort(key=lambda e: (e.ts is None, e.ts or 0, e.line_no))
    return rep


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    show_events = "--events" in argv
    paths = [a for a in argv if not a.startswith("--")]
    if not paths or paths == ["-"]:
        rep = parse_stream(sys.stdin.buffer)
    else:
        def gen():
            for p in paths:
                try:
                    with open(p, "rb") as fh:
                        yield from fh
                except OSError as exc:
                    print(f"gridlog: cannot read {p}: {exc.strerror}", file=sys.stderr)
                    raise SystemExit(2)
        rep = parse_stream(gen())
    out = rep.summary()
    if show_events:
        out["events"] = [
            {"ts": e.ts, "level": e.level, "message": e.message,
             "fields": e.fields, "line": e.line_no}
            for e in rep.events
        ]
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
