"""Named edge cases for Gridlog. Run: python3 -m unittest discover -s tests -v"""
import os
import random
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from gridlog import MAX_LINE, parse_line, parse_stream  # noqa: E402


class TestTimestamps(unittest.TestCase):
    def test_iso_zulu(self):
        ev, _ = parse_line("2026-12-18T12:14:56.986Z INFO freq=50.2", 1)
        self.assertEqual(ev.level, "INFO")
        self.assertEqual(ev.fields["freq"], "50.2")

    def test_iso_offset_equals_zulu(self):
        a, _ = parse_line("2026-12-18T13:14:56+01:00 INFO x", 1)
        b, _ = parse_line("2026-12-18T12:14:56Z INFO x", 1)
        self.assertAlmostEqual(a.ts, b.ts)

    def test_space_separator_no_zone(self):
        ev, _ = parse_line("2026-12-18 12:14:56 WARN slow", 1)
        self.assertEqual(ev.level, "WARN")

    def test_time_only_recorder_log(self):
        ev, _ = parse_line("12:14:56.986 P=24986.7", 1)
        self.assertAlmostEqual(ev.ts, 12 * 3600 + 14 * 60 + 56.986)

    def test_leap_second_tolerated(self):
        ev, reason = parse_line("23:59:60 INFO leap", 1)
        self.assertIsNotNone(ev, reason)

    def test_impossible_date_rejected_loudly(self):
        ev, reason = parse_line("2026-02-30T10:00:00Z INFO x", 1)
        self.assertIsNone(ev)
        self.assertEqual(reason, "impossible_timestamp")

    def test_impossible_time_rejected(self):
        ev, reason = parse_line("25:61:00 INFO x", 1)
        self.assertEqual(reason, "impossible_timestamp")

    def test_bad_zone_offset_rejected(self):
        ev, reason = parse_line("2026-12-18T12:00:00+99:00 INFO x", 1)
        self.assertEqual(reason, "impossible_timestamp")

    def test_nanosecond_fraction_truncated(self):
        ev, _ = parse_line("2026-12-18T12:00:00.123456789Z INFO x", 1)
        self.assertIsNotNone(ev)


class TestHostileInput(unittest.TestCase):
    def test_empty_stream(self):
        r = parse_stream([])
        self.assertEqual((r.total_lines, r.parsed, r.malformed), (0, 0, 0))

    def test_empty_and_blank_lines_counted(self):
        r = parse_stream([b"", b"   \n", b"\n"])
        self.assertEqual(r.empty, 3)

    def test_binary_garbage_never_crashes(self):
        r = parse_stream([bytes(range(256)), b"\xff\xfe\x00\x01binary"])
        self.assertEqual(r.total_lines, 2)
        self.assertEqual(r.parsed + r.malformed + r.empty, 2)

    def test_nul_bytes_stripped(self):
        r = parse_stream([b"2026-12-18T12:00:00Z INFO a\x00b"])
        self.assertEqual(r.parsed, 1)

    def test_huge_line_truncated_and_counted(self):
        r = parse_stream([b"2026-12-18T12:00:00Z INFO " + b"x" * (MAX_LINE * 3)])
        self.assertEqual(r.truncated, 1)
        self.assertEqual(r.parsed, 1)

    def test_mixed_encodings_survive(self):
        lines = ["2026-12-18T12:00:00Z INFO 频率".encode("utf-8"),
                 "2026-12-18T12:00:01Z INFO café".encode("latin-1")]
        r = parse_stream(lines)
        self.assertEqual(r.parsed, 2)

    def test_no_timestamp_classified_not_dropped(self):
        r = parse_stream([b"just some text", b"2026-12-18T12:00:00Z INFO ok"])
        self.assertEqual(r.malformed_reasons, {"no_timestamp": 1})
        self.assertEqual(r.parsed, 1)

    def test_crlf_and_cr(self):
        r = parse_stream([b"2026-12-18T12:00:00Z INFO a\r\n",
                          b"2026-12-18T12:00:01Z INFO b\r"])
        self.assertEqual(r.parsed, 2)

    def test_fuzz_random_bytes_never_crash_and_accounting_holds(self):
        rng = random.Random(20261219)
        lines = [bytes(rng.randrange(256) for _ in range(rng.randrange(0, 200)))
                 for _ in range(500)]
        r = parse_stream(lines)
        self.assertEqual(r.parsed + r.malformed + r.empty, r.total_lines)


class TestStreamSemantics(unittest.TestCase):
    def test_duplicates_detected(self):
        line = b"2026-12-18T12:00:00Z INFO same"
        r = parse_stream([line, line, line])
        self.assertEqual(r.duplicates, 2)

    def test_out_of_order_counted_and_output_sorted(self):
        r = parse_stream([b"2026-12-18T12:00:02Z INFO c",
                          b"2026-12-18T12:00:01Z INFO b",
                          b"2026-12-18T12:00:03Z INFO d"])
        self.assertEqual(r.out_of_order, 1)
        self.assertEqual([e.message for e in r.events], ["b", "c", "d"])

    def test_levels_normalised(self):
        r = parse_stream([b"2026-12-18T12:00:00Z WARNING a",
                          b"2026-12-18T12:00:01Z [ERROR] b",
                          b"2026-12-18T12:00:02Z plain"])
        self.assertEqual(r.levels, {"WARN": 1, "ERROR": 1, "UNKNOWN": 1})

    def test_key_value_fields_extracted(self):
        ev, _ = parse_line("2026-12-18T12:00:00Z INFO turID=01 P=3135 rate=100", 1)
        self.assertEqual(ev.fields, {"turID": "01", "P": "3135", "rate": "100"})

    def test_first_last_span(self):
        r = parse_stream([b"2026-12-18T12:00:10Z INFO b",
                          b"2026-12-18T12:00:00Z INFO a"])
        self.assertLess(r.first_ts, r.last_ts)


if __name__ == "__main__":
    unittest.main()
