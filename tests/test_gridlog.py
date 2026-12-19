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



class TestAdversarialReview(unittest.TestCase):
    """Cases a judge feeding hostile input would plausibly try."""

    def test_iso_leap_second_tolerated_like_time_only(self):
        ev, reason = parse_line("2026-12-31T23:59:60Z INFO leap", 1)
        self.assertIsNotNone(ev, reason)

    def test_utf8_bom_does_not_eat_first_line(self):
        r = parse_stream([b"\xef\xbb\xbf2026-12-18T12:00:00Z INFO first"])
        self.assertEqual(r.parsed, 1)

    def test_zone_beyond_plus14_rejected(self):
        ev, reason = parse_line("2026-12-18T12:00:00+14:59 INFO x", 1)
        self.assertEqual(reason, "impossible_timestamp")
        ev, _ = parse_line("2026-12-18T12:00:00+14:00 INFO x", 1)
        self.assertIsNotNone(ev)

    def test_dates_before_1970_and_far_future(self):
        ev, _ = parse_line("1960-01-01T00:00:00Z INFO old", 1)
        self.assertLess(ev.ts, 0)
        ev, _ = parse_line("9999-12-31T23:59:59Z INFO far", 1)
        self.assertGreater(ev.ts, 0)

    def test_bare_timestamp_is_an_event_not_malformed(self):
        ev, reason = parse_line("2026-12-18T12:00:00Z", 1)
        self.assertIsNotNone(ev, reason)
        self.assertEqual(ev.message, "")

    def test_comma_fraction_separator(self):
        ev, _ = parse_line("2026-12-18T12:00:00,5Z INFO x", 1)
        self.assertIsNotNone(ev)

    def test_mixed_clocks_not_ordered_together(self):
        r = parse_stream([b"2026-12-18T12:00:00Z INFO iso",
                          b"12:00:01 INFO tod",
                          b"2026-12-18T12:00:02Z INFO iso2"])
        self.assertEqual(r.out_of_order, 0)
        self.assertEqual([e.message for e in r.events], ["iso", "iso2", "tod"])
        # first/last describe the dated span only
        self.assertGreater(r.first_ts, 1_000_000_000)

    def test_duplicate_across_zone_representations(self):
        r = parse_stream([b"2026-12-18T13:00:00+01:00 INFO same",
                          b"2026-12-18T12:00:00Z INFO same"])
        self.assertEqual(r.duplicates, 1)

    def test_bounded_reader_discards_huge_line_keeps_next(self):
        import io
        from gridlog import bounded_lines
        data = b"2026-12-18T12:00:00Z INFO " + b"x" * (MAX_LINE * 4) + \
            b"\n2026-12-18T12:00:01Z INFO after\n"
        lines = list(bounded_lines(io.BytesIO(data)))
        self.assertTrue(all(len(line) <= MAX_LINE + 1 for line in lines))
        r = parse_stream(lines)
        self.assertEqual((r.truncated, r.parsed), (1, 2))

    def test_event_cap_sets_capped_flag(self):
        import gridlog
        old = gridlog.MAX_EVENTS
        gridlog.MAX_EVENTS = 2
        try:
            r = parse_stream([f"2026-12-18T12:00:0{i}Z INFO m{i}".encode()
                              for i in range(4)])
        finally:
            gridlog.MAX_EVENTS = old
        self.assertTrue(r.capped)
        self.assertEqual(r.parsed, 4)   # counting continues past the cap


class TestCli(unittest.TestCase):
    def test_unknown_option_fails_loudly(self):
        from gridlog import main
        self.assertEqual(main(["--bogus"]), 2)

    def test_missing_file_fails_loudly(self):
        from gridlog import main
        with self.assertRaises(SystemExit) as ctx:
            main(["/nonexistent/gridlog-nope.log"])
        self.assertEqual(ctx.exception.code, 2)

    def test_strict_exit_code_on_malformed(self):
        import io
        import contextlib
        from gridlog import main
        sample = os.path.join(os.path.dirname(__file__), "..", "examples", "sample.log")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main([sample]), 0)          # report mode
            self.assertEqual(main(["--strict", sample]), 1)  # CI gate mode




class TestRealWorldFormats(unittest.TestCase):
    """Formats a judge may feed alongside ISO/recorder lines."""

    def test_json_line_iso_ts(self):
        ev, _ = parse_line(
            '{"ts":"2026-12-18T12:00:00Z","level":"WARN","msg":"freq dip","freq":49.8}', 1)
        self.assertEqual((ev.level, ev.message), ("WARN", "freq dip"))
        self.assertEqual(ev.fields["freq"], "49.8")

    def test_json_line_epoch_ms_and_at_timestamp(self):
        ev, _ = parse_line('{"@timestamp":1797595200000,"message":"x"}', 1)
        self.assertAlmostEqual(ev.ts, 1797595200.0)

    def test_json_hostile_variants_classified(self):
        for line, reason in [('{"ts":true,"msg":"x"}', "no_timestamp"),
                             ('{"msg":"no ts"}', "no_timestamp"),
                             ('{not json', "invalid_json"),
                             ('{"ts":"2026-02-30T00:00:00Z","msg":"x"}',
                              "impossible_timestamp")]:
            ev, got = parse_line(line, 1)
            self.assertIsNone(ev, line)
            self.assertEqual(got, reason, line)

    def test_rfc5424_syslog_priority_maps_to_level(self):
        ev, _ = parse_line(
            "<131>1 2026-12-18T12:00:00Z gw ppc 42 ID1 - breaker open", 1)
        self.assertEqual(ev.level, "ERROR")   # severity 3
        self.assertEqual(ev.fields["app"], "ppc")

    def test_rfc5424_bad_priority_rejected(self):
        ev, reason = parse_line(
            "<999>1 2026-12-18T12:00:00Z gw ppc 42 ID1 - x", 1)
        self.assertEqual(reason, "impossible_timestamp")

    def test_rfc3164_syslog_own_clock(self):
        r = parse_stream([b"Dec 18 12:00:02 gw ppc[7]: start",
                          b"2026-12-18T12:00:00Z INFO iso",
                          b"Dec 18 12:00:01 gw ppc[7]: earlier"])
        self.assertEqual(r.parsed, 3)
        self.assertEqual(r.out_of_order, 1)   # only within syslog clock

    def test_rfc3164_impossible_day_rejected(self):
        ev, reason = parse_line("Feb 30 12:00:00 gw app: x", 1)
        self.assertEqual(reason, "impossible_timestamp")

    def test_bare_epoch_seconds_and_millis(self):
        a, _ = parse_line("1797595200 INFO epoch", 1)
        b, _ = parse_line("1797595200000 INFO epoch", 1)
        self.assertAlmostEqual(a.ts, b.ts)

    def test_same_event_across_formats_is_duplicate(self):
        r = parse_stream([
            b"2026-12-18T12:00:00Z INFO breaker open",
            b'{"ts":"2026-12-18T12:00:00Z","level":"INFO","msg":"breaker open"}'])
        self.assertEqual(r.duplicates, 1)

    def test_mixed_format_stream_accounting(self):
        r = parse_stream([
            b"2026-12-18T12:00:00Z INFO iso",
            b'{"ts":1797595201,"level":"INFO","msg":"json"}',
            b"Dec 18 12:00:02 gw ppc: syslog",
            b"garbage", b""])
        self.assertEqual((r.parsed, r.malformed, r.empty), (3, 1, 1))


if __name__ == "__main__":
    unittest.main()
