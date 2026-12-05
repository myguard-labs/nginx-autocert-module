import importlib.util
import pathlib
import time
import unittest

path = pathlib.Path(__file__).parents[1] / "e2e" / "backoff-oracle.py"
spec = importlib.util.spec_from_file_location("backoff_oracle", path)
assert spec is not None and spec.loader is not None
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)

EPOCH = 1796439600  # 2026/12/05 03:00:00 UTC
NAME = "bad.example.com"


def row(seconds, level, message):
    stamp = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(EPOCH + seconds))
    return f"{stamp} [{level}] 1#1: autocert: {message}\n"


def trace(times, delays=(5, 10, 20)):
    rows = [row(times[0], "notice", f'starting ACME order for "{NAME}"')]
    for count, (failed, started, delay) in enumerate(
        zip(times[1::2], times[2::2], delays, strict=True), start=1
    ):
        rows.extend(
            [
                row(failed, "error", f'ACME order failed for "{NAME}"'),
                row(
                    failed,
                    "debug",
                    f"backoff for name index 1 fails:{count} "
                    f"until {EPOCH + failed + delay}",
                ),
                row(started, "notice", f'starting ACME order for "{NAME}"'),
            ]
        )
    return rows


class BackoffOracleTest(unittest.TestCase):
    def test_exact_deadlines_with_unrelated_lines(self):
        rows = trace([2995, 3014, 3019, 3035, 3045, 3046, 3066])
        rows.insert(1, row(3000, "debug", "unrelated log line"))
        rows.insert(
            4, row(3014, "notice", 'starting ACME order for "good.example.com"')
        )
        rows.insert(
            5, row(3016, "notice", 'certificate provisioned for "good.example.com"')
        )
        self.assertEqual(oracle.check(rows, NAME), [5, 10, 20])

    def test_late_scheduler_tick_does_not_disguise_policy_growth(self):
        rows = trace([0, 1, 11, 12, 22, 23, 43])
        self.assertEqual(oracle.check(rows, NAME), [10, 10, 20])

    def test_deadline_crosses_utc_midnight(self):
        midnight = 21 * 60 * 60  # The trace starts at 03:00 UTC.
        rows = trace([midnight + t for t in (-5, -1, 4, 5, 15, 16, 36)])
        self.assertEqual(oracle.check(rows, NAME), [5, 10, 20])

    def test_dispatch_may_be_late_on_every_step(self):
        rows = trace([0, 1, 15, 16, 36, 37, 64])
        self.assertEqual(oracle.check(rows, NAME), [14, 20, 27])

    def test_policy_must_grow_even_when_dispatch_looks_correct(self):
        times = [0, 1, 6, 7, 17, 18, 38]
        for delays in ((5, 5, 5), (0, 0, 0), (5, 10, 19), (5, 10, 21), (5, 15, 20)):
            with (
                self.subTest(delays=delays),
                self.assertRaisesRegex(ValueError, "policy"),
            ):
                oracle.check(trace(times, delays), NAME)

    def test_retry_cannot_start_even_one_second_early(self):
        for times in (
            [0, 1, 5, 7, 17, 18, 38],
            [0, 1, 6, 7, 16, 18, 38],
            [0, 1, 6, 7, 17, 18, 37],
            [0, 1, 1, 2, 2, 3, 3],  # no wait at all
            [
                0,
                10,
                15,
                29,
                34,
                35,
                40,
            ],  # rising start gaps, flat failure-to-start holds
        ):
            with (
                self.subTest(times=times),
                self.assertRaisesRegex(ValueError, "before its"),
            ):
                oracle.check(trace(times), NAME)

    def test_missing_duplicate_unordered_and_malformed_evidence(self):
        rows = trace([0, 1, 6, 7, 17, 18, 38])
        for bad, message in (
            (rows[:-1], "missing or unordered"),
            (rows[:2] + rows[3:], "missing or unordered"),
            (rows[:3] + rows[2:], "missing or unordered"),
            (rows[:1] + rows[2:3] + rows[1:2] + rows[3:], "missing or unordered"),
            (
                [rows[0].replace("03:00:00", "03:99:00"), *rows[1:]],
                "malformed timestamp",
            ),
            (
                [rows[0].replace("2026/", "broken/"), *rows[1:]],
                "malformed bad-name event",
            ),
            (
                [rows[0].replace("03:00:00", "03:00:02"), *rows[1:]],
                "unordered bad-name timestamps",
            ),
            (
                rows[:2] + [rows[2].replace("until", "next")] + rows[3:],
                "malformed backoff",
            ),
        ):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, message):
                oracle.check(bad, NAME)

    def test_backoff_record_must_belong_to_the_same_failed_order(self):
        rows = trace([0, 1, 6, 7, 17, 18, 38])
        for wrong_row, message in (
            (rows[5].replace("1#1:", "2#2:"), "different worker"),
            (rows[5].replace("index 1", "index 0"), "changed bad-name index"),
            (rows[5].replace("fails:2", "fails:1"), "failure count 1, want 2"),
        ):
            with (
                self.subTest(wrong_row=wrong_row),
                self.assertRaisesRegex(ValueError, message),
            ):
                oracle.check(rows[:5] + [wrong_row] + rows[6:], NAME)
        other_start = row(7, "notice", 'starting ACME order for "good.example.com"')
        with self.assertRaisesRegex(ValueError, "another order interrupted"):
            oracle.check(rows[:5] + [other_start] + rows[5:], NAME)


if __name__ == "__main__":
    unittest.main()
