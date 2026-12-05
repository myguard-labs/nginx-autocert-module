import importlib.util
import pathlib
import unittest

path = pathlib.Path(__file__).parents[1] / "e2e" / "backoff-oracle.py"
spec = importlib.util.spec_from_file_location("backoff_oracle", path)
assert spec is not None and spec.loader is not None
oracle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(oracle)


def trace(times, kinds=None):
    kinds = kinds or [
        "starting ACME order for",
        "ACME order failed for",
        "starting ACME order for",
        "ACME order failed for",
        "starting ACME order for",
        "ACME order failed for",
        "starting ACME order for",
    ]
    return [
        f'2026/12/05 03:{t} [notice] 1#1: autocert: {kind} "bad.example.com"\n'
        for t, kind in zip(times, kinds, strict=True)
    ]


class BackoffOracleTest(unittest.TestCase):
    def test_actual_prefix_with_simulated_third_hold(self):
        rows = trace(["49:55", "50:14", "50:19", "50:35", "50:45", "50:46", "51:06"])
        rows.insert(
            1,
            "2026/12/05 03:50:00 [notice] 1#1: autocert: "
            'starting ACME order for "other.example.com"\n',
        )
        self.assertEqual(oracle.check(rows, "bad.example.com"), [5, 10, 20])

    def test_boundary_holds(self):
        self.assertEqual(
            oracle.check(
                trace(["00:00", "00:01", "00:05", "00:06", "00:15", "00:16", "00:35"]),
                "bad.example.com",
            ),
            [4, 9, 19],
        )
        self.assertEqual(
            oracle.check(
                trace(["00:00", "00:01", "00:10", "00:11", "00:25", "00:26", "00:50"]),
                "bad.example.com",
            ),
            [9, 14, 24],
        )

    def test_jittered_holds(self):
        rows = trace(["00:00", "00:01", "00:10", "00:11", "00:21", "00:22", "00:42"])
        self.assertEqual(oracle.check(rows, "bad.example.com"), [9, 10, 20])

    def test_jittered_flat_cadence_is_rejected(self):
        rows = trace(["00:00", "00:01", "00:05", "00:06", "00:15", "00:16", "00:23"])
        with self.assertRaisesRegex(ValueError, "backoff holds"):
            oracle.check(rows, "bad.example.com")

    def test_third_hold_outside_bounds(self):
        for end in ("00:34", "00:41"):
            rows = trace(["00:00", "00:01", "00:05", "00:06", "00:15", "00:16", end])
            with (
                self.subTest(end=end),
                self.assertRaisesRegex(ValueError, "backoff holds"),
            ):
                oracle.check(rows, "bad.example.com")

    def test_flat_start_gaps_do_not_prove_backoff(self):
        # Start gaps grow by 4s even though each failure-to-start hold is 5s.
        rows = trace(["00:00", "00:10", "00:15", "00:29", "00:34", "00:35", "00:40"])
        with self.assertRaisesRegex(ValueError, "backoff holds"):
            oracle.check(rows, "bad.example.com")

    def test_missing_unordered_and_malformed(self):
        rows = trace(["00:00", "00:01", "00:06", "00:07", "00:17", "00:18", "00:38"])
        for bad in (
            rows[:-1],
            [rows[1], rows[0], *rows[2:]],
            [rows[0].replace("00:00", "99:00"), *rows[1:]],
            [rows[0].replace("2026/", "broken/"), *rows[1:]],
            [rows[0], rows[1], rows[2], rows[4], rows[3], *rows[5:]],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                oracle.check(bad, "bad.example.com")

    def test_outside_boundaries_and_noop(self):
        for times in (
            ["00:00", "00:01", "00:04", "00:05", "00:15", "00:16", "00:36"],
            ["00:00", "00:01", "00:06", "00:07", "00:22", "00:23", "00:43"],
            ["00:00", "00:01", "00:01", "00:02", "00:02", "00:03", "00:03"],
            ["00:00", "00:01", "00:06", "00:07", "00:15", "00:16", "00:36"],
        ):
            with self.subTest(times=times), self.assertRaises(ValueError):
                oracle.check(trace(times), "bad.example.com")


if __name__ == "__main__":
    unittest.main()
