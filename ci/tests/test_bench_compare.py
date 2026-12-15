import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bench_compare import Entry, compare  # noqa: E402


def e(suite, p50, p99, commit, runner="r1", ts=0, case="c"):
    return Entry(suite, case, p50, p99, commit, runner, 1.0, ts)


class BenchCompareTest(unittest.TestCase):
    def test_within_limits_passes(self):
        _, failures = compare([e("b2_rtt", 100, 200, "base", ts=1), e("b2_rtt", 105, 220, "head", ts=2)],
                              "r1", "head", "base")
        self.assertEqual(failures, [])

    def test_latency_rise_past_limit_fails(self):
        _, failures = compare([e("b2_rtt", 100, 200, "base", ts=1), e("b2_rtt", 115, 200, "head", ts=2)],
                              "r1", "head", "base")
        self.assertEqual(failures, ["b2_rtt/c p50"])

    def test_throughput_fall_fails_and_rise_passes(self):
        _, fell = compare([e("b2_throughput", 1000, 1000, "base", ts=1), e("b2_throughput", 850, 850, "head", ts=2)],
                          "r1", "head", "base")
        _, rose = compare([e("b2_throughput", 1000, 1000, "base", ts=1), e("b2_throughput", 2000, 2000, "head", ts=2)],
                          "r1", "head", "base")
        self.assertEqual(fell, ["b2_throughput/c p50"])
        self.assertEqual(rose, [])

    def test_other_runner_is_never_the_base(self):
        lines, failures = compare([e("b2_rtt", 10, 10, "base", runner="r2", ts=1), e("b2_rtt", 100, 100, "head", ts=2)],
                                  "r1", "head", "base")
        self.assertEqual(failures, [])
        self.assertIn("no base", lines[0])

    def test_previous_entry_is_the_base_without_one_named(self):
        entries = [e("b3_connect", 10, 10, "old", ts=1), e("b3_connect", 20, 20, "prev", ts=2),
                   e("b3_connect", 21, 21, "head", ts=3)]
        _, failures = compare(entries, "r1", "head", None)
        self.assertEqual(failures, [])

    def test_sign_in_that_halves_is_a_weakened_hash(self):
        _, failures = compare([e("b5_sign_in", 300, 320, "base", ts=1), e("b5_sign_in", 100, 110, "head", ts=2)],
                              "r1", "head", "base")
        self.assertIn("b5_sign_in/c cost floor", failures)

    def test_unknown_suite_is_refused(self):
        with self.assertRaises(SystemExit):
            compare([e("b9_new", 1, 1, "base", ts=1), e("b9_new", 1, 1, "head", ts=2)], "r1", "head", "base")


if __name__ == "__main__":
    unittest.main()
