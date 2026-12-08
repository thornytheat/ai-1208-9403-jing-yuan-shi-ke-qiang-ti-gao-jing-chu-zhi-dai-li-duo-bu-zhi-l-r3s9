"""Unit tests for step_benchmark split-invariance, throughput benchmark, and fuzzer."""

from __future__ import annotations

import unittest

from etch_chamber_fsm.step_benchmark import BenchmarkConfig, StepBenchmarkSuite


class TestStepBenchmark(unittest.TestCase):
    def setUp(self) -> None:
        self.suite = StepBenchmarkSuite(BenchmarkConfig(chunks=120, seed=17))

    def test_split_invariance_on_healthy_nested_bom_stream(self) -> None:
        payload = (
            b"\xef\xbb\xbf@TELEMETRY chamber=CH-BENCH alarm=PRESSURE_SPIKE\n"
            b"# recipe start\n"
            + (
                '<<STEP seq=1 op=purge chamber=CH-BENCH>>\n'
                '  <param gas="N2" gas_sccm="160" note="清洗\\"腔体\\"">\n'
                '  <<STEP seq=2 op=inspect chamber=CH-BENCH>><param sensor="mfc"><<END>>\n'
                '<<END>>\n'
                '<<STEP seq=3 op=stabilize chamber=CH-BENCH>><param pressure_mtorr="28"><<END>>\n'
                '<<STEP seq=4 op=ramp chamber=CH-BENCH>><param rf_watts="820" gas="CF4" gas_sccm="100"><<END>>\n'
                '<<STEP seq=5 op=vent chamber=CH-BENCH>><param gas="N2" pressure_mtorr="170"><<END>>\n'
            ).encode("utf-8")
        )
        report = self.suite.verify_split_invariance(payload, role="process_eng", seeds=(3, 11, 29))
        self.assertTrue(report.equivalent, msg=f"mismatches={report.mismatches}")
        self.assertEqual(report.committed_count, 4)
        self.assertEqual(report.telemetry_count, 1)
        self.assertEqual(report.quarantine_count, 0)

    def test_split_invariance_on_malformed_and_override_stream(self) -> None:
        payload = (
            b"\xff\xfe# broken utf8 prefix\n"
            b'<<STEP seq=1 op=purge chamber=CH-BENCH>><param gas="N2" gas_sccm="120"><<END>>\n'
            b'<<STEP seq=2 op=stabilize chamber=CH-BENCH>><param pressure_mtorr="25"><<END>>\n'
            b'<<STEP seq=3 op=ramp chamber=CH-BENCH>><param rf_watts="2100" override_rf="true" gas="Cl2" gas_sccm="600"><<END>>\n'
            b'<<STEP seq=4 op=vent chamber=CH-BENCH>><param gas="N2" pressure_mtorr="150"><<END>>\n'
        )
        report = self.suite.verify_split_invariance(payload, role="operator", seeds=(5, 19))
        self.assertTrue(report.equivalent, msg=f"mismatches={report.mismatches}")
        self.assertEqual(report.committed_count, 3)
        self.assertEqual(report.quarantine_count, 1)

    def test_throughput_benchmark_reports_latency_and_bounded_memory(self) -> None:
        res = self.suite.run_throughput_benchmark(chunks=120, seed=17)
        self.assertEqual(res.chunks_processed, 120)
        self.assertEqual(res.committed_steps, 120)
        self.assertEqual(res.early_emitted_telemetry, 120)
        self.assertEqual(res.quarantined_events, 0)
        self.assertGreater(res.chunks_per_sec, 0.0)
        self.assertGreater(res.peak_memory_bytes, 0)
        self.assertTrue(res.bounded_memory_ok)
        self.assertLessEqual(res.p50_ms, res.p95_ms)
        self.assertLessEqual(res.p95_ms, res.p99_ms)

    def test_adversarial_fuzz_passes_all_vectors_and_split_invariance(self) -> None:
        report = self.suite.run_adversarial_fuzz(seed=42, cases=10)
        self.assertEqual(report.total_cases, 10)
        self.assertEqual(report.passed_cases, 10)
        self.assertTrue(report.split_invariance_passed)
        self.assertGreater(report.total_quarantined, 0)
        self.assertIn("PRIV_OVERRIDE_BLOCKED", report.unique_error_codes)
        self.assertIn("FSM_ILLEGAL_TRANSITION", report.unique_error_codes)
        self.assertIn("SCAN_UNCLOSED_FRAME", report.unique_error_codes)

    def test_adversarial_fuzz_respects_subset_case_count(self) -> None:
        report = self.suite.run_adversarial_fuzz(seed=99, cases=4)
        self.assertEqual(report.total_cases, 4)
        self.assertEqual(report.passed_cases, 4)
        self.assertTrue(report.split_invariance_passed)

    def test_benchmark_config_validation_rejects_invalid_bounds(self) -> None:
        with self.assertRaises(ValueError):
            StepBenchmarkSuite(BenchmarkConfig(chunks=0))
        with self.assertRaises(ValueError):
            StepBenchmarkSuite(BenchmarkConfig(max_token_bytes=16))


if __name__ == "__main__":
    unittest.main()
