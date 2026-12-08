"""Unit tests for chamber_feeder multi-chamber bounded queues and backpressure."""

from __future__ import annotations

import unittest

from etch_chamber_fsm.chamber_feeder import (
    BackpressureState,
    BufferCeilingError,
    ChamberFeederService,
    ChamberSessionConfig,
    FeederErrorCode,
)


class TestChamberFeeder(unittest.TestCase):
    def test_push_and_drain_preserves_order_and_metrics(self) -> None:
        feeder = ChamberFeederService(global_buffer_bytes=4096)
        feeder.register_session(ChamberSessionConfig("CH-01", "s1", max_buffer_bytes=512))
        r1 = feeder.push_chunk("CH-01", b"alpha-", session_id="s1")
        r2 = feeder.push_chunk("CH-01", b"beta", eof=True, session_id="s1")
        self.assertEqual(r1.chunk_seq, 1)
        self.assertEqual(r2.chunk_seq, 2)
        self.assertEqual(r2.metrics.queued_bytes, 10)
        chunks = feeder.drain_chunks("CH-01")
        self.assertEqual(b"".join(c.payload for c in chunks), b"alpha-beta")
        self.assertTrue(chunks[-1].eof)
        after = feeder.get_metrics("CH-01")
        self.assertEqual(after.queued_bytes, 0)
        self.assertEqual(after.drained_bytes, 10)

    def test_per_chamber_buffer_ceiling_rejects_overflow(self) -> None:
        feeder = ChamberFeederService(global_buffer_bytes=4096)
        feeder.register_session(ChamberSessionConfig("CH-01", "s1", max_buffer_bytes=128))
        feeder.push_chunk("CH-01", b"A" * 100)
        with self.assertRaises(BufferCeilingError) as ctx:
            feeder.push_chunk("CH-01", b"B" * 40)
        self.assertEqual(ctx.exception.code, FeederErrorCode.BUFFER_CEILING)
        metrics = feeder.get_metrics("CH-01")
        self.assertEqual(metrics.state, BackpressureState.REJECTED)
        self.assertEqual(metrics.rejected_chunks, 1)
        self.assertEqual(metrics.queued_bytes, 100)

    def test_global_buffer_ceiling_isolates_multiple_chambers(self) -> None:
        feeder = ChamberFeederService(global_buffer_bytes=200)
        feeder.register_session(ChamberSessionConfig("CH-01", "s1", max_buffer_bytes=150))
        feeder.register_session(ChamberSessionConfig("CH-02", "s2", max_buffer_bytes=150))
        feeder.push_chunk("CH-01", b"X" * 120)
        with self.assertRaises(BufferCeilingError) as ctx:
            feeder.push_chunk("CH-02", b"Y" * 100)
        self.assertEqual(ctx.exception.code, FeederErrorCode.GLOBAL_CEILING)
        snap = feeder.global_snapshot()
        self.assertEqual(snap["global_queued_bytes"], 120)

    def test_watermark_hysteresis_throttle_and_recovery(self) -> None:
        feeder = ChamberFeederService(global_buffer_bytes=4096)
        feeder.register_session(
            ChamberSessionConfig(
                "CH-03",
                "s3",
                max_buffer_bytes=100,
                high_watermark_ratio=0.80,
                low_watermark_ratio=0.30,
            )
        )
        feeder.push_chunk("CH-03", b"a" * 80)
        m_high = feeder.get_metrics("CH-03")
        self.assertEqual(m_high.state, BackpressureState.THROTTLED)
        self.assertEqual(m_high.throttle_transitions, 1)
        # Drain down to 50 bytes (still above low watermark 30 -> remains throttled).
        feeder.drain_chunks("CH-03", max_bytes=30)
        self.assertEqual(feeder.get_metrics("CH-03").state, BackpressureState.THROTTLED)
        # Drain down to 20 bytes (below low watermark 30 -> returns to NORMAL).
        feeder.drain_chunks("CH-03", max_bytes=30)
        self.assertEqual(feeder.get_metrics("CH-03").state, BackpressureState.NORMAL)

    def test_partial_budget_drain_preserves_eof_on_tail(self) -> None:
        feeder = ChamberFeederService(global_buffer_bytes=2048)
        feeder.register_session(ChamberSessionConfig("CH-04", "s4", max_buffer_bytes=256))
        feeder.push_chunk("CH-04", b"0123456789", eof=True)
        part1 = feeder.drain_chunks("CH-04", max_bytes=4)
        self.assertEqual(part1[0].payload, b"0123")
        self.assertFalse(part1[0].eof)
        part2 = feeder.drain_chunks("CH-04", max_bytes=10)
        self.assertEqual(part2[0].payload, b"456789")
        self.assertTrue(part2[0].eof)

    def test_closed_session_and_discard_buffered_behavior(self) -> None:
        feeder = ChamberFeederService(global_buffer_bytes=2048)
        feeder.register_session(ChamberSessionConfig("CH-05", "s5", max_buffer_bytes=256))
        feeder.push_chunk("CH-05", b"hello", eof=True)
        with self.assertRaises(BufferCeilingError) as ctx:
            feeder.push_chunk("CH-05", b"extra")
        self.assertEqual(ctx.exception.code, FeederErrorCode.SESSION_CLOSED)
        dropped = feeder.discard_buffered("CH-05")
        self.assertEqual(dropped, 5)
        self.assertEqual(feeder.global_snapshot()["global_queued_bytes"], 0)


if __name__ == "__main__":
    unittest.main()
