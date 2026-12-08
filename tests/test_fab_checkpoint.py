"""Unit tests for fab_checkpoint SQLite WAL store, optimistic locks, and idempotent commits."""

from __future__ import annotations

import tempfile
import unittest

from etch_chamber_fsm.fab_checkpoint import (
    CheckpointError,
    CheckpointErrorCode,
    FabCheckpointStore,
)


class TestFabCheckpoint(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="etch_chk_test_")
        self.store = FabCheckpointStore(data_dir=self._tmpdir.name)

    def tearDown(self) -> None:
        self.store.close()
        self._tmpdir.cleanup()

    def test_wal_journal_mode_and_default_policy_initialized(self) -> None:
        self.assertEqual(self.store.journal_mode(), "wal")
        policy = self.store.get_active_policy()
        self.assertEqual(policy.policy_version, 1)
        self.assertEqual(policy.max_rf_watts, 1200.0)

    def test_optimistic_lock_revision_blocks_stale_session_commit(self) -> None:
        lock1 = self.store.acquire_chamber_lock("CH-01", "sess-A")
        self.assertEqual(lock1.lock_revision, 1)
        lock2 = self.store.acquire_chamber_lock("CH-01", "sess-B")
        self.assertEqual(lock2.lock_revision, 2)

        with self.assertRaises(CheckpointError) as ctx:
            self.store.commit_step("CH-01", "sess-A", 1, "purge", {"gas": "N2"}, "PURGED", "ALLOW_COMMIT", 1, lock1.lock_revision)
        self.assertEqual(ctx.exception.code, CheckpointErrorCode.STALE_REVISION)

        rec = self.store.commit_step("CH-01", "sess-B", 1, "purge", {"gas": "N2"}, "PURGED", "ALLOW_COMMIT", 1, lock2.lock_revision)
        self.assertEqual(rec.lock_revision, 2)
        self.assertEqual(self.store.get_chamber_lock("CH-01").phase, "PURGED")

    def test_idempotent_step_replay_succeeds_and_conflicting_payload_fails(self) -> None:
        lock = self.store.acquire_chamber_lock("CH-02", "sess-1")
        r1 = self.store.commit_step("CH-02", "sess-1", 1, "purge", {"gas": "N2", "gas_sccm": 150.0}, "PURGED", "ALLOW_COMMIT", 1, lock.lock_revision)
        self.assertFalse(r1.idempotent_replay)
        r2 = self.store.commit_step("CH-02", "sess-1", 1, "purge", {"gas_sccm": 150.0, "gas": "N2"}, "PURGED", "ALLOW_COMMIT", 1, lock.lock_revision)
        self.assertTrue(r2.idempotent_replay)
        self.assertEqual(r1.step_hash, r2.step_hash)

        with self.assertRaises(CheckpointError) as ctx:
            self.store.commit_step("CH-02", "sess-1", 1, "purge", {"gas": "N2", "gas_sccm": 999.0}, "PURGED", "ALLOW_COMMIT", 1, lock.lock_revision)
        self.assertEqual(ctx.exception.code, CheckpointErrorCode.IDEMPOTENCY_CONFLICT)

    def test_policy_activation_bumps_version_and_freezes_chambers(self) -> None:
        lock = self.store.acquire_chamber_lock("CH-03", "sess-3")
        new_policy, affected = self.store.activate_policy(
            overrides={"max_rf_watts": 900.0},
            freeze_chambers=["CH-03"],
            freeze_reason="rf_safety_tightened",
        )
        self.assertEqual(new_policy.policy_version, 2)
        self.assertEqual(new_policy.max_rf_watts, 900.0)
        self.assertEqual(affected, ["CH-03"])
        updated_lock = self.store.get_chamber_lock("CH-03")
        self.assertTrue(updated_lock.frozen)
        self.assertEqual(updated_lock.lock_revision, lock.lock_revision + 1)

        with self.assertRaises(CheckpointError) as ctx:
            self.store.verify_session_version("CH-03", "sess-3", 1, lock.lock_revision)
        self.assertEqual(ctx.exception.code, CheckpointErrorCode.CHAMBER_FROZEN)

    def test_freeze_and_rollback_marks_unwanted_steps_rolled_back(self) -> None:
        lock = self.store.acquire_chamber_lock("CH-04", "sess-4")
        self.store.commit_step("CH-04", "sess-4", 1, "purge", {"gas": "N2"}, "PURGED", "ALLOW_COMMIT", 1, lock.lock_revision)
        self.store.commit_step("CH-04", "sess-4", 2, "stabilize", {"pressure_mtorr": 25.0}, "STABILIZED", "ALLOW_COMMIT", 1, lock.lock_revision)
        receipt = self.store.freeze_and_rollback("CH-04", "sess-4", "vacuum_fault", rollback_from_seq=2)
        self.assertTrue(receipt.frozen)
        self.assertEqual(receipt.rolled_back_steps, 1)
        active_steps = self.store.list_committed_steps("CH-04", include_rolled_back=False)
        all_steps = self.store.list_committed_steps("CH-04", include_rolled_back=True)
        self.assertEqual(len(active_steps), 1)
        self.assertEqual(len(all_steps), 2)

    def test_persistence_survives_store_reopen(self) -> None:
        lock = self.store.acquire_chamber_lock("CH-05", "sess-5")
        self.store.commit_step("CH-05", "sess-5", 1, "purge", {"gas": "N2"}, "PURGED", "ALLOW_COMMIT", 1, lock.lock_revision)
        self.store.record_telemetry("CH-05", "sess-5", "telemetry_line", {"temp": "60.2"}, 1)
        self.store.record_quarantine("CH-05", "sess-5", 2, "PRIV_OVERRIDE_BLOCKED", "rf too high", 1, lock.lock_revision, "<<STEP>>")
        self.store.close()

        reopened = FabCheckpointStore(data_dir=self._tmpdir.name)
        try:
            self.assertEqual(len(reopened.list_committed_steps("CH-05")), 1)
            self.assertEqual(len(reopened.list_telemetry("CH-05")), 1)
            self.assertEqual(len(reopened.list_quarantines("CH-05")), 1)
            self.assertEqual(reopened.get_chamber_lock("CH-05").phase, "PURGED")
        finally:
            reopened.close()
        # Re-open self.store so tearDown closes cleanly.
        self.store = FabCheckpointStore(data_dir=self._tmpdir.name)


if __name__ == "__main__":
    unittest.main()
