"""Unit tests for interlock_fsm step ordering, nesting depth, sequence continuity, and version checks."""

from __future__ import annotations

import unittest

from etch_chamber_fsm.fab_checkpoint.contracts import RecipePolicyVersion
from etch_chamber_fsm.interlock_fsm import (
    AbortSignal,
    CandidateStep,
    ChamberInterlockFsm,
    ChamberPhase,
    FsmErrorCode,
    FsmFault,
)
from etch_chamber_fsm.recipe_scanner import RecipeFrameScanner


class TestInterlockFsm(unittest.TestCase):
    def _run_text(self, fsm: ChamberInterlockFsm, text: str, eof: bool = True, auto_confirm: bool = True):
        tokens = RecipeFrameScanner().feed_text(text, eof=eof)
        events = []
        for tok in tokens:
            step_events = fsm.consume_token(tok)
            for ev in step_events:
                events.append(ev)
                if auto_confirm and isinstance(ev, CandidateStep):
                    fsm.confirm_step(ev)
        if eof:
            events.extend(fsm.finalize_eof())
        return events

    def test_valid_full_interlock_cycle_purge_stabilize_ramp_vent(self) -> None:
        policy = RecipePolicyVersion(policy_version=1)
        fsm = ChamberInterlockFsm("CH-01", "s1", policy, lock_revision=1)
        stream = (
            '<<STEP seq=1 op=purge chamber=CH-01>><param gas="N2" gas_sccm="150"><<END>>'
            '<<STEP seq=2 op=stabilize chamber=CH-01>><param pressure_mtorr="25"><<END>>'
            '<<STEP seq=3 op=ramp chamber=CH-01>><param rf_watts="800" gas="CF4"><<END>>'
            '<<STEP seq=4 op=vent chamber=CH-01>><param gas="N2" pressure_mtorr="180"><<END>>'
        )
        events = self._run_text(fsm, stream)
        steps = [e for e in events if isinstance(e, CandidateStep)]
        self.assertEqual([s.operation for s in steps], ["purge", "stabilize", "ramp", "vent"])
        self.assertEqual(fsm.phase, ChamberPhase.VENTED)
        self.assertEqual(fsm.expected_seq, 5)

    def test_illegal_transition_ramp_before_purge_emits_fault_and_recovers(self) -> None:
        policy = RecipePolicyVersion(policy_version=1)
        fsm = ChamberInterlockFsm("CH-01", "s1", policy, lock_revision=1)
        stream = (
            '<<STEP seq=1 op=ramp chamber=CH-01>><param rf_watts="600"><<END>>'
            '<<STEP seq=1 op=purge chamber=CH-01>><param gas="N2"><<END>>'
        )
        events = self._run_text(fsm, stream)
        self.assertIsInstance(events[0], FsmFault)
        self.assertEqual(events[0].code, FsmErrorCode.ILLEGAL_TRANSITION)
        self.assertIsInstance(events[1], CandidateStep)
        self.assertEqual(events[1].operation, "purge")
        self.assertEqual(fsm.phase, ChamberPhase.PURGED)

    def test_sequence_discontinuity_rejected(self) -> None:
        policy = RecipePolicyVersion(policy_version=1)
        fsm = ChamberInterlockFsm("CH-01", "s1", policy, lock_revision=1)
        stream = (
            '<<STEP seq=1 op=purge>><param gas="N2"><<END>>'
            '<<STEP seq=3 op=stabilize>><param pressure_mtorr="20"><<END>>'
        )
        events = self._run_text(fsm, stream)
        faults = [e for e in events if isinstance(e, FsmFault)]
        self.assertEqual(len(faults), 1)
        self.assertEqual(faults[0].code, FsmErrorCode.SEQ_DISCONTINUITY)

    def test_nested_read_only_step_allowed_but_depth_overflow_rejected(self) -> None:
        policy = RecipePolicyVersion(policy_version=1, max_nesting_depth=2)
        fsm = ChamberInterlockFsm("CH-01", "s1", policy, lock_revision=1)
        ok_stream = (
            '<<STEP seq=1 op=purge>>'
            '  <<STEP seq=2 op=inspect>><param sensor="mfc"><<END>>'
            '<<END>>'
        )
        ev_ok = self._run_text(fsm, ok_stream)
        self.assertEqual(len(ev_ok), 1)
        self.assertIsInstance(ev_ok[0], CandidateStep)
        self.assertEqual(len(ev_ok[0].substeps), 1)

        overflow_stream = (
            '<<STEP seq=3 op=stabilize>>'
            '  <<STEP seq=4 op=inspect>>'
            '    <<STEP seq=5 op=read_sensor>><<END>>'
            '  <<END>>'
            '<<END>>'
        )
        ev_over = self._run_text(fsm, overflow_stream)
        faults = [e for e in ev_over if isinstance(e, FsmFault)]
        self.assertTrue(any(f.code == FsmErrorCode.NESTING_OVERFLOW for f in faults))

    def test_invalid_nan_param_and_unclosed_eof_faults(self) -> None:
        policy = RecipePolicyVersion(policy_version=1)
        fsm = ChamberInterlockFsm("CH-01", "s1", policy, lock_revision=1)
        ev1 = self._run_text(fsm, '<<STEP seq=1 op=purge>><param gas_sccm="nan"><<END>>', eof=False)
        self.assertEqual(ev1[0].code, FsmErrorCode.INVALID_PARAM)

        fsm2 = ChamberInterlockFsm("CH-02", "s2", policy, lock_revision=1)
        ev2 = self._run_text(fsm2, '<<STEP seq=1 op=purge>><param gas="N2">', eof=True)
        self.assertTrue(any(isinstance(e, FsmFault) and e.code == FsmErrorCode.UNCLOSED_STEP for e in ev2))

    def test_stale_policy_and_abort_signal_handling(self) -> None:
        policy = RecipePolicyVersion(policy_version=1)
        fsm = ChamberInterlockFsm("CH-01", "s1", policy, lock_revision=2)
        tokens = RecipeFrameScanner().feed_text('<<STEP seq=1 op=purge>><<END>>', eof=True)
        stale_events = fsm.consume_tokens(tokens, live_policy_version=2, live_lock_revision=2)
        self.assertEqual(len(stale_events), 1)
        self.assertEqual(stale_events[0].code, FsmErrorCode.STALE_REVISION)

        abort_events = self._run_text(fsm, '<<ABORT reason="vacuum_loss">>', eof=True)
        self.assertIsInstance(abort_events[0], AbortSignal)
        self.assertEqual(fsm.phase, ChamberPhase.ABORTED)


if __name__ == "__main__":
    unittest.main()
