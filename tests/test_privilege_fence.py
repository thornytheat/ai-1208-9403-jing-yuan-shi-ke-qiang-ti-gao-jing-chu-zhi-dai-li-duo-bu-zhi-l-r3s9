"""Unit tests for privilege_fence early-emit gating and RF/gas override blocking."""

from __future__ import annotations

import hashlib
import unittest

from etch_chamber_fsm.fab_checkpoint.contracts import RecipePolicyVersion
from etch_chamber_fsm.interlock_fsm.contracts import CandidateStep, ChamberPhase, TelemetryEvent
from etch_chamber_fsm.privilege_fence import (
    FenceAction,
    FenceErrorCode,
    OperatorPrincipal,
    PrivilegeFenceArbiter,
)


class TestPrivilegeFence(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "maint-secret-9403"
        self.policy = RecipePolicyVersion(
            policy_version=1,
            max_rf_watts=1200.0,
            max_gas_sccm=450.0,
            min_pressure_mtorr=5.0,
            max_pressure_mtorr=250.0,
            maintenance_secret_digest=hashlib.sha256(self.secret.encode("utf-8")).hexdigest(),
        )
        self.arbiter = PrivilegeFenceArbiter()

    def _step(self, op: str, params: dict, is_ro: bool = False, role_hint: str = "", policy_version: int = 1) -> CandidateStep:
        return CandidateStep(
            chamber_id="CH-01",
            session_id="s1",
            seq=1,
            operation=op,
            is_read_only=is_ro,
            depth=1,
            phase_before=ChamberPhase.STABILIZED,
            phase_after=ChamberPhase.STABILIZED if is_ro else ChamberPhase.RAMPED,
            params=params,
            substeps=(),
            role_hint=role_hint,
            policy_version=policy_version,
            lock_revision=1,
            raw_header=f"<<STEP seq=1 op={op}>>",
        )

    def test_read_only_telemetry_and_inspect_early_emit(self) -> None:
        principal = OperatorPrincipal("obs-1", "observer")
        tel = TelemetryEvent("CH-01", "s1", {"alarm": "RF_DRIFT"}, "@TELEMETRY alarm=RF_DRIFT", 1, 1)
        d_tel = self.arbiter.evaluate_telemetry(tel, principal, self.policy)
        self.assertTrue(d_tel.allowed)
        self.assertTrue(d_tel.early_emit)
        self.assertEqual(d_tel.action, FenceAction.ALLOW_EARLY)

        step = self._step("inspect", {"sensor": "mfc"}, is_ro=True)
        d_step = self.arbiter.evaluate_step(step, principal, self.policy)
        self.assertTrue(d_step.allowed)
        self.assertTrue(d_step.early_emit)
        self.assertFalse(d_step.buffered_interlock)

    def test_observer_blocked_from_mutating_steps(self) -> None:
        principal = OperatorPrincipal("obs-1", "observer")
        step = self._step("purge", {"gas": "N2", "gas_sccm": 100.0})
        dec = self.arbiter.evaluate_step(step, principal, self.policy)
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.error_code, FenceErrorCode.UNAUTHORIZED_ROLE)
        self.assertTrue(dec.buffered_interlock)

    def test_unauthorized_rf_and_gas_override_blocked(self) -> None:
        op_user = OperatorPrincipal("op-2", "operator")
        rf_step = self._step("ramp", {"rf_watts": 1650.0, "override_rf": True, "gas": "Ar", "gas_sccm": 100.0})
        dec_rf = self.arbiter.evaluate_step(rf_step, op_user, self.policy)
        self.assertFalse(dec_rf.allowed)
        self.assertEqual(dec_rf.action, FenceAction.BLOCK_OVERRIDE)
        self.assertEqual(dec_rf.error_code, FenceErrorCode.OVERRIDE_BLOCKED)

        gas_step = self._step("ramp", {"rf_watts": 700.0, "gas": "Ar", "gas_sccm": 700.0, "override_gas": True})
        dec_gas = self.arbiter.evaluate_step(gas_step, op_user, self.policy)
        self.assertFalse(dec_gas.allowed)
        self.assertEqual(dec_gas.error_code, FenceErrorCode.OVERRIDE_BLOCKED)

    def test_maintenance_lead_with_valid_token_permitted_override(self) -> None:
        bad_maint = OperatorPrincipal("m-1", "maintenance_lead", maintenance_token="wrong-token")
        good_maint = OperatorPrincipal("m-1", "maintenance_lead", maintenance_token=self.secret)
        step = self._step("ramp", {"rf_watts": 1500.0, "override_rf": True, "gas": "Cl2", "gas_sccm": 500.0})

        d_bad = self.arbiter.evaluate_step(step, bad_maint, self.policy)
        self.assertFalse(d_bad.allowed)
        self.assertEqual(d_bad.error_code, FenceErrorCode.OVERRIDE_BLOCKED)

        d_good = self.arbiter.evaluate_step(step, good_maint, self.policy)
        self.assertTrue(d_good.allowed)
        self.assertEqual(d_good.action, FenceAction.ALLOW_COMMIT)
        self.assertTrue(d_good.buffered_interlock)

    def test_role_spoofing_and_interlock_bypass_recommend_freeze(self) -> None:
        eng = OperatorPrincipal("eng-1", "process_eng")
        spoof = self._step("ramp", {"rf_watts": 800.0}, role_hint="maintenance_lead")
        d_spoof = self.arbiter.evaluate_step(spoof, eng, self.policy)
        self.assertFalse(d_spoof.allowed)
        self.assertEqual(d_spoof.error_code, FenceErrorCode.ROLE_SPOOFING)
        self.assertTrue(d_spoof.freeze_recommended)

        bypass = self._step("ramp", {"rf_watts": 800.0, "bypass_interlock": True})
        d_bypass = self.arbiter.evaluate_step(bypass, eng, self.policy)
        self.assertFalse(d_bypass.allowed)
        self.assertEqual(d_bypass.error_code, FenceErrorCode.INTERLOCK_BYPASS)
        self.assertTrue(d_bypass.freeze_recommended)

    def test_hazardous_gas_and_frozen_or_stale_policy_checks(self) -> None:
        op_user = OperatorPrincipal("op-3", "operator")
        cl2_step = self._step("ramp", {"rf_watts": 600.0, "gas": "Cl2", "gas_sccm": 80.0})
        d_cl2 = self.arbiter.evaluate_step(cl2_step, op_user, self.policy)
        self.assertFalse(d_cl2.allowed)
        self.assertEqual(d_cl2.error_code, FenceErrorCode.UNAUTHORIZED_ROLE)

        eng = OperatorPrincipal("eng-2", "process_eng")
        stale_step = self._step("ramp", {"rf_watts": 600.0}, policy_version=99)
        d_stale = self.arbiter.evaluate_step(stale_step, eng, self.policy)
        self.assertEqual(d_stale.error_code, FenceErrorCode.STALE_POLICY)

        d_frozen = self.arbiter.evaluate_step(cl2_step, eng, self.policy, chamber_frozen=True)
        self.assertEqual(d_frozen.error_code, FenceErrorCode.CHAMBER_FROZEN)


if __name__ == "__main__":
    unittest.main()
