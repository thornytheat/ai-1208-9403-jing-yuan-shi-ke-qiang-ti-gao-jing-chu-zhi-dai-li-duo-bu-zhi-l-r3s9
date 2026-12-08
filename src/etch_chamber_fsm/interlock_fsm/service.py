"""Stateful wafer dry-etch chamber interlock state machine."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import Any

from etch_chamber_fsm.fab_checkpoint.contracts import RecipePolicyVersion
from etch_chamber_fsm.recipe_scanner.contracts import ScanToken, TokenKind

from .contracts import (
    ALL_KNOWN_OPS,
    AbortSignal,
    CandidateStep,
    ChamberPhase,
    FsmErrorCode,
    FsmEvent,
    FsmFault,
    FsmSnapshot,
    READ_ONLY_OPS,
    TelemetryEvent,
)

_ALLOWED_TRANSITIONS: dict[str, tuple[frozenset[ChamberPhase], ChamberPhase]] = {
    "purge": (frozenset({ChamberPhase.IDLE, ChamberPhase.VENTED}), ChamberPhase.PURGED),
    "stabilize": (frozenset({ChamberPhase.PURGED, ChamberPhase.RAMPED}), ChamberPhase.STABILIZED),
    "ramp": (frozenset({ChamberPhase.STABILIZED}), ChamberPhase.RAMPED),
    "vent": (frozenset({ChamberPhase.PURGED, ChamberPhase.STABILIZED, ChamberPhase.RAMPED}), ChamberPhase.VENTED),
}

_NUMERIC_PARAMS = frozenset({"rf_watts", "gas_sccm", "pressure_mtorr", "duration_sec", "chuck_temp_c"})
_NON_NEGATIVE_PARAMS = frozenset({"rf_watts", "gas_sccm", "pressure_mtorr", "duration_sec"})
_BOOL_PARAMS = frozenset({"override_rf", "override_gas", "bypass_interlock"})


@dataclass
class _OpenFrame:
    seq: int
    operation: str
    is_read_only: bool
    depth: int
    phase_before: ChamberPhase
    phase_after: ChamberPhase
    role_hint: str
    raw_header: str
    params: dict[str, Any] = field(default_factory=dict)
    substeps: list[dict[str, Any]] = field(default_factory=list)


class ChamberInterlockFsm:
    """Enforces etch chamber step ordering, sequence continuity, nesting depth, and revision guards."""

    def __init__(
        self,
        chamber_id: str,
        session_id: str,
        policy: RecipePolicyVersion,
        lock_revision: int,
        initial_phase: ChamberPhase = ChamberPhase.IDLE,
    ) -> None:
        self.chamber_id = chamber_id
        self.session_id = session_id
        self.policy = policy
        self.lock_revision = lock_revision
        self._phase = initial_phase
        self._expected_seq = 1
        self._stack: list[_OpenFrame] = []
        self._completed_steps = 0
        self._fault_count = 0
        self._discarding_depth = 0

    @property
    def phase(self) -> ChamberPhase:
        return self._phase

    @property
    def expected_seq(self) -> int:
        return self._expected_seq

    @property
    def open_depth(self) -> int:
        return len(self._stack)

    def snapshot(self) -> FsmSnapshot:
        return FsmSnapshot(
            chamber_id=self.chamber_id,
            session_id=self.session_id,
            phase=self._phase,
            expected_seq=self._expected_seq,
            open_depth=len(self._stack),
            policy_version=self.policy.policy_version,
            lock_revision=self.lock_revision,
            completed_steps=self._completed_steps,
            fault_count=self._fault_count,
        )

    def rebind_version(self, policy: RecipePolicyVersion, lock_revision: int, phase: ChamberPhase | None = None) -> None:
        self.policy = policy
        self.lock_revision = lock_revision
        if phase is not None:
            self._phase = phase

    def confirm_step(self, step: CandidateStep) -> None:
        """Advance chamber phase after privilege_fence and fab_checkpoint accept the step."""
        if not step.is_read_only:
            self._phase = step.phase_after
        self._completed_steps += 1

    def reject_step(self, step: CandidateStep) -> None:
        """Keep chamber phase unchanged when downstream authorization blocks a candidate step."""
        _ = step

    def mark_aborted(self) -> None:
        self._phase = ChamberPhase.ABORTED
        self._stack.clear()
        self._discarding_depth = 0

    def resync_frame_stack(self) -> int:
        """Drop corrupted in-flight frames while preserving committed chamber phase."""
        dropped = len(self._stack)
        self._stack.clear()
        self._discarding_depth = 0
        return dropped

    def consume_token(
        self,
        token: ScanToken,
        live_policy_version: int | None = None,
        live_lock_revision: int | None = None,
    ) -> list[FsmEvent]:
        """Consume a single ScanToken with immediate revision guard for split-invariant streaming."""
        events: list[FsmEvent] = []
        if live_policy_version is not None and live_policy_version != self.policy.policy_version:
            events.append(
                self._make_fault(
                    FsmErrorCode.STALE_REVISION,
                    f"session bound to policy v{self.policy.policy_version} but active is v{live_policy_version}",
                    seq=None,
                    raw_excerpt="policy_version_mismatch",
                )
            )
            self.resync_frame_stack()
            return events
        if live_lock_revision is not None and live_lock_revision != self.lock_revision:
            events.append(
                self._make_fault(
                    FsmErrorCode.STALE_REVISION,
                    f"session bound to lock rev {self.lock_revision} but live rev is {live_lock_revision}",
                    seq=None,
                    raw_excerpt="lock_revision_mismatch",
                )
            )
            self.resync_frame_stack()
            return events
        self._consume_single(token, events)
        return events

    def finalize_eof(self) -> list[FsmEvent]:
        """Emit an unclosed-frame fault if EOF arrives while any step frame remains open."""
        events: list[FsmEvent] = []
        if self._stack or self._discarding_depth > 0:
            top_seq = self._stack[-1].seq if self._stack else None
            events.append(
                self._make_fault(
                    FsmErrorCode.UNCLOSED_STEP,
                    f"EOF reached with {len(self._stack)} unclosed <<STEP>> frame(s)",
                    seq=top_seq,
                    raw_excerpt=self._stack[-1].raw_header if self._stack else "<<STEP>>",
                )
            )
            self.resync_frame_stack()
        return events

    def consume_tokens(
        self,
        tokens: list[ScanToken],
        eof: bool = False,
        live_policy_version: int | None = None,
        live_lock_revision: int | None = None,
    ) -> list[FsmEvent]:
        events: list[FsmEvent] = []
        for token in tokens:
            step_events = self.consume_token(
                token,
                live_policy_version=live_policy_version,
                live_lock_revision=live_lock_revision,
            )
            events.extend(step_events)
            if any(isinstance(ev, FsmFault) and ev.code == FsmErrorCode.STALE_REVISION for ev in step_events):
                return events
        if eof:
            events.extend(self.finalize_eof())
        return events

    def _consume_single(self, token: ScanToken, events: list[FsmEvent]) -> None:
        if token.kind == TokenKind.COMMENT:
            return
        if token.kind == TokenKind.SCAN_ERROR:
            code = FsmErrorCode.UNCLOSED_STEP if token.error_code and token.error_code.value == "SCAN_UNCLOSED_FRAME" else FsmErrorCode.SCANNER_FAULT
            events.append(
                self._make_fault(
                    code,
                    token.text or "scanner error",
                    seq=self._stack[-1].seq if self._stack else None,
                    raw_excerpt=token.raw,
                )
            )
            return
        if token.kind == TokenKind.TELEMETRY_LINE:
            events.append(
                TelemetryEvent(
                    chamber_id=self.chamber_id,
                    session_id=self.session_id,
                    attrs=dict(token.attrs),
                    raw=token.raw,
                    policy_version=self.policy.policy_version,
                    lock_revision=self.lock_revision,
                )
            )
            return
        if token.kind == TokenKind.ABORT_FRAME:
            dropped = len(self._stack)
            self.mark_aborted()
            reason = token.attrs.get("reason", "operator_abort")
            events.append(
                AbortSignal(
                    chamber_id=self.chamber_id,
                    session_id=self.session_id,
                    reason=reason,
                    dropped_depth=dropped,
                    policy_version=self.policy.policy_version,
                    lock_revision=self.lock_revision,
                )
            )
            return
        if token.kind == TokenKind.STEP_OPEN:
            self._handle_step_open(token, events)
            return
        if token.kind == TokenKind.PARAM_TAG:
            self._handle_param_tag(token, events)
            return
        if token.kind == TokenKind.STEP_END:
            self._handle_step_end(token, events)

    def _handle_step_open(self, token: ScanToken, events: list[FsmEvent]) -> None:
        if self._discarding_depth > 0:
            self._discarding_depth += 1
            return

        if len(self._stack) + 1 > self.policy.max_nesting_depth:
            self._discarding_depth = 1
            events.append(
                self._make_fault(
                    FsmErrorCode.NESTING_OVERFLOW,
                    f"nesting depth exceeded limit {self.policy.max_nesting_depth}",
                    seq=self._parse_optional_int(token.attrs.get("seq")),
                    raw_excerpt=token.raw,
                )
            )
            return

        target_chamber = token.attrs.get("chamber")
        if target_chamber and target_chamber != self.chamber_id:
            self._discarding_depth = 1
            events.append(
                self._make_fault(
                    FsmErrorCode.CHAMBER_MISMATCH,
                    f"step targets chamber {target_chamber!r}, expected {self.chamber_id!r}",
                    seq=self._parse_optional_int(token.attrs.get("seq")),
                    raw_excerpt=token.raw,
                )
            )
            return

        seq_raw = token.attrs.get("seq")
        seq = self._parse_optional_int(seq_raw)
        if seq is None or seq < 1:
            self._discarding_depth = 1
            events.append(
                self._make_fault(
                    FsmErrorCode.SEQ_DISCONTINUITY,
                    f"invalid or missing positive seq attribute: {seq_raw!r}",
                    seq=seq,
                    raw_excerpt=token.raw,
                )
            )
            return

        if seq != self._expected_seq:
            self._discarding_depth = 1
            events.append(
                self._make_fault(
                    FsmErrorCode.SEQ_DISCONTINUITY,
                    f"sequence discontinuity: got seq={seq}, expected seq={self._expected_seq}",
                    seq=seq,
                    raw_excerpt=token.raw,
                )
            )
            return

        op = token.attrs.get("op", "").strip().lower()
        if op not in ALL_KNOWN_OPS:
            self._discarding_depth = 1
            events.append(
                self._make_fault(
                    FsmErrorCode.UNKNOWN_OP,
                    f"unknown chamber operation {op!r}",
                    seq=seq,
                    raw_excerpt=token.raw,
                )
            )
            return

        is_read_only = op in READ_ONLY_OPS
        if self._phase == ChamberPhase.ABORTED:
            self._discarding_depth = 1
            events.append(
                self._make_fault(
                    FsmErrorCode.ILLEGAL_TRANSITION,
                    f"chamber {self.chamber_id} is ABORTED; cannot accept op={op}",
                    seq=seq,
                    raw_excerpt=token.raw,
                )
            )
            return

        if self._stack and not is_read_only:
            self._discarding_depth = 1
            events.append(
                self._make_fault(
                    FsmErrorCode.ILLEGAL_TRANSITION,
                    f"nested mutating operation {op!r} is forbidden inside open frame",
                    seq=seq,
                    raw_excerpt=token.raw,
                )
            )
            return

        if is_read_only:
            phase_before = self._phase
            phase_after = self._phase
        else:
            allowed_from, target_phase = _ALLOWED_TRANSITIONS[op]
            if self._phase not in allowed_from:
                self._discarding_depth = 1
                events.append(
                    self._make_fault(
                        FsmErrorCode.ILLEGAL_TRANSITION,
                        f"operation {op!r} illegal from phase {self._phase.value}",
                        seq=seq,
                        raw_excerpt=token.raw,
                    )
                )
                return
            phase_before = self._phase
            phase_after = target_phase

        self._expected_seq += 1
        self._stack.append(
            _OpenFrame(
                seq=seq,
                operation=op,
                is_read_only=is_read_only,
                depth=len(self._stack) + 1,
                phase_before=phase_before,
                phase_after=phase_after,
                role_hint=token.attrs.get("role", ""),
                raw_header=token.raw,
            )
        )

    def _handle_param_tag(self, token: ScanToken, events: list[FsmEvent]) -> None:
        if self._discarding_depth > 0:
            return
        if not self._stack:
            events.append(
                self._make_fault(
                    FsmErrorCode.UNBALANCED_END,
                    "<param> tag appeared outside any open <<STEP>> frame",
                    seq=None,
                    raw_excerpt=token.raw,
                )
            )
            return
        frame = self._stack[-1]
        for key, raw_val in token.attrs.items():
            parsed, err = self._coerce_param(key, raw_val)
            if err is not None:
                events.append(
                    self._make_fault(
                        FsmErrorCode.INVALID_PARAM,
                        err,
                        seq=frame.seq,
                        raw_excerpt=token.raw,
                    )
                )
                self._stack.pop()
                self._discarding_depth = 1
                return
            frame.params[key] = parsed

    def _handle_step_end(self, token: ScanToken, events: list[FsmEvent]) -> None:
        if self._discarding_depth > 0:
            self._discarding_depth -= 1
            return
        if not self._stack:
            events.append(
                self._make_fault(
                    FsmErrorCode.UNBALANCED_END,
                    "received <<END>> without matching open <<STEP>>",
                    seq=self._parse_optional_int(token.attrs.get("seq")),
                    raw_excerpt=token.raw,
                )
            )
            return

        frame = self._stack.pop()
        end_seq_raw = token.attrs.get("seq")
        if end_seq_raw is not None:
            end_seq = self._parse_optional_int(end_seq_raw)
            if end_seq != frame.seq:
                events.append(
                    self._make_fault(
                        FsmErrorCode.UNBALANCED_END,
                        f"<<END seq={end_seq_raw}>> does not match open step seq={frame.seq}",
                        seq=frame.seq,
                        raw_excerpt=token.raw,
                    )
                )
                return

        if self._stack:
            parent = self._stack[-1]
            parent.substeps.append(
                {
                    "seq": frame.seq,
                    "operation": frame.operation,
                    "depth": frame.depth,
                    "params": dict(frame.params),
                }
            )
            return

        events.append(
            CandidateStep(
                chamber_id=self.chamber_id,
                session_id=self.session_id,
                seq=frame.seq,
                operation=frame.operation,
                is_read_only=frame.is_read_only,
                depth=frame.depth,
                phase_before=frame.phase_before,
                phase_after=frame.phase_after,
                params=dict(frame.params),
                substeps=tuple(frame.substeps),
                role_hint=frame.role_hint,
                policy_version=self.policy.policy_version,
                lock_revision=self.lock_revision,
                raw_header=frame.raw_header,
            )
        )

    def _coerce_param(self, key: str, raw_val: str) -> tuple[Any, str | None]:
        if key in _NUMERIC_PARAMS:
            try:
                num = float(raw_val)
            except ValueError:
                return None, f"parameter {key!r} must be numeric, got {raw_val!r}"
            if not math.isfinite(num):
                return None, f"parameter {key!r} must be finite, got {raw_val!r}"
            if key in _NON_NEGATIVE_PARAMS and num < 0:
                return None, f"parameter {key!r} must be non-negative, got {num}"
            return num, None
        if key in _BOOL_PARAMS:
            low = raw_val.strip().lower()
            if low in ("true", "1", "yes"):
                return True, None
            if low in ("false", "0", "no"):
                return False, None
            return None, f"parameter {key!r} must be boolean, got {raw_val!r}"
        return raw_val, None

    @staticmethod
    def _parse_optional_int(raw: str | None) -> int | None:
        if raw is None:
            return None
        try:
            return int(raw)
        except ValueError:
            return None

    def _make_fault(self, code: FsmErrorCode, message: str, seq: int | None, raw_excerpt: str) -> FsmFault:
        self._fault_count += 1
        return FsmFault(
            chamber_id=self.chamber_id,
            session_id=self.session_id,
            code=code,
            message=message,
            seq=seq,
            raw_excerpt=raw_excerpt[:160],
            policy_version=self.policy.policy_version,
            lock_revision=self.lock_revision,
        )
