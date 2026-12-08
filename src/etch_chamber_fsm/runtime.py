"""Runtime orchestrator wiring intake, decoding, lexing, interlock FSM, fence, trap, and WAL store."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import threading
import uuid
from typing import Any

from etch_chamber_fsm.byte_decoder import StreamingUtf8Decoder
from etch_chamber_fsm.chamber_feeder import BufferCeilingError, ChamberFeederService, ChamberSessionConfig
from etch_chamber_fsm.fab_checkpoint import CheckpointError, FabCheckpointStore, RecipePolicyVersion
from etch_chamber_fsm.fault_trap import FaultTrapConfig, FaultTrapController
from etch_chamber_fsm.interlock_fsm import (
    AbortSignal,
    CandidateStep,
    ChamberInterlockFsm,
    ChamberPhase,
    FsmFault,
    TelemetryEvent,
)
from etch_chamber_fsm.privilege_fence import OperatorPrincipal, PrivilegeFenceArbiter
from etch_chamber_fsm.recipe_scanner import RecipeFrameScanner, ScannerConfig


@dataclass
class SessionHandle:
    chamber_id: str
    session_id: str
    principal: OperatorPrincipal
    policy: RecipePolicyVersion
    lock_revision: int
    decoder: StreamingUtf8Decoder
    scanner: RecipeFrameScanner
    fsm: ChamberInterlockFsm


class ChamberRemediationRuntime:
    """Thread-safe coordinator across all streaming etch chamber control modules."""

    def __init__(
        self,
        data_dir: str | Path | None = None,
        profile_path: str | Path | None = None,
    ) -> None:
        self.profile = self._load_profile(profile_path)
        feeder_cfg = self.profile.get("feeder", {})
        scanner_cfg = self.profile.get("scanner", {})
        self.default_max_buffer_bytes = int(feeder_cfg.get("max_buffer_bytes", 65536))
        self.default_high_watermark = float(feeder_cfg.get("high_watermark_ratio", 0.75))
        self.default_low_watermark = float(feeder_cfg.get("low_watermark_ratio", 0.40))
        self.scanner_config = ScannerConfig(
            max_token_bytes=int(scanner_cfg.get("max_token_bytes", 4096)),
            max_attrs_per_tag=int(scanner_cfg.get("max_params_per_step", 32)),
        )
        self.store = FabCheckpointStore(data_dir=data_dir)
        self.feeder = ChamberFeederService(global_buffer_bytes=int(feeder_cfg.get("global_buffer_bytes", 524288)))
        self.fence = PrivilegeFenceArbiter()
        self.fault_trap = FaultTrapController(self.store, FaultTrapConfig())
        self._lock = threading.RLock()
        self._sessions: dict[str, SessionHandle] = {}

    @staticmethod
    def _load_profile(profile_path: str | Path | None) -> dict[str, Any]:
        if profile_path is not None:
            p = Path(profile_path)
        else:
            p = Path(__file__).resolve().parents[2] / "configs" / "profile.json"
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))
        return {}

    def close(self) -> None:
        with self._lock:
            self.store.close()

    def health_status(self) -> dict[str, Any]:
        with self._lock:
            policy = self.store.get_active_policy()
            return {
                "status": "ok",
                "service": "etch-chamber-fsm",
                "journal_mode": self.store.journal_mode(),
                "active_policy_version": policy.policy_version,
                "active_sessions": len(self._sessions),
                "data_dir": str(self.store.data_dir),
            }

    def open_session(
        self,
        chamber_id: str,
        principal_id: str,
        role: str = "operator",
        maintenance_token: str = "",
        session_id: str | None = None,
        max_buffer_bytes: int | None = None,
        reset_phase: str = "IDLE",
    ) -> dict[str, Any]:
        """Open a chamber remediation session, binding active policy version and optimistic lock."""
        if not chamber_id or not principal_id:
            raise ValueError("chamber_id and principal_id are required")
        sid = session_id or f"sess-{chamber_id.lower()}-{uuid.uuid4().hex[:8]}"
        with self._lock:
            policy = self.store.get_active_policy()
            lock_state = self.store.acquire_chamber_lock(
                chamber_id=chamber_id,
                session_id=sid,
                reset_phase=reset_phase,
                unfreeze=True,
            )
            buf_limit = max_buffer_bytes if max_buffer_bytes is not None else self.default_max_buffer_bytes
            self.feeder.register_session(
                ChamberSessionConfig(
                    chamber_id=chamber_id,
                    session_id=sid,
                    max_buffer_bytes=buf_limit,
                    high_watermark_ratio=self.default_high_watermark,
                    low_watermark_ratio=self.default_low_watermark,
                )
            )
            phase_enum = ChamberPhase(lock_state.phase)
            handle = SessionHandle(
                chamber_id=chamber_id,
                session_id=sid,
                principal=OperatorPrincipal(
                    principal_id=principal_id,
                    role=role,
                    maintenance_token=maintenance_token,
                ),
                policy=policy,
                lock_revision=lock_state.lock_revision,
                decoder=StreamingUtf8Decoder(strip_leading_bom=True),
                scanner=RecipeFrameScanner(self.scanner_config),
                fsm=ChamberInterlockFsm(
                    chamber_id=chamber_id,
                    session_id=sid,
                    policy=policy,
                    lock_revision=lock_state.lock_revision,
                    initial_phase=phase_enum,
                ),
            )
            self._sessions[chamber_id] = handle
            return {
                "chamber_id": chamber_id,
                "session_id": sid,
                "principal": handle.principal.to_dict(),
                "policy_version": policy.policy_version,
                "lock_revision": lock_state.lock_revision,
                "phase": phase_enum.value,
                "frozen": lock_state.frozen,
            }

    def stream_chunk(
        self,
        chamber_id: str,
        payload: bytes,
        eof: bool = False,
        session_id: str | None = None,
    ) -> dict[str, Any]:
        """Ingest raw stream bytes for a chamber and propagate through FSM, privilege fence, and store."""
        with self._lock:
            handle = self._sessions.get(chamber_id)
            if handle is None:
                raise KeyError(f"No active session for chamber {chamber_id}")
            if session_id is not None and session_id != handle.session_id:
                raise KeyError(f"Session {session_id} does not match active session for {chamber_id}")

            try:
                receipt = self.feeder.push_chunk(chamber_id, payload, eof=eof, session_id=handle.session_id)
            except BufferCeilingError as exc:
                self.store.record_quarantine(
                    chamber_id=chamber_id,
                    session_id=handle.session_id,
                    seq=None,
                    error_code=exc.code.value,
                    reason=exc.message,
                    policy_version=handle.policy.policy_version,
                    lock_revision=handle.lock_revision,
                    raw_excerpt=f"chunk_bytes={len(payload)}",
                )
                raise

            early_emitted: list[dict[str, Any]] = []
            committed_steps: list[dict[str, Any]] = []
            quarantined: list[dict[str, Any]] = []
            decode_faults: list[dict[str, Any]] = []

            for drained in self.feeder.drain_chunks(chamber_id):
                span = handle.decoder.decode(drained.payload, eof=drained.eof)
                decode_faults.extend(f.to_dict() for f in span.faults)
                tokens = handle.scanner.feed_span(span, eof=drained.eof)

                live_policy = self.store.get_active_policy()
                live_lock = self.store.get_chamber_lock(chamber_id)
                live_rev = live_lock.lock_revision if live_lock else -1
                live_frozen = bool(live_lock.frozen) if live_lock else True

                def _dispatch_events(ev_list: list[Any]) -> bool:
                    nonlocal live_frozen, live_rev
                    stale_hit = False
                    for ev in ev_list:
                        if isinstance(ev, TelemetryEvent):
                            dec = self.fence.evaluate_telemetry(
                                ev,
                                handle.principal,
                                live_policy,
                                chamber_frozen=live_frozen,
                            )
                            if dec.allowed:
                                rec = self.store.record_telemetry(
                                    chamber_id=chamber_id,
                                    session_id=handle.session_id,
                                    channel="telemetry_line",
                                    payload=ev.attrs,
                                    policy_version=live_policy.policy_version,
                                )
                                early_emitted.append(rec.to_dict())
                            else:
                                q = self.store.record_quarantine(
                                    chamber_id=chamber_id,
                                    session_id=handle.session_id,
                                    seq=None,
                                    error_code=dec.error_code.value if dec.error_code else "PRIV_DENIED",
                                    reason=dec.reason,
                                    policy_version=live_policy.policy_version,
                                    lock_revision=handle.lock_revision,
                                    raw_excerpt=ev.raw,
                                )
                                quarantined.append(q.to_dict())
                        elif isinstance(ev, CandidateStep):
                            dec = self.fence.evaluate_step(
                                ev,
                                handle.principal,
                                live_policy,
                                chamber_frozen=live_frozen,
                            )
                            if dec.allowed:
                                try:
                                    committed = self.store.commit_step(
                                        chamber_id=chamber_id,
                                        session_id=handle.session_id,
                                        seq=ev.seq,
                                        operation=ev.operation,
                                        params=ev.params,
                                        phase_after=ev.phase_after.value,
                                        decision=dec.action.value,
                                        expected_policy_version=handle.policy.policy_version,
                                        expected_lock_revision=handle.lock_revision,
                                        substeps=list(ev.substeps),
                                    )
                                    handle.fsm.confirm_step(ev)
                                    if dec.early_emit:
                                        early_emitted.append(committed.to_dict())
                                    committed_steps.append(committed.to_dict())
                                except CheckpointError as exc:
                                    outcome = self.fault_trap.isolate_checkpoint_error(
                                        chamber_id=chamber_id,
                                        session_id=handle.session_id,
                                        seq=ev.seq,
                                        policy_version=handle.policy.policy_version,
                                        lock_revision=handle.lock_revision,
                                        error=exc,
                                        raw_excerpt=ev.raw_header,
                                    )
                                    quarantined.append(outcome.record.to_dict())
                                    if outcome.should_reset_scanner:
                                        handle.scanner.resync_to_text()
                                    if outcome.should_clear_frame_stack:
                                        handle.fsm.resync_frame_stack()
                            else:
                                handle.fsm.reject_step(ev)
                                outcome = self.fault_trap.isolate_privilege_violation(ev, dec)
                                quarantined.append(outcome.record.to_dict())
                                if outcome.record.chamber_frozen:
                                    live_frozen = True
                                    if outcome.record.new_lock_revision is not None:
                                        live_rev = outcome.record.new_lock_revision
                                    self.feeder.discard_buffered(chamber_id)
                        elif isinstance(ev, AbortSignal):
                            outcome = self.fault_trap.isolate_abort(ev)
                            quarantined.append(outcome.record.to_dict())
                            self.feeder.discard_buffered(chamber_id)
                            live_frozen = True
                            if outcome.record.new_lock_revision is not None:
                                live_rev = outcome.record.new_lock_revision
                        elif isinstance(ev, FsmFault):
                            outcome = self.fault_trap.isolate_fsm_fault(ev)
                            quarantined.append(outcome.record.to_dict())
                            if outcome.should_clear_frame_stack:
                                handle.fsm.resync_frame_stack()
                            if outcome.record.chamber_frozen:
                                live_frozen = True
                                if outcome.record.new_lock_revision is not None:
                                    live_rev = outcome.record.new_lock_revision
                            if ev.code.value == "CHK_STALE_REVISION":
                                stale_hit = True
                    return stale_hit

                aborted_stale = False
                for tok in tokens:
                    ev_list = handle.fsm.consume_token(
                        tok,
                        live_policy_version=live_policy.policy_version,
                        live_lock_revision=live_rev,
                    )
                    if _dispatch_events(ev_list):
                        aborted_stale = True
                        break
                if drained.eof and not aborted_stale:
                    _dispatch_events(handle.fsm.finalize_eof())

            current_lock = self.store.get_chamber_lock(chamber_id)
            return {
                "chamber_id": chamber_id,
                "session_id": handle.session_id,
                "accepted_bytes": receipt.accepted_bytes,
                "backpressure": self.feeder.get_metrics(chamber_id).to_dict(),
                "decode_faults": decode_faults,
                "early_emitted": early_emitted,
                "committed_steps": committed_steps,
                "quarantined": quarantined,
                "phase": handle.fsm.phase.value,
                "policy_version": handle.policy.policy_version,
                "lock_revision": current_lock.lock_revision if current_lock else handle.lock_revision,
                "chamber_frozen": bool(current_lock.frozen) if current_lock else False,
            }

    def get_chamber_actions(self, chamber_id: str) -> dict[str, Any]:
        with self._lock:
            lock_state = self.store.get_chamber_lock(chamber_id)
            committed = [r.to_dict() for r in self.store.list_committed_steps(chamber_id)]
            telemetry = [r.to_dict() for r in self.store.list_telemetry(chamber_id)]
            quarantines = [r.to_dict() for r in self.store.list_quarantines(chamber_id)]
            handle = self._sessions.get(chamber_id)
            return {
                "chamber_id": chamber_id,
                "lock_state": lock_state.to_dict() if lock_state else None,
                "fsm_snapshot": handle.fsm.snapshot().to_dict() if handle else None,
                "committed_actions": committed,
                "telemetry_events": telemetry,
                "quarantine_records": quarantines,
            }

    def activate_policy(
        self,
        overrides: dict[str, Any],
        freeze_chambers: list[str] | None = None,
        freeze_reason: str = "policy_revision_bump",
    ) -> dict[str, Any]:
        with self._lock:
            policy, affected = self.store.activate_policy(
                overrides=overrides,
                freeze_chambers=freeze_chambers,
                freeze_reason=freeze_reason,
            )
            for cid in affected:
                self.feeder.discard_buffered(cid)
            return {
                "policy_version": policy.policy_version,
                "policy": policy.to_dict(),
                "freeze_chambers": affected,
                "affected_chambers": affected,
            }

    def run_demo_workload(self, fixture_path: str | Path | None = None) -> dict[str, Any]:
        """Run the two-chamber alarm remediation fixture workload end-to-end."""
        if fixture_path is not None:
            path = Path(fixture_path)
        else:
            path = Path(__file__).resolve().parents[2] / "fixtures" / "sample_workload.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        chamber_results: list[dict[str, Any]] = []
        for entry in data.get("chambers", []):
            cid = str(entry["chamber_id"])
            sid = str(entry["session_id"])
            self.open_session(
                chamber_id=cid,
                principal_id=str(entry["principal_id"]),
                role=str(entry["role"]),
                session_id=sid,
            )
            raw_bytes = str(entry["stream_payload"]).encode("utf-8")
            # Feed in realistic staggered chunks across delimiter boundaries.
            chunk_sizes = (17, 29, 13, 41, 23, 37)
            idx = 0
            step_idx = 0
            while idx < len(raw_bytes):
                sz = chunk_sizes[step_idx % len(chunk_sizes)]
                nxt = min(len(raw_bytes), idx + sz)
                self.stream_chunk(cid, raw_bytes[idx:nxt], eof=(nxt == len(raw_bytes)), session_id=sid)
                idx = nxt
                step_idx += 1
            chamber_results.append(self.get_chamber_actions(cid))
        return {
            "workload_id": data.get("workload_id", "demo"),
            "active_policy_version": self.store.get_active_policy().policy_version,
            "chambers": chamber_results,
            "fence_stats": self.fence.stats(),
            "fault_trap_summary": self.fault_trap.summary(),
        }
