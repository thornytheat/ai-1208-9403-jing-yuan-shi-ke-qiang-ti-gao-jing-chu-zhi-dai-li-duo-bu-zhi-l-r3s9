"""SQLite WAL persistence engine for policy versions, optimistic locks, and commits."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
from typing import Any

from .contracts import (
    ChamberLockState,
    CheckpointError,
    CheckpointErrorCode,
    CommittedStepRecord,
    QuarantineAuditRecord,
    RecipePolicyVersion,
    RollbackReceipt,
    TelemetryAuditRecord,
    compute_step_digest,
)


def default_maintenance_digest() -> str:
    return hashlib.sha256(b"fab-maint-etch-token-v1").hexdigest()


class FabCheckpointStore:
    """Thread-safe SQLite WAL store for chamber policy versions and optimistic locks."""

    def __init__(self, data_dir: str | Path | None = None, db_name: str = "fab_checkpoint.db") -> None:
        base = data_dir or os.environ.get("APP_DATA_DIR") or str(Path(tempfile.gettempdir()) / "etch_chamber_fsm_data")
        self.data_dir = Path(base)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / db_name
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()
        self._ensure_default_policy()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS policy_versions (
                    policy_version INTEGER PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS chamber_locks (
                    chamber_id TEXT PRIMARY KEY,
                    lock_revision INTEGER NOT NULL,
                    holder_session TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    phase TEXT NOT NULL,
                    frozen INTEGER NOT NULL DEFAULT 0,
                    freeze_reason TEXT NOT NULL DEFAULT '',
                    updated_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS committed_steps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    chamber_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    operation TEXT NOT NULL,
                    step_hash TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    lock_revision INTEGER NOT NULL,
                    phase_after TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    params_json TEXT NOT NULL,
                    rolled_back INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    UNIQUE(chamber_id, session_id, seq)
                );
                CREATE TABLE IF NOT EXISTS quarantine_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    chamber_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    seq INTEGER,
                    error_code TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    lock_revision INTEGER NOT NULL,
                    raw_excerpt TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS telemetry_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    chamber_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )

    def _ensure_default_policy(self) -> None:
        with self._lock:
            row = self._conn.execute("SELECT policy_version FROM policy_versions WHERE active = 1").fetchone()
            if row is not None:
                return
            default_policy = RecipePolicyVersion(
                policy_version=1,
                maintenance_secret_digest=default_maintenance_digest(),
            )
            now = time.time()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "INSERT OR REPLACE INTO policy_versions(policy_version, payload_json, active, created_at) VALUES (?, ?, 1, ?)",
                    (default_policy.policy_version, json.dumps(default_policy.to_dict(), sort_keys=True), now),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode").fetchone()
            return str(row[0]).lower() if row else ""

    def get_active_policy(self) -> RecipePolicyVersion:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM policy_versions WHERE active = 1 ORDER BY policy_version DESC LIMIT 1"
            ).fetchone()
            if row is None:
                raise CheckpointError(CheckpointErrorCode.POLICY_NOT_FOUND, "No active policy version")
            return RecipePolicyVersion.from_dict(json.loads(row["payload_json"]))

    def get_policy(self, policy_version: int) -> RecipePolicyVersion:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM policy_versions WHERE policy_version = ?",
                (policy_version,),
            ).fetchone()
            if row is None:
                raise CheckpointError(
                    CheckpointErrorCode.POLICY_NOT_FOUND,
                    f"Policy version {policy_version} not found",
                )
            return RecipePolicyVersion.from_dict(json.loads(row["payload_json"]))

    def activate_policy(
        self,
        overrides: dict[str, Any],
        freeze_chambers: list[str] | None = None,
        freeze_reason: str = "policy_revision_bump",
    ) -> tuple[RecipePolicyVersion, list[str]]:
        """Create and activate a monotonic policy version, optionally freezing selected chambers."""
        with self._lock:
            current = self.get_active_policy()
            merged = current.to_dict()
            merged.update(overrides)
            next_version = current.policy_version + 1
            merged["policy_version"] = next_version
            if not merged.get("maintenance_secret_digest"):
                merged["maintenance_secret_digest"] = current.maintenance_secret_digest or default_maintenance_digest()
            new_policy = RecipePolicyVersion.from_dict(merged)
            now = time.time()
            affected: list[str] = []
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("UPDATE policy_versions SET active = 0 WHERE active = 1")
                self._conn.execute(
                    "INSERT INTO policy_versions(policy_version, payload_json, active, created_at) VALUES (?, ?, 1, ?)",
                    (new_policy.policy_version, json.dumps(new_policy.to_dict(), sort_keys=True), now),
                )
                if freeze_chambers is not None:
                    targets = list(freeze_chambers)
                else:
                    rows = self._conn.execute("SELECT chamber_id FROM chamber_locks").fetchall()
                    targets = [str(r["chamber_id"]) for r in rows]
                for chamber_id in targets:
                    cur = self._conn.execute(
                        "SELECT lock_revision FROM chamber_locks WHERE chamber_id = ?",
                        (chamber_id,),
                    ).fetchone()
                    if cur is not None:
                        self._conn.execute(
                            """
                            UPDATE chamber_locks
                            SET lock_revision = lock_revision + 1,
                                frozen = 1,
                                freeze_reason = ?,
                                updated_at = ?
                            WHERE chamber_id = ?
                            """,
                            (freeze_reason, now, chamber_id),
                        )
                        affected.append(chamber_id)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            return new_policy, affected

    def acquire_chamber_lock(
        self,
        chamber_id: str,
        session_id: str,
        reset_phase: str = "IDLE",
        unfreeze: bool = True,
    ) -> ChamberLockState:
        """Acquire or renew an optimistic lock revision for a chamber session."""
        with self._lock:
            policy = self.get_active_policy()
            now = time.time()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT * FROM chamber_locks WHERE chamber_id = ?",
                    (chamber_id,),
                ).fetchone()
                if row is None:
                    lock_revision = 1
                    frozen = 0
                    freeze_reason = ""
                    phase = reset_phase
                    self._conn.execute(
                        """
                        INSERT INTO chamber_locks(
                            chamber_id, lock_revision, holder_session, policy_version,
                            phase, frozen, freeze_reason, updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (chamber_id, lock_revision, session_id, policy.policy_version, phase, frozen, freeze_reason, now),
                    )
                else:
                    lock_revision = int(row["lock_revision"]) + 1
                    frozen = 0 if unfreeze else int(row["frozen"])
                    freeze_reason = "" if unfreeze else str(row["freeze_reason"])
                    phase = reset_phase
                    self._conn.execute(
                        """
                        UPDATE chamber_locks
                        SET lock_revision = ?, holder_session = ?, policy_version = ?,
                            phase = ?, frozen = ?, freeze_reason = ?, updated_at = ?
                        WHERE chamber_id = ?
                        """,
                        (lock_revision, session_id, policy.policy_version, phase, frozen, freeze_reason, now, chamber_id),
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            return ChamberLockState(
                chamber_id=chamber_id,
                lock_revision=lock_revision,
                holder_session=session_id,
                policy_version=policy.policy_version,
                phase=phase,
                frozen=bool(frozen),
                freeze_reason=freeze_reason,
                updated_at=now,
            )

    def get_chamber_lock(self, chamber_id: str) -> ChamberLockState | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM chamber_locks WHERE chamber_id = ?",
                (chamber_id,),
            ).fetchone()
            if row is None:
                return None
            return ChamberLockState(
                chamber_id=str(row["chamber_id"]),
                lock_revision=int(row["lock_revision"]),
                holder_session=str(row["holder_session"]),
                policy_version=int(row["policy_version"]),
                phase=str(row["phase"]),
                frozen=bool(row["frozen"]),
                freeze_reason=str(row["freeze_reason"]),
                updated_at=float(row["updated_at"]),
            )

    def verify_session_version(
        self,
        chamber_id: str,
        session_id: str,
        expected_policy_version: int,
        expected_lock_revision: int,
    ) -> ChamberLockState:
        """Validate that both active policy version and chamber lock revision match."""
        active = self.get_active_policy()
        lock_state = self.get_chamber_lock(chamber_id)
        if lock_state is None:
            raise CheckpointError(
                CheckpointErrorCode.STALE_REVISION,
                f"Chamber {chamber_id} has no active lock",
                {"chamber_id": chamber_id},
            )
        if lock_state.frozen:
            raise CheckpointError(
                CheckpointErrorCode.CHAMBER_FROZEN,
                f"Chamber {chamber_id} is frozen: {lock_state.freeze_reason}",
                {"chamber_id": chamber_id, "freeze_reason": lock_state.freeze_reason},
            )
        if active.policy_version != expected_policy_version:
            raise CheckpointError(
                CheckpointErrorCode.STALE_REVISION,
                f"Policy version mismatch: session={expected_policy_version}, active={active.policy_version}",
                {"expected_policy_version": expected_policy_version, "active_policy_version": active.policy_version},
            )
        if lock_state.lock_revision != expected_lock_revision or lock_state.holder_session != session_id:
            raise CheckpointError(
                CheckpointErrorCode.STALE_REVISION,
                f"Lock revision mismatch for {chamber_id}: expected={expected_lock_revision}, current={lock_state.lock_revision}",
                {"expected_lock_revision": expected_lock_revision, "current_lock_revision": lock_state.lock_revision},
            )
        return lock_state

    def commit_step(
        self,
        chamber_id: str,
        session_id: str,
        seq: int,
        operation: str,
        params: dict[str, Any],
        phase_after: str,
        decision: str,
        expected_policy_version: int,
        expected_lock_revision: int,
        substeps: list[dict[str, Any]] | None = None,
    ) -> CommittedStepRecord:
        """Atomically commit a step with idempotency verification and optimistic lock guard."""
        step_hash = compute_step_digest(operation, params, substeps)
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    """
                    SELECT * FROM committed_steps
                    WHERE chamber_id = ? AND session_id = ? AND seq = ? AND rolled_back = 0
                    """,
                    (chamber_id, session_id, seq),
                ).fetchone()
                if existing is not None:
                    if str(existing["step_hash"]) != step_hash:
                        self._conn.execute("ROLLBACK")
                        raise CheckpointError(
                            CheckpointErrorCode.IDEMPOTENCY_CONFLICT,
                            f"Conflicting replay for {chamber_id}/{session_id} seq={seq}",
                            {"seq": seq, "existing_hash": existing["step_hash"], "incoming_hash": step_hash},
                        )
                    self._conn.execute("COMMIT")
                    return CommittedStepRecord(
                        chamber_id=chamber_id,
                        session_id=session_id,
                        seq=seq,
                        operation=str(existing["operation"]),
                        step_hash=step_hash,
                        policy_version=int(existing["policy_version"]),
                        lock_revision=int(existing["lock_revision"]),
                        phase_after=str(existing["phase_after"]),
                        decision=str(existing["decision"]),
                        params=json.loads(existing["params_json"]),
                        idempotent_replay=True,
                    )

                active_row = self._conn.execute(
                    "SELECT policy_version FROM policy_versions WHERE active = 1 ORDER BY policy_version DESC LIMIT 1"
                ).fetchone()
                active_ver = int(active_row["policy_version"]) if active_row else -1
                if active_ver != expected_policy_version:
                    self._conn.execute("ROLLBACK")
                    raise CheckpointError(
                        CheckpointErrorCode.STALE_REVISION,
                        f"Policy advanced to v{active_ver}; session bound to v{expected_policy_version}",
                    )

                lock_row = self._conn.execute(
                    "SELECT * FROM chamber_locks WHERE chamber_id = ?",
                    (chamber_id,),
                ).fetchone()
                if lock_row is None:
                    self._conn.execute("ROLLBACK")
                    raise CheckpointError(CheckpointErrorCode.STALE_REVISION, f"Missing lock for {chamber_id}")
                if int(lock_row["frozen"]) == 1:
                    self._conn.execute("ROLLBACK")
                    raise CheckpointError(
                        CheckpointErrorCode.CHAMBER_FROZEN,
                        f"Chamber {chamber_id} is frozen ({lock_row['freeze_reason']})",
                    )
                if int(lock_row["lock_revision"]) != expected_lock_revision or str(lock_row["holder_session"]) != session_id:
                    self._conn.execute("ROLLBACK")
                    raise CheckpointError(
                        CheckpointErrorCode.STALE_REVISION,
                        f"Optimistic lock conflict on {chamber_id}: expected rev {expected_lock_revision}, live rev {lock_row['lock_revision']}",
                    )

                self._conn.execute(
                    """
                    INSERT INTO committed_steps(
                        chamber_id, session_id, seq, operation, step_hash,
                        policy_version, lock_revision, phase_after, decision, params_json, rolled_back, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        chamber_id,
                        session_id,
                        seq,
                        operation,
                        step_hash,
                        expected_policy_version,
                        expected_lock_revision,
                        phase_after,
                        decision,
                        json.dumps(params, sort_keys=True),
                        now,
                    ),
                )
                updated = self._conn.execute(
                    """
                    UPDATE chamber_locks
                    SET phase = ?, updated_at = ?
                    WHERE chamber_id = ? AND lock_revision = ? AND frozen = 0
                    """,
                    (phase_after, now, chamber_id, expected_lock_revision),
                )
                if updated.rowcount != 1:
                    self._conn.execute("ROLLBACK")
                    raise CheckpointError(CheckpointErrorCode.STALE_REVISION, "CAS update failed on chamber_locks")
                self._conn.execute("COMMIT")
            except CheckpointError:
                raise
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            return CommittedStepRecord(
                chamber_id=chamber_id,
                session_id=session_id,
                seq=seq,
                operation=operation,
                step_hash=step_hash,
                policy_version=expected_policy_version,
                lock_revision=expected_lock_revision,
                phase_after=phase_after,
                decision=decision,
                params=dict(params),
                idempotent_replay=False,
            )

    def freeze_and_rollback(
        self,
        chamber_id: str,
        session_id: str,
        reason: str,
        rollback_from_seq: int | None = None,
    ) -> RollbackReceipt:
        """Freeze a chamber lock, bump revision, and optionally mark steps >= seq as rolled back."""
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT lock_revision FROM chamber_locks WHERE chamber_id = ?",
                    (chamber_id,),
                ).fetchone()
                prev_rev = int(row["lock_revision"]) if row else 0
                new_rev = prev_rev + 1
                if row is None:
                    policy = self.get_active_policy()
                    self._conn.execute(
                        """
                        INSERT INTO chamber_locks(
                            chamber_id, lock_revision, holder_session, policy_version,
                            phase, frozen, freeze_reason, updated_at
                        ) VALUES (?, ?, ?, ?, 'ABORTED', 1, ?, ?)
                        """,
                        (chamber_id, new_rev, session_id, policy.policy_version, reason, now),
                    )
                else:
                    self._conn.execute(
                        """
                        UPDATE chamber_locks
                        SET lock_revision = ?, phase = 'ABORTED', frozen = 1,
                            freeze_reason = ?, updated_at = ?
                        WHERE chamber_id = ?
                        """,
                        (new_rev, reason, now, chamber_id),
                    )
                rolled = 0
                if rollback_from_seq is not None:
                    cur = self._conn.execute(
                        """
                        UPDATE committed_steps
                        SET rolled_back = 1
                        WHERE chamber_id = ? AND session_id = ? AND seq >= ? AND rolled_back = 0
                        """,
                        (chamber_id, session_id, rollback_from_seq),
                    )
                    rolled = int(cur.rowcount)
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            return RollbackReceipt(
                chamber_id=chamber_id,
                previous_revision=prev_rev,
                new_revision=new_rev,
                rolled_back_steps=rolled,
                frozen=True,
                reason=reason,
            )

    def record_quarantine(
        self,
        chamber_id: str,
        session_id: str,
        seq: int | None,
        error_code: str,
        reason: str,
        policy_version: int,
        lock_revision: int,
        raw_excerpt: str,
    ) -> QuarantineAuditRecord:
        now = time.time()
        excerpt = raw_excerpt[:240]
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO quarantine_audit(
                        chamber_id, session_id, seq, error_code, reason,
                        policy_version, lock_revision, raw_excerpt, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (chamber_id, session_id, seq, error_code, reason, policy_version, lock_revision, excerpt, now),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return QuarantineAuditRecord(
            chamber_id=chamber_id,
            session_id=session_id,
            seq=seq,
            error_code=error_code,
            reason=reason,
            policy_version=policy_version,
            lock_revision=lock_revision,
            raw_excerpt=excerpt,
            created_at=now,
        )

    def record_telemetry(
        self,
        chamber_id: str,
        session_id: str,
        channel: str,
        payload: dict[str, Any],
        policy_version: int,
    ) -> TelemetryAuditRecord:
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO telemetry_audit(
                        chamber_id, session_id, channel, payload_json, policy_version, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (chamber_id, session_id, channel, json.dumps(payload, sort_keys=True), policy_version, now),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return TelemetryAuditRecord(
            chamber_id=chamber_id,
            session_id=session_id,
            channel=channel,
            payload=dict(payload),
            policy_version=policy_version,
            created_at=now,
        )

    def list_committed_steps(self, chamber_id: str, include_rolled_back: bool = False) -> list[CommittedStepRecord]:
        with self._lock:
            query = "SELECT * FROM committed_steps WHERE chamber_id = ?"
            if not include_rolled_back:
                query += " AND rolled_back = 0"
            query += " ORDER BY id ASC"
            rows = self._conn.execute(query, (chamber_id,)).fetchall()
            return [
                CommittedStepRecord(
                    chamber_id=str(r["chamber_id"]),
                    session_id=str(r["session_id"]),
                    seq=int(r["seq"]),
                    operation=str(r["operation"]),
                    step_hash=str(r["step_hash"]),
                    policy_version=int(r["policy_version"]),
                    lock_revision=int(r["lock_revision"]),
                    phase_after=str(r["phase_after"]),
                    decision=str(r["decision"]),
                    params=json.loads(r["params_json"]),
                    idempotent_replay=False,
                )
                for r in rows
            ]

    def list_quarantines(self, chamber_id: str) -> list[QuarantineAuditRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM quarantine_audit WHERE chamber_id = ? ORDER BY id ASC",
                (chamber_id,),
            ).fetchall()
            return [
                QuarantineAuditRecord(
                    chamber_id=str(r["chamber_id"]),
                    session_id=str(r["session_id"]),
                    seq=int(r["seq"]) if r["seq"] is not None else None,
                    error_code=str(r["error_code"]),
                    reason=str(r["reason"]),
                    policy_version=int(r["policy_version"]),
                    lock_revision=int(r["lock_revision"]),
                    raw_excerpt=str(r["raw_excerpt"]),
                    created_at=float(r["created_at"]),
                )
                for r in rows
            ]

    def list_telemetry(self, chamber_id: str) -> list[TelemetryAuditRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM telemetry_audit WHERE chamber_id = ? ORDER BY id ASC",
                (chamber_id,),
            ).fetchall()
            return [
                TelemetryAuditRecord(
                    chamber_id=str(r["chamber_id"]),
                    session_id=str(r["session_id"]),
                    channel=str(r["channel"]),
                    payload=json.loads(r["payload_json"]),
                    policy_version=int(r["policy_version"]),
                    created_at=float(r["created_at"]),
                )
                for r in rows
            ]
