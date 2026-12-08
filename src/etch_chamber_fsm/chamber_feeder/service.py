"""Multi-chamber bounded intake queue manager with hysteresis backpressure."""

from __future__ import annotations

from collections import deque
import threading
import time
from typing import Any

from .contracts import (
    BackpressureMetrics,
    BackpressureState,
    BufferCeilingError,
    ChamberSessionConfig,
    FeederChunk,
    FeederErrorCode,
    FeederReceipt,
)


class _ChamberQueue:
    """Internal per-chamber ring queue state."""

    def __init__(self, config: ChamberSessionConfig) -> None:
        self.config = config
        self.chunks: deque[FeederChunk] = deque()
        self.queued_bytes: int = 0
        self.next_chunk_seq: int = 1
        self.accepted_chunks: int = 0
        self.accepted_bytes: int = 0
        self.drained_bytes: int = 0
        self.rejected_chunks: int = 0
        self.throttle_transitions: int = 0
        self.peak_queued_bytes: int = 0
        self.state: BackpressureState = BackpressureState.NORMAL
        self.closed: bool = False

    def high_bytes(self) -> int:
        return max(1, int(self.config.max_buffer_bytes * self.config.high_watermark_ratio))

    def low_bytes(self) -> int:
        return max(0, int(self.config.max_buffer_bytes * self.config.low_watermark_ratio))

    def metrics(self) -> BackpressureMetrics:
        ratio = self.queued_bytes / self.config.max_buffer_bytes if self.config.max_buffer_bytes > 0 else 0.0
        return BackpressureMetrics(
            chamber_id=self.config.chamber_id,
            state=self.state,
            queued_bytes=self.queued_bytes,
            max_buffer_bytes=self.config.max_buffer_bytes,
            utilization_ratio=ratio,
            accepted_chunks=self.accepted_chunks,
            accepted_bytes=self.accepted_bytes,
            drained_bytes=self.drained_bytes,
            rejected_chunks=self.rejected_chunks,
            throttle_transitions=self.throttle_transitions,
            peak_queued_bytes=self.peak_queued_bytes,
        )


class ChamberFeederService:
    """Manages multi-chamber intake buffers with strict memory ceilings and watermarks."""

    def __init__(self, global_buffer_bytes: int = 524288) -> None:
        if global_buffer_bytes < 128:
            raise BufferCeilingError(FeederErrorCode.INVALID_CONFIG, "global_buffer_bytes must be >= 128")
        self.global_buffer_bytes = global_buffer_bytes
        self._lock = threading.RLock()
        self._queues: dict[str, _ChamberQueue] = {}
        self._global_queued_bytes: int = 0
        self._global_peak_bytes: int = 0

    def register_session(self, config: ChamberSessionConfig) -> BackpressureMetrics:
        config.validate()
        with self._lock:
            existing = self._queues.get(config.chamber_id)
            if existing is not None:
                self._global_queued_bytes = max(0, self._global_queued_bytes - existing.queued_bytes)
            queue = _ChamberQueue(config)
            self._queues[config.chamber_id] = queue
            return queue.metrics()

    def unregister_session(self, chamber_id: str) -> None:
        with self._lock:
            existing = self._queues.pop(chamber_id, None)
            if existing is not None:
                self._global_queued_bytes = max(0, self._global_queued_bytes - existing.queued_bytes)

    def push_chunk(
        self,
        chamber_id: str,
        payload: bytes,
        eof: bool = False,
        session_id: str | None = None,
    ) -> FeederReceipt:
        """Append raw bytes into a chamber queue while enforcing per-chamber and global ceilings."""
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise TypeError("payload must be bytes-like")
        raw = bytes(payload)
        with self._lock:
            queue = self._queues.get(chamber_id)
            if queue is None:
                raise BufferCeilingError(
                    FeederErrorCode.SESSION_UNKNOWN,
                    f"No feeder session registered for chamber {chamber_id}",
                    chamber_id=chamber_id,
                )
            if session_id is not None and session_id != queue.config.session_id:
                raise BufferCeilingError(
                    FeederErrorCode.SESSION_UNKNOWN,
                    f"Session mismatch for chamber {chamber_id}: expected {queue.config.session_id}",
                    chamber_id=chamber_id,
                )
            if queue.closed:
                queue.rejected_chunks += 1
                raise BufferCeilingError(
                    FeederErrorCode.SESSION_CLOSED,
                    f"Chamber {chamber_id} stream already reached EOF",
                    chamber_id=chamber_id,
                )

            size = len(raw)
            projected_chamber = queue.queued_bytes + size
            if projected_chamber > queue.config.max_buffer_bytes:
                queue.rejected_chunks += 1
                queue.state = BackpressureState.REJECTED
                raise BufferCeilingError(
                    FeederErrorCode.BUFFER_CEILING,
                    f"Chamber {chamber_id} buffer ceiling exceeded ({projected_chamber} > {queue.config.max_buffer_bytes})",
                    chamber_id=chamber_id,
                    detail={"projected_bytes": projected_chamber, "ceiling": queue.config.max_buffer_bytes},
                )

            projected_global = self._global_queued_bytes + size
            if projected_global > self.global_buffer_bytes:
                queue.rejected_chunks += 1
                queue.state = BackpressureState.REJECTED
                raise BufferCeilingError(
                    FeederErrorCode.GLOBAL_CEILING,
                    f"Global intake ceiling exceeded ({projected_global} > {self.global_buffer_bytes})",
                    chamber_id=chamber_id,
                    detail={"projected_global": projected_global, "global_ceiling": self.global_buffer_bytes},
                )

            seq = queue.next_chunk_seq
            queue.next_chunk_seq += 1
            chunk = FeederChunk(
                chamber_id=chamber_id,
                session_id=queue.config.session_id,
                chunk_seq=seq,
                payload=raw,
                eof=eof,
                received_at=time.monotonic(),
            )
            queue.chunks.append(chunk)
            queue.queued_bytes += size
            queue.accepted_chunks += 1
            queue.accepted_bytes += size
            if queue.queued_bytes > queue.peak_queued_bytes:
                queue.peak_queued_bytes = queue.queued_bytes
            self._global_queued_bytes += size
            if self._global_queued_bytes > self._global_peak_bytes:
                self._global_peak_bytes = self._global_queued_bytes
            if eof:
                queue.closed = True

            self._update_watermark_state(queue)
            return FeederReceipt(
                chamber_id=chamber_id,
                session_id=queue.config.session_id,
                chunk_seq=seq,
                accepted_bytes=size,
                eof=eof,
                metrics=queue.metrics(),
            )

    def drain_chunks(self, chamber_id: str, max_bytes: int | None = None) -> list[FeederChunk]:
        """Drain queued chunks up to optional max_bytes budget, splitting a chunk if needed."""
        with self._lock:
            queue = self._queues.get(chamber_id)
            if queue is None:
                raise BufferCeilingError(
                    FeederErrorCode.SESSION_UNKNOWN,
                    f"No feeder session registered for chamber {chamber_id}",
                    chamber_id=chamber_id,
                )
            drained: list[FeederChunk] = []
            budget = max_bytes if max_bytes is not None else queue.queued_bytes + 1
            consumed = 0
            while queue.chunks:
                head = queue.chunks[0]
                size = len(head.payload)
                if max_bytes is not None and consumed > 0 and consumed + size > budget:
                    break
                if max_bytes is not None and size > budget - consumed and budget > 0:
                    take = budget - consumed
                    head_part = FeederChunk(
                        chamber_id=head.chamber_id,
                        session_id=head.session_id,
                        chunk_seq=head.chunk_seq,
                        payload=head.payload[:take],
                        eof=False,
                        received_at=head.received_at,
                    )
                    tail_part = FeederChunk(
                        chamber_id=head.chamber_id,
                        session_id=head.session_id,
                        chunk_seq=head.chunk_seq,
                        payload=head.payload[take:],
                        eof=head.eof,
                        received_at=head.received_at,
                    )
                    queue.chunks[0] = tail_part
                    queue.queued_bytes -= take
                    queue.drained_bytes += take
                    self._global_queued_bytes = max(0, self._global_queued_bytes - take)
                    drained.append(head_part)
                    consumed += take
                    break
                popped = queue.chunks.popleft()
                queue.queued_bytes -= size
                queue.drained_bytes += size
                self._global_queued_bytes = max(0, self._global_queued_bytes - size)
                drained.append(popped)
                consumed += size
                if max_bytes is not None and consumed >= budget:
                    break
            self._update_watermark_state(queue)
            return drained

    def discard_buffered(self, chamber_id: str) -> int:
        """Drop unread queued bytes for a chamber (used during abort/quarantine cleanup)."""
        with self._lock:
            queue = self._queues.get(chamber_id)
            if queue is None:
                return 0
            dropped = queue.queued_bytes
            queue.chunks.clear()
            queue.queued_bytes = 0
            self._global_queued_bytes = max(0, self._global_queued_bytes - dropped)
            queue.state = BackpressureState.NORMAL
            return dropped

    def get_metrics(self, chamber_id: str) -> BackpressureMetrics:
        with self._lock:
            queue = self._queues.get(chamber_id)
            if queue is None:
                raise BufferCeilingError(
                    FeederErrorCode.SESSION_UNKNOWN,
                    f"No feeder session registered for chamber {chamber_id}",
                    chamber_id=chamber_id,
                )
            return queue.metrics()

    def global_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "active_chambers": len(self._queues),
                "global_queued_bytes": self._global_queued_bytes,
                "global_buffer_bytes": self.global_buffer_bytes,
                "global_peak_bytes": self._global_peak_bytes,
                "chambers": {cid: q.metrics().to_dict() for cid, q in sorted(self._queues.items())},
            }

    def _update_watermark_state(self, queue: _ChamberQueue) -> None:
        if queue.queued_bytes >= queue.high_bytes():
            if queue.state != BackpressureState.THROTTLED:
                queue.throttle_transitions += 1
            queue.state = BackpressureState.THROTTLED
        elif queue.queued_bytes <= queue.low_bytes():
            queue.state = BackpressureState.NORMAL
