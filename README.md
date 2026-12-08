> 本地环境准备见 [RUNNING.md](RUNNING.md)。当前执行环境不提供 Docker，不要先尝试 `docker compose`。

# etch-chamber-fsm

Wafer dry-etch chamber alarm remediation streaming instruction parser, interlock finite state machine, and privilege enforcement service built strictly on the Python 3.11 standard library.

## Scope

Dry-etch chamber remediation agents emit multi-step framed tool commands (`<<STEP seq=... op=...>> ... <param ...> ... <<END>>`) interleaved with read-only telemetry lines over chunked byte streams. `etch_chamber_fsm` parses arbitrary chunk boundaries identically, enforces process interlock ordering (`purge -> stabilize -> ramp -> vent`), gates RF/gas overrides against active policy versions and operator privileges, isolates malformed or unauthorized frames without stalling subsequent alerts, and persists optimistic chamber lock revisions and idempotent step commits in SQLite WAL storage.

## Module Layout

- `etch_chamber_fsm.chamber_feeder`: Multi-chamber session intake queues with per-chamber and global byte ceilings and watermark backpressure tracking.
- `etch_chamber_fsm.byte_decoder`: Streaming UTF-8 decoder with offset-0 BOM stripping, exact byte-offset tracking, and malformed sequence recovery.
- `etch_chamber_fsm.recipe_scanner`: Incremental character state-machine lexer for nested `<<STEP>>`/`<<END>>`/`<<ABORT>>` frames, `<param>` attributes, escaped quotes, comments, and bounded token buffers.
- `etch_chamber_fsm.interlock_fsm`: Process phase state machine enforcing `purge -> stabilize -> ramp -> vent` transitions, sequence continuity, nesting depth, and policy/lock revision checks.
- `etch_chamber_fsm.privilege_fence`: Authorization and safety envelope arbiter deciding early telemetry emission versus buffered interlock gating and blocking unauthorized RF/gas overrides.
- `etch_chamber_fsm.fault_trap`: Quarantine and deterministic resynchronization controller isolating truncated frames, protocol errors, and privilege violations while keeping later chamber alerts parseable.
- `etch_chamber_fsm.fab_checkpoint`: SQLite WAL persistence for recipe policy versions, optimistic chamber lock revisions, idempotent step commits, violation audit records, and rollback freezes.
- `etch_chamber_fsm.step_benchmark`: Split-invariance verifier (whole vs 1-byte vs random cuts), throughput and `tracemalloc` memory benchmark, and adversarial frame fuzzer.

## Quick Start

```bash
export PYTHONPATH=src
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 -m etch_chamber_fsm.cli demo
python3 -m etch_chamber_fsm.cli bench --chunks 1500
python3 -m etch_chamber_fsm.cli fuzz --seed 42
python3 -m etch_chamber_fsm.cli serve --host 0.0.0.0 --port 8000
```

## HTTP API

- `GET /healthz`: Liveness and active policy/storage status.
- `GET /routes`: Enumerates registered HTTP endpoints.
- `POST /api/v1/chambers/sessions`: Opens or refreshes a chamber remediation session and acquires an optimistic chamber lock revision.
- `POST /api/v1/chambers/<chamber_id>/stream`: Streams a base64 or UTF-8 chunk into the chamber FSM pipeline with optional `eof` flush.
- `GET /api/v1/chambers/<chamber_id>/actions`: Returns committed action queue, early-emitted telemetry, quarantined violations, and chamber lock state.
- `POST /api/v1/policies/activate`: Activates a new recipe safety policy version and optionally freezes or bumps chamber lock revisions.

## Container Run

```bash
docker compose up -d --build
curl -fsS http://127.0.0.1:18302/healthz
```
