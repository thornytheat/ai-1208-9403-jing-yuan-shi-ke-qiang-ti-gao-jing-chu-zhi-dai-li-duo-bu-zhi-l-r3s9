# Architecture & Design

## System Overview

`etch_chamber_fsm` processes streaming multi-step wafer dry-etch chamber alarm remediation commands in a strict directed acyclic pipeline:

```text
raw bytes
  -> chamber_feeder   (session queues, byte ceilings, watermark backpressure)
  -> byte_decoder     (incremental UTF-8 & offset-0 BOM decoder, fault recovery)
  -> recipe_scanner   (character-level frame lexer, bounded token buffer)
  -> interlock_fsm    (phase ordering, seq continuity, nesting depth, revision check)
  -> privilege_fence  (telemetry early-emit vs buffered interlock & RF/gas override guard)
  -> fault_trap       (quarantine record, deterministic resync, chamber freeze)
  -> fab_checkpoint   (SQLite WAL policy versions, optimistic locks, idempotent commits)
```

`etch_chamber_fsm.runtime` wires these modules together per chamber session, while `step_benchmark` exercises the public facades of all seven operational modules to verify split invariance, throughput, memory bounds, and adversarial recovery.

## Dependency Graph

The eight domain packages form a strict acyclic dependency graph:

1. Layer 0 (no internal cross-module dependencies):
   - `fab_checkpoint`
   - `chamber_feeder`
   - `byte_decoder`
2. Layer 1:
   - `recipe_scanner` -> `byte_decoder.contracts`
3. Layer 2:
   - `interlock_fsm` -> `recipe_scanner.contracts`, `fab_checkpoint.contracts`
4. Layer 3:
   - `privilege_fence` -> `interlock_fsm.contracts`, `fab_checkpoint.contracts`
5. Layer 4:
   - `fault_trap` -> `recipe_scanner.contracts`, `interlock_fsm.contracts`, `privilege_fence.contracts`, `fab_checkpoint.contracts`, `fab_checkpoint.service`
6. Layer 5:
   - `step_benchmark` -> public facades (`__init__`, `contracts`, `service`) of the operational packages.

## State and Version Propagation

1. `fab_checkpoint` owns monotonic `policy_version` entries and per-chamber optimistic `lock_revision` rows in SQLite WAL mode.
2. Opening a chamber session binds the session's `interlock_fsm` and `privilege_fence` to the current `RecipePolicyVersion` and acquired `lock_revision`.
3. Before committing any mutating step, `runtime` verifies that the live policy version and chamber lock revision in `fab_checkpoint` still match the session's bound version.
4. When `POST /api/v1/policies/activate` installs a stricter safety envelope or an `<<ABORT>>` / critical violation occurs, `fab_checkpoint` advances the policy version or freezes the chamber lock revision. In-flight sessions carrying stale revisions are immediately routed through `fault_trap`, quarantined, and prevented from mutating committed chamber state.

## Streaming Split Invariance

- `byte_decoder` buffers only incomplete multi-byte UTF-8 lead/continuation bytes (at most 3 bytes) across chunk boundaries and resolves leading BOM solely at byte offset 0.
- `recipe_scanner` operates strictly one decoded codepoint at a time with explicit lexer states (`TEXT`, `TAG_OPEN`, `HEADER_BODY`, `PARAM_KEY`, `PARAM_VAL_QUOTED`, `PARAM_ESCAPE`, `COMMENT_LINE`, `COMMENT_XML`), ensuring no delimiter or escape sequence depends on chunk alignment.
- `interlock_fsm` accumulates open frames on an explicit bounded stack until `<<END>>` arrives; read-only telemetry lines and read-only inspection frames may early-emit through `privilege_fence`, whereas process-mutating frames remain buffered until complete and authorized.

## Persistence and Concurrency

- SQLite runs with `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, and `PRAGMA busy_timeout=5000`.
- Step commits enforce `UNIQUE(chamber_id, session_id, seq)` with a SHA-256 payload digest so replaying an identical step returns an idempotent acknowledgement while replaying the same sequence number with altered parameters raises a conflict error.
- Chamber state mutations check `WHERE chamber_id = ? AND lock_revision = ?` atomically inside a transaction so stale sessions cannot overwrite newer lock holders.
