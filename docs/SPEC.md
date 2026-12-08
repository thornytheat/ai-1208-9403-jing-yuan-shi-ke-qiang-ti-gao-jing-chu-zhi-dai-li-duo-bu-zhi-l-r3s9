# Protocol & Interface Specification

## Wire Frame Grammar

Streams consist of UTF-8 text (optional leading BOM `EF BB BF` at byte offset 0) containing interleaved telemetry advisories, comments, and structured command frames:

```text
@TELEMETRY key=value ...
# single-line comment
<!-- inline xml-style comment -->
<<STEP seq=<positive-int> op=<operation> [chamber=<id>] [role=<role>]>>
  <param key="value" other_key="escaped \"quote\"">
  [nested <<STEP ...>> ... <<END>> up to policy.max_nesting_depth]
<<END>>
<<ABORT reason="...">>
```

### Supported Operations

- Read-only telemetry operations: `inspect`, `read_sensor`, `snapshot`
  - Permitted in `IDLE`, `PURGED`, `STABILIZED`, `RAMPED`, `VENTED` phases.
  - Eligible for `EARLY_EMIT` when `policy.allow_telemetry_early_emit` is true and the chamber is not frozen.
- Process-mutating operations (buffered until `<<END>>` and interlock validation):
  - `purge`: allowed from `IDLE` or `VENTED`; transitions phase to `PURGED`.
  - `stabilize`: allowed from `PURGED` or `RAMPED`; transitions phase to `STABILIZED`.
  - `ramp`: allowed from `STABILIZED`; transitions phase to `RAMPED`.
  - `vent`: allowed from `PURGED`, `STABILIZED`, or `RAMPED`; transitions phase to `VENTED`.
- Control operation:
  - `abort` (`<<ABORT ...>>`): immediately transitions chamber to `ABORTED`, freezes lock in `fab_checkpoint`, and quarantines in-flight frames.

## Safety Envelope & Authorization Rules

| Parameter / Attribute | Validation Rule |
| --- | --- |
| `rf_watts` | Finite number, `>= 0`. Exceeding `policy.max_rf_watts` or setting `override_rf=true` requires role `maintenance_lead` and valid `maintenance_token`. |
| `gas_sccm` | Finite number, `>= 0`. Exceeding `policy.max_gas_sccm` or setting `override_gas=true` requires role `maintenance_lead` and valid `maintenance_token`. |
| `gas` | Hazardous etch gases (`Cl2`, `BCl3`, `SF6`, `HBr`) require role in `{process_eng, maintenance_lead}` and cannot be used by `observer` or `operator` during `ramp`. |
| `pressure_mtorr` | Finite number within `[policy.min_pressure_mtorr, policy.max_pressure_mtorr]`. |
| `seq` | Strictly monotonic per session (`expected_seq = last_seq + 1`). |
| Nesting depth | `1 <= depth <= policy.max_nesting_depth`. |

## Typed Error Codes

- `FEED_BUFFER_CEILING`: Per-chamber or global unread byte limit exceeded.
- `DECODE_INVALID_UTF8`: Invalid, overlong, surrogate, or truncated UTF-8 byte sequence replaced with U+FFFD.
- `SCAN_TOKEN_OVERFLOW`: Single tag, key, value, or comment exceeded `max_token_bytes`.
- `SCAN_MALFORMED_TAG`: Unrecognized or syntax-invalid frame header or `<param>` tag.
- `SCAN_UNCLOSED_FRAME`: EOF reached while inside an open quote, tag, or `<<STEP>>` frame.
- `FSM_ILLEGAL_TRANSITION`: Operation disallowed from current chamber phase.
- `FSM_SEQ_DISCONTINUITY`: Sequence number gap, duplicate, or out-of-order value.
- `FSM_NESTING_OVERFLOW`: Nested step depth exceeded `policy.max_nesting_depth`.
- `FSM_UNBALANCED_END`: `<<END>>` encountered without matching open `<<STEP>>`.
- `FSM_INVALID_PARAM`: Non-numeric, NaN/Inf, negative, or out-of-bounds parameter value.
- `PRIV_UNAUTHORIZED_ROLE`: Principal role lacks permission for the operation or hazardous gas.
- `PRIV_OVERRIDE_BLOCKED`: Unauthorized RF power or gas flow override blocked.
- `PRIV_CHAMBER_FROZEN`: Chamber lock is frozen or operation is in `policy.frozen_ops`.
- `CHK_STALE_REVISION`: Session policy version or optimistic lock revision no longer matches `fab_checkpoint`.
- `CHK_IDEMPOTENCY_CONFLICT`: Replayed `(chamber_id, session_id, seq)` carries a different payload hash.

## CLI Contract

- `python3 -m etch_chamber_fsm.cli demo`: Executes the fixture two-chamber remediation workload and prints JSON summary.
- `python3 -m etch_chamber_fsm.cli bench [--chunks N] [--seed S]`: Measures throughput, latency percentiles, and `tracemalloc` peak memory and prints JSON metrics.
- `python3 -m etch_chamber_fsm.cli fuzz [--seed S] [--cases N]`: Runs split-invariance checks and adversarial malformed/escalation stream fuzzing and prints JSON report.
- `python3 -m etch_chamber_fsm.cli serve [--host H] [--port P]`: Starts the threaded HTTP API server.

## HTTP API Contract

- `GET /healthz` -> `200 OK` JSON `{status, active_policy_version, data_dir}`
- `GET /routes` -> `200 OK` JSON `{routes: [...]}`
- `POST /api/v1/chambers/sessions` -> `201 Created` JSON `{chamber_id, session_id, policy_version, lock_revision, phase}`
- `POST /api/v1/chambers/<chamber_id>/stream` -> `200 OK` JSON `{accepted_bytes, backpressure, early_emitted, committed_steps, quarantined, phase, lock_revision}`
- `GET /api/v1/chambers/<chamber_id>/actions` -> `200 OK` JSON `{chamber_id, lock_state, committed_actions, telemetry_events, quarantine_records}`
- `POST /api/v1/policies/activate` -> `200 OK` JSON `{policy_version, freeze_chambers, affected_chambers}`
