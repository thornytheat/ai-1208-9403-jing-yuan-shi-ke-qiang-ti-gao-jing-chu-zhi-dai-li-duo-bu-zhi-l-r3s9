"""Incremental RFC 3629 UTF-8 decoder with split-invariant offset-0 BOM stripping."""

from __future__ import annotations

from .contracts import DecodeErrorCode, DecodeFault, DecodeStats, DecodedSpan

_BOM_BYTES = b"\xef\xbb\xbf"
_REPLACEMENT = "\ufffd"


class StreamingUtf8Decoder:
    """Decodes arbitrary byte chunks into Unicode text with exact raw byte-offset accounting."""

    def __init__(self, strip_leading_bom: bool = True) -> None:
        self.strip_leading_bom = strip_leading_bom
        self._bytes_consumed: int = 0
        self._chars_emitted: int = 0
        self._bom_checked: bool = False
        self._bom_stripped: bool = False
        self._bom_buffer = bytearray()
        self._pending = bytearray()
        self._pending_start_offset: int = 0
        self._expected_len: int = 0
        self._replacement_count: int = 0
        self._all_faults: list[DecodeFault] = []

    def reset(self) -> None:
        self._bytes_consumed = 0
        self._chars_emitted = 0
        self._bom_checked = False
        self._bom_stripped = False
        self._bom_buffer.clear()
        self._pending.clear()
        self._pending_start_offset = 0
        self._expected_len = 0
        self._replacement_count = 0
        self._all_faults.clear()

    def stats(self) -> DecodeStats:
        return DecodeStats(
            bytes_consumed=self._bytes_consumed,
            chars_emitted=self._chars_emitted,
            bom_stripped=self._bom_stripped,
            replacement_count=self._replacement_count,
            pending_bytes=len(self._pending) + len(self._bom_buffer),
        )

    def faults(self) -> list[DecodeFault]:
        return list(self._all_faults)

    def decode(self, chunk: bytes, eof: bool = False) -> DecodedSpan:
        """Feed raw bytes (possibly 1 byte or empty with eof=True) and return decoded span."""
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError("chunk must be bytes-like")
        raw = bytes(chunk)
        span_start_byte = self._bytes_consumed
        span_start_char = self._chars_emitted
        out_chars: list[str] = []
        span_faults: list[DecodeFault] = []
        bom_stripped_here = False

        idx = 0
        total = len(raw)

        if self.strip_leading_bom and not self._bom_checked:
            while idx < total and not self._bom_checked:
                b = raw[idx]
                expected_bom_byte = _BOM_BYTES[len(self._bom_buffer)]
                if b == expected_bom_byte:
                    self._bom_buffer.append(b)
                    idx += 1
                    self._bytes_consumed += 1
                    if len(self._bom_buffer) == 3:
                        self._bom_buffer.clear()
                        self._bom_checked = True
                        self._bom_stripped = True
                        bom_stripped_here = True
                else:
                    # Partial BOM prefix did not complete; replay buffered bytes through UTF-8 FSM.
                    buffered = bytes(self._bom_buffer)
                    self._bom_buffer.clear()
                    self._bom_checked = True
                    replay_offset = self._bytes_consumed - len(buffered)
                    for pos, prev_b in enumerate(buffered):
                        self._process_byte(prev_b, replay_offset + pos, out_chars, span_faults)
                    break

            if eof and not self._bom_checked:
                buffered = bytes(self._bom_buffer)
                self._bom_buffer.clear()
                self._bom_checked = True
                replay_offset = self._bytes_consumed - len(buffered)
                for pos, prev_b in enumerate(buffered):
                    self._process_byte(prev_b, replay_offset + pos, out_chars, span_faults)

        while idx < total:
            b = raw[idx]
            abs_offset = self._bytes_consumed
            self._bytes_consumed += 1
            idx += 1
            self._process_byte(b, abs_offset, out_chars, span_faults)

        if eof and self._pending:
            self._emit_fault(
                offset=self._pending_start_offset,
                bad_bytes=bytes(self._pending),
                code=DecodeErrorCode.TRUNCATED_EOF,
                reason="truncated_utf8_at_eof",
                out_chars=out_chars,
                span_faults=span_faults,
            )
            self._pending.clear()
            self._expected_len = 0

        text = "".join(out_chars)
        self._chars_emitted += len(text)
        return DecodedSpan(
            text=text,
            start_byte=span_start_byte,
            end_byte=self._bytes_consumed,
            char_start=span_start_char,
            char_end=self._chars_emitted,
            bom_stripped_here=bom_stripped_here,
            faults=tuple(span_faults),
        )

    def _process_byte(
        self,
        byte_val: int,
        abs_offset: int,
        out_chars: list[str],
        span_faults: list[DecodeFault],
    ) -> None:
        if not self._pending:
            self._start_sequence(byte_val, abs_offset, out_chars, span_faults)
            return

        if self._is_valid_continuation(byte_val):
            self._pending.append(byte_val)
            if len(self._pending) == self._expected_len:
                try:
                    decoded = bytes(self._pending).decode("utf-8")
                    out_chars.append(decoded)
                except UnicodeDecodeError:
                    self._emit_fault(
                        offset=self._pending_start_offset,
                        bad_bytes=bytes(self._pending),
                        code=DecodeErrorCode.INVALID_UTF8,
                        reason="utf8_decode_failure",
                        out_chars=out_chars,
                        span_faults=span_faults,
                    )
                self._pending.clear()
                self._expected_len = 0
            return

        # Invalid continuation byte: emit replacement for the incomplete prefix,
        # then re-process the current byte as a fresh start byte.
        code, reason = self._classify_bad_continuation(byte_val)
        self._emit_fault(
            offset=self._pending_start_offset,
            bad_bytes=bytes(self._pending),
            code=code,
            reason=reason,
            out_chars=out_chars,
            span_faults=span_faults,
        )
        self._pending.clear()
        self._expected_len = 0
        self._start_sequence(byte_val, abs_offset, out_chars, span_faults)

    def _start_sequence(
        self,
        byte_val: int,
        abs_offset: int,
        out_chars: list[str],
        span_faults: list[DecodeFault],
    ) -> None:
        if byte_val <= 0x7F:
            out_chars.append(chr(byte_val))
            return
        if 0xC2 <= byte_val <= 0xDF:
            self._pending.append(byte_val)
            self._pending_start_offset = abs_offset
            self._expected_len = 2
            return
        if 0xE0 <= byte_val <= 0xEF:
            self._pending.append(byte_val)
            self._pending_start_offset = abs_offset
            self._expected_len = 3
            return
        if 0xF0 <= byte_val <= 0xF4:
            self._pending.append(byte_val)
            self._pending_start_offset = abs_offset
            self._expected_len = 4
            return

        if byte_val in (0xC0, 0xC1):
            code = DecodeErrorCode.OVERLONG_UTF8
            reason = "overlong_lead_byte"
        elif byte_val >= 0xF5:
            code = DecodeErrorCode.OUT_OF_RANGE
            reason = "lead_byte_above_u10ffff"
        else:
            code = DecodeErrorCode.INVALID_UTF8
            reason = "unexpected_continuation_byte"
        self._emit_fault(
            offset=abs_offset,
            bad_bytes=bytes([byte_val]),
            code=code,
            reason=reason,
            out_chars=out_chars,
            span_faults=span_faults,
        )

    def _is_valid_continuation(self, byte_val: int) -> bool:
        if not (0x80 <= byte_val <= 0xBF):
            return False
        if len(self._pending) == 1:
            lead = self._pending[0]
            if lead == 0xE0 and byte_val < 0xA0:
                return False
            if lead == 0xED and byte_val > 0x9F:
                return False
            if lead == 0xF0 and byte_val < 0x90:
                return False
            if lead == 0xF4 and byte_val > 0x8F:
                return False
        return True

    def _classify_bad_continuation(self, byte_val: int) -> tuple[DecodeErrorCode, str]:
        if len(self._pending) == 1:
            lead = self._pending[0]
            if lead == 0xE0 and 0x80 <= byte_val < 0xA0:
                return DecodeErrorCode.OVERLONG_UTF8, "overlong_3byte_sequence"
            if lead == 0xED and 0xA0 <= byte_val <= 0xBF:
                return DecodeErrorCode.SURROGATE_UTF8, "utf16_surrogate_codepoint"
            if lead == 0xF0 and 0x80 <= byte_val < 0x90:
                return DecodeErrorCode.OVERLONG_UTF8, "overlong_4byte_sequence"
            if lead == 0xF4 and 0x90 <= byte_val <= 0xBF:
                return DecodeErrorCode.OUT_OF_RANGE, "codepoint_above_u10ffff"
        return DecodeErrorCode.INVALID_UTF8, "invalid_continuation_byte"

    def _emit_fault(
        self,
        offset: int,
        bad_bytes: bytes,
        code: DecodeErrorCode,
        reason: str,
        out_chars: list[str],
        span_faults: list[DecodeFault],
    ) -> None:
        fault = DecodeFault(offset=offset, raw_hex=bad_bytes.hex(), code=code, reason=reason)
        self._replacement_count += 1
        self._all_faults.append(fault)
        span_faults.append(fault)
        out_chars.append(_REPLACEMENT)
