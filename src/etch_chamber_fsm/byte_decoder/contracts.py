"""Contracts for streaming UTF-8 decoding, BOM handling, and byte-offset tracking."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class DecodeErrorCode(str, Enum):
    INVALID_UTF8 = "DECODE_INVALID_UTF8"
    OVERLONG_UTF8 = "DECODE_OVERLONG_UTF8"
    SURROGATE_UTF8 = "DECODE_SURROGATE_UTF8"
    OUT_OF_RANGE = "DECODE_OUT_OF_RANGE"
    TRUNCATED_EOF = "DECODE_TRUNCATED_EOF"


@dataclass(frozen=True)
class DecodeFault:
    offset: int
    raw_hex: str
    code: DecodeErrorCode
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "raw_hex": self.raw_hex,
            "code": self.code.value,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class DecodedSpan:
    text: str
    start_byte: int
    end_byte: int
    char_start: int
    char_end: int
    bom_stripped_here: bool = False
    faults: tuple[DecodeFault, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "start_byte": self.start_byte,
            "end_byte": self.end_byte,
            "char_start": self.char_start,
            "char_end": self.char_end,
            "bom_stripped_here": self.bom_stripped_here,
            "faults": [f.to_dict() for f in self.faults],
        }


@dataclass(frozen=True)
class DecodeStats:
    bytes_consumed: int
    chars_emitted: int
    bom_stripped: bool
    replacement_count: int
    pending_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "bytes_consumed": self.bytes_consumed,
            "chars_emitted": self.chars_emitted,
            "bom_stripped": self.bom_stripped,
            "replacement_count": self.replacement_count,
            "pending_bytes": self.pending_bytes,
        }
