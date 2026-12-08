"""Contracts for the streaming wafer-etch recipe frame lexer."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ScannerErrorCode(str, Enum):
    TOKEN_OVERFLOW = "SCAN_TOKEN_OVERFLOW"
    MALFORMED_TAG = "SCAN_MALFORMED_TAG"
    UNCLOSED_FRAME = "SCAN_UNCLOSED_FRAME"
    INVALID_ATTRS = "SCAN_INVALID_ATTRS"


class ScannerState(str, Enum):
    TEXT = "TEXT"
    LT_SEEN = "LT_SEEN"
    BANG_SEEN = "BANG_SEEN"
    BANG_DASH_SEEN = "BANG_DASH_SEEN"
    XML_COMMENT = "XML_COMMENT"
    LINE_COMMENT = "LINE_COMMENT"
    TELEMETRY_LINE = "TELEMETRY_LINE"
    DOUBLE_FRAME = "DOUBLE_FRAME"
    SINGLE_TAG = "SINGLE_TAG"


class TokenKind(str, Enum):
    STEP_OPEN = "STEP_OPEN"
    STEP_END = "STEP_END"
    ABORT_FRAME = "ABORT_FRAME"
    PARAM_TAG = "PARAM_TAG"
    TELEMETRY_LINE = "TELEMETRY_LINE"
    COMMENT = "COMMENT"
    SCAN_ERROR = "SCAN_ERROR"


@dataclass(frozen=True)
class ScannerConfig:
    max_token_bytes: int = 4096
    max_attrs_per_tag: int = 32

    def validate(self) -> None:
        if self.max_token_bytes < 64:
            raise ValueError("max_token_bytes must be >= 64")
        if self.max_attrs_per_tag < 1:
            raise ValueError("max_attrs_per_tag must be >= 1")


@dataclass(frozen=True)
class ScanToken:
    kind: TokenKind
    attrs: dict[str, str] = field(default_factory=dict)
    text: str = ""
    raw: str = ""
    start_char: int = 0
    end_char: int = 0
    error_code: ScannerErrorCode | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "attrs": dict(self.attrs),
            "text": self.text,
            "raw": self.raw,
            "start_char": self.start_char,
            "end_char": self.end_char,
            "error_code": self.error_code.value if self.error_code else None,
        }
