"""Streaming UTF-8 and offset-0 BOM boundary decoder with safe fault recovery."""

from .contracts import (
    DecodeErrorCode,
    DecodeFault,
    DecodeStats,
    DecodedSpan,
)
from .service import StreamingUtf8Decoder

__all__ = [
    "DecodeErrorCode",
    "DecodeFault",
    "DecodeStats",
    "DecodedSpan",
    "StreamingUtf8Decoder",
]
