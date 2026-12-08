"""Character-by-character incremental lexer for nested chamber remediation frames."""

from __future__ import annotations

from typing import Any

from etch_chamber_fsm.byte_decoder.contracts import DecodedSpan

from .contracts import ScanToken, ScannerConfig, ScannerErrorCode, ScannerState, TokenKind

_ESCAPE_MAP = {
    '"': '"',
    "'": "'",
    "\\": "\\",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}


class RecipeFrameScanner:
    """Split-invariant incremental lexer with bounded per-token memory ceiling."""

    def __init__(self, config: ScannerConfig | None = None) -> None:
        self.config = config or ScannerConfig()
        self.config.validate()
        self._state = ScannerState.TEXT
        self._buf: list[str] = []
        self._buf_bytes: int = 0
        self._token_start_char: int = 0
        self._char_cursor: int = 0
        self._at_line_start: bool = True
        self._quote_char: str | None = None
        self._escape_next: bool = False
        self._gt_pending: bool = False
        self._dash_count: int = 0
        self._tokens_emitted: int = 0
        self._errors_emitted: int = 0

    @property
    def state(self) -> ScannerState:
        return self._state

    def stats(self) -> dict[str, Any]:
        return {
            "state": self._state.value,
            "buffered_bytes": self._buf_bytes,
            "char_cursor": self._char_cursor,
            "tokens_emitted": self._tokens_emitted,
            "errors_emitted": self._errors_emitted,
        }

    def reset(self) -> None:
        self._state = ScannerState.TEXT
        self._buf.clear()
        self._buf_bytes = 0
        self._token_start_char = 0
        self._char_cursor = 0
        self._at_line_start = True
        self._quote_char = None
        self._escape_next = False
        self._gt_pending = False
        self._dash_count = 0
        self._tokens_emitted = 0
        self._errors_emitted = 0

    def resync_to_text(self) -> None:
        """Clear partial token buffers and return cleanly to TEXT state."""
        self._state = ScannerState.TEXT
        self._buf.clear()
        self._buf_bytes = 0
        self._quote_char = None
        self._escape_next = False
        self._gt_pending = False
        self._dash_count = 0
        self._at_line_start = True

    def feed_span(self, span: DecodedSpan, eof: bool = False) -> list[ScanToken]:
        return self.feed_text(span.text, eof=eof)

    def feed_text(self, text: str, eof: bool = False) -> list[ScanToken]:
        tokens: list[ScanToken] = []
        for ch in text:
            pos = self._char_cursor
            self._char_cursor += 1
            self._step_char(ch, pos, tokens)
        if eof:
            self._finalize_eof(tokens)
        return tokens

    def _append_buf(self, ch: str, pos: int, tokens: list[ScanToken]) -> bool:
        char_len = len(ch.encode("utf-8"))
        if self._buf_bytes + char_len > self.config.max_token_bytes:
            excerpt = "".join(self._buf)[:120]
            self._emit_error(
                tokens,
                ScannerErrorCode.TOKEN_OVERFLOW,
                f"token exceeded max_token_bytes={self.config.max_token_bytes}",
                raw=excerpt,
                end_char=pos + 1,
            )
            self.resync_to_text()
            return False
        self._buf.append(ch)
        self._buf_bytes += char_len
        return True

    def _emit_token(self, tokens: list[ScanToken], token: ScanToken) -> None:
        tokens.append(token)
        self._tokens_emitted += 1
        if token.kind == TokenKind.SCAN_ERROR:
            self._errors_emitted += 1

    def _emit_error(
        self,
        tokens: list[ScanToken],
        code: ScannerErrorCode,
        message: str,
        raw: str,
        end_char: int,
    ) -> None:
        self._emit_token(
            tokens,
            ScanToken(
                kind=TokenKind.SCAN_ERROR,
                text=message,
                raw=raw[:160],
                start_char=self._token_start_char,
                end_char=end_char,
                error_code=code,
            ),
        )

    def _step_char(self, ch: str, pos: int, tokens: list[ScanToken]) -> None:
        if self._state == ScannerState.TEXT:
            self._handle_text(ch, pos)
            return
        if self._state == ScannerState.LT_SEEN:
            self._handle_lt_seen(ch, pos, tokens)
            return
        if self._state == ScannerState.BANG_SEEN:
            if ch == "-":
                self._state = ScannerState.BANG_DASH_SEEN
            else:
                self._emit_error(tokens, ScannerErrorCode.MALFORMED_TAG, "expected '<!--' comment", f"<!{ch}", pos + 1)
                self.resync_to_text()
            return
        if self._state == ScannerState.BANG_DASH_SEEN:
            if ch == "-":
                self._state = ScannerState.XML_COMMENT
                self._buf.clear()
                self._buf_bytes = 0
                self._dash_count = 0
            else:
                self._emit_error(tokens, ScannerErrorCode.MALFORMED_TAG, "expected '<!--' comment", f"<!-{ch}", pos + 1)
                self.resync_to_text()
            return
        if self._state == ScannerState.XML_COMMENT:
            self._handle_xml_comment(ch, pos, tokens)
            return
        if self._state == ScannerState.LINE_COMMENT:
            self._handle_line_comment(ch, pos, tokens)
            return
        if self._state == ScannerState.TELEMETRY_LINE:
            self._handle_telemetry_line(ch, pos, tokens)
            return
        if self._state == ScannerState.DOUBLE_FRAME:
            self._handle_double_frame(ch, pos, tokens)
            return
        if self._state == ScannerState.SINGLE_TAG:
            self._handle_single_tag(ch, pos, tokens)

    def _handle_text(self, ch: str, pos: int) -> None:
        if ch == "<":
            self._state = ScannerState.LT_SEEN
            self._token_start_char = pos
            self._buf.clear()
            self._buf_bytes = 0
            self._at_line_start = False
            return
        if ch == "\n":
            self._at_line_start = True
            return
        if ch in (" ", "\t", "\r"):
            return
        if self._at_line_start and ch == "#":
            self._state = ScannerState.LINE_COMMENT
            self._token_start_char = pos
            self._buf.clear()
            self._buf_bytes = 0
            self._at_line_start = False
            return
        if self._at_line_start and ch == "@":
            self._state = ScannerState.TELEMETRY_LINE
            self._token_start_char = pos
            self._buf = ["@"]
            self._buf_bytes = 1
            self._at_line_start = False
            return
        self._at_line_start = False

    def _handle_lt_seen(self, ch: str, pos: int, tokens: list[ScanToken]) -> None:
        if ch == "<":
            self._state = ScannerState.DOUBLE_FRAME
            self._buf.clear()
            self._buf_bytes = 0
            self._quote_char = None
            self._escape_next = False
            self._gt_pending = False
            return
        if ch == "!":
            self._state = ScannerState.BANG_SEEN
            return
        if ch.isalpha() or ch == "_":
            self._state = ScannerState.SINGLE_TAG
            self._buf = [ch]
            self._buf_bytes = len(ch.encode("utf-8"))
            self._quote_char = None
            self._escape_next = False
            return
        self._emit_error(tokens, ScannerErrorCode.MALFORMED_TAG, f"unexpected char after '<': {ch!r}", f"<{ch}", pos + 1)
        self.resync_to_text()
        if ch == "<":
            self._handle_text(ch, pos)
        elif ch == "\n":
            self._at_line_start = True

    def _handle_xml_comment(self, ch: str, pos: int, tokens: list[ScanToken]) -> None:
        if ch == ">" and self._dash_count >= 2:
            raw_comment = "".join(self._buf)
            body = raw_comment[:-2].strip() if len(raw_comment) >= 2 else ""
            self._emit_token(
                tokens,
                ScanToken(
                    kind=TokenKind.COMMENT,
                    text=body,
                    raw=f"<!--{raw_comment}>",
                    start_char=self._token_start_char,
                    end_char=pos + 1,
                ),
            )
            self.resync_to_text()
            self._at_line_start = False
            return
        if not self._append_buf(ch, pos, tokens):
            return
        if ch == "-":
            self._dash_count += 1
        else:
            self._dash_count = 0

    def _handle_line_comment(self, ch: str, pos: int, tokens: list[ScanToken]) -> None:
        if ch == "\n":
            body = "".join(self._buf).strip()
            self._emit_token(
                tokens,
                ScanToken(
                    kind=TokenKind.COMMENT,
                    text=body,
                    raw="#" + "".join(self._buf),
                    start_char=self._token_start_char,
                    end_char=pos,
                ),
            )
            self.resync_to_text()
            self._at_line_start = True
            return
        if ch != "\r":
            self._append_buf(ch, pos, tokens)

    def _handle_telemetry_line(self, ch: str, pos: int, tokens: list[ScanToken]) -> None:
        if ch == "\n":
            line = "".join(self._buf).strip()
            self._emit_telemetry(line, pos, tokens)
            self.resync_to_text()
            self._at_line_start = True
            return
        if ch != "\r":
            self._append_buf(ch, pos, tokens)

    def _handle_double_frame(self, ch: str, pos: int, tokens: list[ScanToken]) -> None:
        if self._quote_char is not None:
            if self._escape_next:
                self._escape_next = False
                self._append_buf(ch, pos, tokens)
                return
            if ch == "\\":
                self._escape_next = True
                self._append_buf(ch, pos, tokens)
                return
            if ch == self._quote_char:
                self._quote_char = None
            self._append_buf(ch, pos, tokens)
            return

        if self._gt_pending:
            if ch == ">":
                body = "".join(self._buf).strip()
                self._emit_double_frame(body, pos + 1, tokens)
                self.resync_to_text()
                self._at_line_start = False
                return
            self._gt_pending = False
            if not self._append_buf(">", pos, tokens):
                return

        if ch in ('"', "'"):
            self._quote_char = ch
            self._append_buf(ch, pos, tokens)
            return
        if ch == ">":
            self._gt_pending = True
            return
        self._append_buf(ch, pos, tokens)

    def _handle_single_tag(self, ch: str, pos: int, tokens: list[ScanToken]) -> None:
        if self._quote_char is not None:
            if self._escape_next:
                self._escape_next = False
                self._append_buf(ch, pos, tokens)
                return
            if ch == "\\":
                self._escape_next = True
                self._append_buf(ch, pos, tokens)
                return
            if ch == self._quote_char:
                self._quote_char = None
            self._append_buf(ch, pos, tokens)
            return

        if ch in ('"', "'"):
            self._quote_char = ch
            self._append_buf(ch, pos, tokens)
            return
        if ch == ">":
            body = "".join(self._buf).strip()
            self._emit_single_tag(body, pos + 1, tokens)
            self.resync_to_text()
            self._at_line_start = False
            return
        self._append_buf(ch, pos, tokens)

    def _finalize_eof(self, tokens: list[ScanToken]) -> None:
        if self._state == ScannerState.TEXT:
            return
        if self._state == ScannerState.LINE_COMMENT:
            body = "".join(self._buf).strip()
            self._emit_token(
                tokens,
                ScanToken(
                    kind=TokenKind.COMMENT,
                    text=body,
                    raw="#" + "".join(self._buf),
                    start_char=self._token_start_char,
                    end_char=self._char_cursor,
                ),
            )
            self.resync_to_text()
            return
        if self._state == ScannerState.TELEMETRY_LINE:
            line = "".join(self._buf).strip()
            self._emit_telemetry(line, self._char_cursor, tokens)
            self.resync_to_text()
            return
        excerpt = "".join(self._buf)[:120]
        self._emit_error(
            tokens,
            ScannerErrorCode.UNCLOSED_FRAME,
            f"unclosed {self._state.value} reached EOF",
            raw=excerpt,
            end_char=self._char_cursor,
        )
        self.resync_to_text()

    def _emit_telemetry(self, line: str, end_char: int, tokens: list[ScanToken]) -> None:
        parts = line.split(None, 1)
        head = parts[0].upper() if parts else ""
        if head != "@TELEMETRY":
            self._emit_error(
                tokens,
                ScannerErrorCode.MALFORMED_TAG,
                f"unknown line directive {head!r}",
                raw=line,
                end_char=end_char,
            )
            return
        attr_str = parts[1] if len(parts) > 1 else ""
        attrs, err = self._parse_attrs(attr_str)
        if err is not None:
            self._emit_error(tokens, ScannerErrorCode.INVALID_ATTRS, err, raw=line, end_char=end_char)
            return
        self._emit_token(
            tokens,
            ScanToken(
                kind=TokenKind.TELEMETRY_LINE,
                attrs=attrs,
                text=attr_str,
                raw=line,
                start_char=self._token_start_char,
                end_char=end_char,
            ),
        )

    def _emit_double_frame(self, body: str, end_char: int, tokens: list[ScanToken]) -> None:
        if not body:
            self._emit_error(tokens, ScannerErrorCode.MALFORMED_TAG, "empty <<>> frame", raw="<<>>", end_char=end_char)
            return
        parts = body.split(None, 1)
        keyword = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""
        attrs, err = self._parse_attrs(rest)
        if err is not None:
            self._emit_error(tokens, ScannerErrorCode.INVALID_ATTRS, err, raw=f"<<{body}>>", end_char=end_char)
            return
        if keyword == "STEP":
            kind = TokenKind.STEP_OPEN
        elif keyword == "END":
            kind = TokenKind.STEP_END
        elif keyword == "ABORT":
            kind = TokenKind.ABORT_FRAME
        else:
            self._emit_error(
                tokens,
                ScannerErrorCode.MALFORMED_TAG,
                f"unknown frame directive {keyword!r}",
                raw=f"<<{body}>>",
                end_char=end_char,
            )
            return
        self._emit_token(
            tokens,
            ScanToken(
                kind=kind,
                attrs=attrs,
                text=keyword,
                raw=f"<<{body}>>",
                start_char=self._token_start_char,
                end_char=end_char,
            ),
        )

    def _emit_single_tag(self, body: str, end_char: int, tokens: list[ScanToken]) -> None:
        trimmed = body[:-1].strip() if body.endswith("/") else body
        parts = trimmed.split(None, 1)
        tag = parts[0].lower() if parts else ""
        if tag != "param":
            self._emit_error(
                tokens,
                ScannerErrorCode.MALFORMED_TAG,
                f"unsupported single tag <{tag}>",
                raw=f"<{body}>",
                end_char=end_char,
            )
            return
        rest = parts[1] if len(parts) > 1 else ""
        attrs, err = self._parse_attrs(rest)
        if err is not None:
            self._emit_error(tokens, ScannerErrorCode.INVALID_ATTRS, err, raw=f"<{body}>", end_char=end_char)
            return
        if not attrs:
            self._emit_error(
                tokens,
                ScannerErrorCode.INVALID_ATTRS,
                "<param> tag requires at least one key=value attribute",
                raw=f"<{body}>",
                end_char=end_char,
            )
            return
        self._emit_token(
            tokens,
            ScanToken(
                kind=TokenKind.PARAM_TAG,
                attrs=attrs,
                text="param",
                raw=f"<{body}>",
                start_char=self._token_start_char,
                end_char=end_char,
            ),
        )

    def _parse_attrs(self, text: str) -> tuple[dict[str, str], str | None]:
        """Parse key=value or key=\"escaped \\\"val\\\"\" pairs deterministically."""
        attrs: dict[str, str] = {}
        n = len(text)
        i = 0
        while i < n:
            while i < n and text[i].isspace():
                i += 1
            if i >= n:
                break
            key_start = i
            while i < n and (text[i].isalnum() or text[i] in ("_", "-", ".")):
                i += 1
            key = text[key_start:i]
            if not key:
                return {}, f"invalid attribute key near {text[key_start:key_start + 16]!r}"
            while i < n and text[i].isspace():
                i += 1
            if i >= n or text[i] != "=":
                return {}, f"expected '=' after attribute key {key!r}"
            i += 1
            while i < n and text[i].isspace():
                i += 1
            if i >= n:
                return {}, f"missing value for attribute {key!r}"

            if text[i] in ('"', "'"):
                quote = text[i]
                i += 1
                val_chars: list[str] = []
                closed = False
                while i < n:
                    ch = text[i]
                    i += 1
                    if ch == "\\":
                        if i >= n:
                            return {}, f"dangling escape in attribute {key!r}"
                        nxt = text[i]
                        i += 1
                        val_chars.append(_ESCAPE_MAP.get(nxt, nxt))
                    elif ch == quote:
                        closed = True
                        break
                    else:
                        val_chars.append(ch)
                if not closed:
                    return {}, f"unclosed quote in attribute {key!r}"
                val = "".join(val_chars)
            else:
                val_start = i
                while i < n and not text[i].isspace():
                    i += 1
                val = text[val_start:i]

            attrs[key] = val
            if len(attrs) > self.config.max_attrs_per_tag:
                return {}, f"attribute count exceeded limit {self.config.max_attrs_per_tag}"
        return attrs, None
