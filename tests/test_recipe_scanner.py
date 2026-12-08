"""Unit tests for recipe_scanner incremental character lexer."""

from __future__ import annotations

import unittest

from etch_chamber_fsm.recipe_scanner import (
    RecipeFrameScanner,
    ScannerConfig,
    ScannerErrorCode,
    TokenKind,
)


class TestRecipeScanner(unittest.TestCase):
    def test_whole_vs_single_char_split_invariance(self) -> None:
        stream = (
            "@TELEMETRY chamber=CH-01 alarm=RF_HIGH\n"
            "# leading comment\n"
            '<<STEP seq=1 op=purge chamber=CH-01>>\n'
            '  <!-- inline xml comment -->\n'
            '  <param gas="N2" note="escaped \\"quote\\" and \\\\ slash" gas_sccm=180>\n'
            "<<END>>\n"
        )
        whole = RecipeFrameScanner().feed_text(stream, eof=True)
        step_scanner = RecipeFrameScanner()
        stepped = []
        for idx, ch in enumerate(stream):
            stepped.extend(step_scanner.feed_text(ch, eof=(idx == len(stream) - 1)))

        self.assertEqual([t.to_dict() for t in whole], [t.to_dict() for t in stepped])
        kinds = [t.kind for t in whole]
        self.assertEqual(
            kinds,
            [
                TokenKind.TELEMETRY_LINE,
                TokenKind.COMMENT,
                TokenKind.STEP_OPEN,
                TokenKind.COMMENT,
                TokenKind.PARAM_TAG,
                TokenKind.STEP_END,
            ],
        )
        param_tok = whole[4]
        self.assertEqual(param_tok.attrs["note"], 'escaped "quote" and \\ slash')
        self.assertEqual(param_tok.attrs["gas_sccm"], "180")

    def test_gt_inside_quoted_attr_does_not_close_frame(self) -> None:
        stream = '<<STEP seq=1 op=inspect note="a >> b > c">><param expr="x > 1"><<END>>'
        tokens = RecipeFrameScanner().feed_text(stream, eof=True)
        self.assertEqual([t.kind for t in tokens], [TokenKind.STEP_OPEN, TokenKind.PARAM_TAG, TokenKind.STEP_END])
        self.assertEqual(tokens[0].attrs["note"], "a >> b > c")
        self.assertEqual(tokens[1].attrs["expr"], "x > 1")

    def test_token_overflow_enforces_memory_ceiling_and_recovers(self) -> None:
        scanner = RecipeFrameScanner(ScannerConfig(max_token_bytes=80))
        bad = '<param note="' + ("A" * 150) + '">\n<<STEP seq=1 op=purge>><<END>>'
        tokens = scanner.feed_text(bad, eof=True)
        error_tokens = [t for t in tokens if t.kind == TokenKind.SCAN_ERROR]
        self.assertGreaterEqual(len(error_tokens), 1)
        self.assertEqual(error_tokens[0].error_code, ScannerErrorCode.TOKEN_OVERFLOW)
        step_tokens = [t for t in tokens if t.kind == TokenKind.STEP_OPEN]
        self.assertEqual(len(step_tokens), 1)
        self.assertEqual(step_tokens[0].attrs["op"], "purge")

    def test_unclosed_frame_at_eof_emits_unclosed_error(self) -> None:
        scanner = RecipeFrameScanner()
        tokens = scanner.feed_text('<<STEP seq=1 op=purge>><param gas="N2', eof=True)
        self.assertEqual(tokens[0].kind, TokenKind.STEP_OPEN)
        self.assertEqual(tokens[1].kind, TokenKind.SCAN_ERROR)
        self.assertEqual(tokens[1].error_code, ScannerErrorCode.UNCLOSED_FRAME)

    def test_abort_frame_and_malformed_directive(self) -> None:
        scanner = RecipeFrameScanner()
        tokens = scanner.feed_text('<<UNKNOWN a=1>><<ABORT reason="rf_arc">>', eof=True)
        self.assertEqual(tokens[0].kind, TokenKind.SCAN_ERROR)
        self.assertEqual(tokens[0].error_code, ScannerErrorCode.MALFORMED_TAG)
        self.assertEqual(tokens[1].kind, TokenKind.ABORT_FRAME)
        self.assertEqual(tokens[1].attrs["reason"], "rf_arc")

    def test_escaped_newlines_and_single_quotes_in_param(self) -> None:
        scanner = RecipeFrameScanner()
        tokens = scanner.feed_text("<param note='line1\\nline2\\t\\'ok\\''/>", eof=True)
        self.assertEqual(len(tokens), 1)
        self.assertEqual(tokens[0].kind, TokenKind.PARAM_TAG)
        self.assertEqual(tokens[0].attrs["note"], "line1\nline2\t'ok'")


if __name__ == "__main__":
    unittest.main()
