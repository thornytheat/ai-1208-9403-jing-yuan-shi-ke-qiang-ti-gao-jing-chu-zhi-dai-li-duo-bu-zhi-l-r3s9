"""Unit tests for byte_decoder incremental UTF-8 and BOM boundary decoding."""

from __future__ import annotations

import unittest

from etch_chamber_fsm.byte_decoder import DecodeErrorCode, StreamingUtf8Decoder


class TestByteDecoder(unittest.TestCase):
    def test_leading_bom_stripped_identically_across_one_byte_splits(self) -> None:
        payload = b"\xef\xbb\xbf<<STEP seq=1 op=purge>>"
        whole = StreamingUtf8Decoder(strip_leading_bom=True)
        whole_span = whole.decode(payload, eof=True)

        one_by_one = StreamingUtf8Decoder(strip_leading_bom=True)
        pieces = []
        for idx in range(len(payload)):
            span = one_by_one.decode(payload[idx : idx + 1], eof=(idx == len(payload) - 1))
            pieces.append(span.text)

        self.assertEqual(whole_span.text, "<<STEP seq=1 op=purge>>")
        self.assertEqual("".join(pieces), whole_span.text)
        self.assertTrue(whole.stats().bom_stripped)
        self.assertTrue(one_by_one.stats().bom_stripped)
        self.assertEqual(one_by_one.stats().bytes_consumed, len(payload))

    def test_midstream_bom_not_stripped(self) -> None:
        payload = b"ok\xef\xbb\xbfdone"
        dec = StreamingUtf8Decoder(strip_leading_bom=True)
        span = dec.decode(payload, eof=True)
        self.assertEqual(span.text, "ok\ufeffdone")
        self.assertFalse(dec.stats().bom_stripped)

    def test_multibyte_cjk_and_emoji_split_byte_by_byte(self) -> None:
        text = "腔体蚀刻告警-ΔP-⚡"
        raw = text.encode("utf-8")
        dec = StreamingUtf8Decoder()
        out = []
        for i in range(len(raw)):
            out.append(dec.decode(raw[i : i + 1], eof=(i == len(raw) - 1)).text)
        self.assertEqual("".join(out), text)
        self.assertEqual(dec.stats().replacement_count, 0)
        self.assertEqual(dec.stats().bytes_consumed, len(raw))

    def test_invalid_utf8_recovers_without_swallowing_following_tag(self) -> None:
        raw = b"\xe4\x20<<STEP>>\x80ok"
        dec = StreamingUtf8Decoder()
        out = "".join(dec.decode(raw[i : i + 1], eof=(i == len(raw) - 1)).text for i in range(len(raw)))
        self.assertEqual(out, "\ufffd <<STEP>>\ufffdok")
        faults = dec.faults()
        self.assertEqual(len(faults), 2)
        self.assertEqual(faults[0].offset, 0)
        self.assertEqual(faults[1].offset, 10)

    def test_overlong_and_surrogate_sequences_classified(self) -> None:
        raw = b"\xc0\xaf\xed\xa0\x80\xf4\x90\x80\x80"
        dec = StreamingUtf8Decoder()
        span = dec.decode(raw, eof=True)
        codes = [f.code for f in span.faults]
        self.assertIn(DecodeErrorCode.OVERLONG_UTF8, codes)
        self.assertIn(DecodeErrorCode.SURROGATE_UTF8, codes)
        self.assertIn(DecodeErrorCode.OUT_OF_RANGE, codes)
        self.assertTrue(all(ch == "\ufffd" for ch in span.text))

    def test_truncated_utf8_at_eof_records_fault(self) -> None:
        raw = b"CH-01-\xe4\xb8"
        dec = StreamingUtf8Decoder()
        s1 = dec.decode(raw, eof=False)
        self.assertEqual(s1.text, "CH-01-")
        self.assertEqual(dec.stats().pending_bytes, 2)
        s2 = dec.decode(b"", eof=True)
        self.assertEqual(s2.text, "\ufffd")
        self.assertEqual(len(s2.faults), 1)
        self.assertEqual(s2.faults[0].code, DecodeErrorCode.TRUNCATED_EOF)
        self.assertEqual(s2.faults[0].offset, 6)


if __name__ == "__main__":
    unittest.main()
