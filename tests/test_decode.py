import unittest

from cbor_det_check.decode import FATAL_CODES, decode
from cbor_det_check.hexinput import InputError, parse_hex


def codes(hex_text, max_depth=256):
    _, findings = decode(bytes.fromhex(hex_text), max_depth)
    return [(f.code, f.offset) for f in findings]


# RFC 8949 Appendix F.1 examples, with the expected first error.
APPENDIX_F = [
    ("18", "TRUNCATED", 0), ("19", "TRUNCATED", 0), ("1a", "TRUNCATED", 0),
    ("1b", "TRUNCATED", 0), ("1901", "TRUNCATED", 0), ("1a0102", "TRUNCATED", 0),
    ("1b01020304050607", "TRUNCATED", 0), ("38", "TRUNCATED", 0), ("58", "TRUNCATED", 0),
    ("78", "TRUNCATED", 0), ("98", "TRUNCATED", 0), ("9a01ff00", "TRUNCATED", 0),
    ("b8", "TRUNCATED", 0), ("d8", "TRUNCATED", 0), ("f8", "TRUNCATED", 0),
    ("f900", "TRUNCATED", 0), ("fa0000", "TRUNCATED", 0), ("fb000000", "TRUNCATED", 0),
    ("41", "TRUNCATED", 0), ("61", "TRUNCATED", 0), ("5affffffff00", "TRUNCATED", 0),
    ("5bffffffffffffffff010203", "TRUNCATED", 0), ("7affffffff00", "TRUNCATED", 0),
    ("7b7fffffffffffffff010203", "TRUNCATED", 0),
    ("81", "TRUNCATED", 0), ("818181818181818181", "TRUNCATED", 8), ("8200", "TRUNCATED", 0),
    ("a1", "TRUNCATED", 0), ("a20102", "TRUNCATED", 0), ("a100", "TRUNCATED", 0),
    ("a2000000", "TRUNCATED", 0), ("c0", "TRUNCATED", 0),
    ("5f4100", "TRUNCATED", 0), ("7f6100", "TRUNCATED", 0),
    ("9f", "TRUNCATED", 0), ("9f0102", "TRUNCATED", 0), ("bf", "TRUNCATED", 0),
    ("bf01020102", "TRUNCATED", 0), ("819f", "TRUNCATED", 1), ("9f8000", "TRUNCATED", 0),
    ("9f9f9f9f9fffffffff", "TRUNCATED", 0), ("9f819f819f9fffffff", "TRUNCATED", 0),
    ("1c", "RESERVED_AI", 0), ("1d", "RESERVED_AI", 0), ("1e", "RESERVED_AI", 0),
    ("3c", "RESERVED_AI", 0), ("3d", "RESERVED_AI", 0), ("3e", "RESERVED_AI", 0),
    ("5c", "RESERVED_AI", 0), ("5d", "RESERVED_AI", 0), ("5e", "RESERVED_AI", 0),
    ("7c", "RESERVED_AI", 0), ("7d", "RESERVED_AI", 0), ("7e", "RESERVED_AI", 0),
    ("9c", "RESERVED_AI", 0), ("9d", "RESERVED_AI", 0), ("9e", "RESERVED_AI", 0),
    ("bc", "RESERVED_AI", 0), ("bd", "RESERVED_AI", 0), ("be", "RESERVED_AI", 0),
    ("dc", "RESERVED_AI", 0), ("dd", "RESERVED_AI", 0), ("de", "RESERVED_AI", 0),
    ("fc", "RESERVED_AI", 0), ("fd", "RESERVED_AI", 0), ("fe", "RESERVED_AI", 0),
    ("f800", "BAD_SIMPLE", 0), ("f801", "BAD_SIMPLE", 0), ("f818", "BAD_SIMPLE", 0),
    ("f81f", "BAD_SIMPLE", 0),
    ("5f00ff", "BAD_CHUNK", 1), ("5f21ff", "BAD_CHUNK", 1), ("5f6100ff", "BAD_CHUNK", 1),
    ("5f80ff", "BAD_CHUNK", 1), ("5fa0ff", "BAD_CHUNK", 1), ("5fc000ff", "BAD_CHUNK", 1),
    ("5fe0ff", "BAD_CHUNK", 1), ("7f4100ff", "BAD_CHUNK", 1), ("5f5f4100ffff", "BAD_CHUNK", 1),
    ("7f7f6100ffff", "BAD_CHUNK", 1),
    ("ff", "BAD_BREAK", 0), ("81ff", "BAD_BREAK", 1), ("8200ff", "BAD_BREAK", 2),
    ("a1ff", "BAD_BREAK", 1), ("a1ff00", "BAD_BREAK", 1), ("a100ff", "BAD_BREAK", 2),
    ("a20000ff", "BAD_BREAK", 3), ("9f81ff", "BAD_BREAK", 2),
    ("9f829f819f9fffffffff", "BAD_BREAK", 9), ("bf00ff", "BAD_BREAK", 2),
    ("bf000000ff", "BAD_BREAK", 4),
    ("1f", "BAD_INDEFINITE", 0), ("3f", "BAD_INDEFINITE", 0), ("df", "BAD_INDEFINITE", 0),
]


class AppendixFTests(unittest.TestCase):
    def test_appendix_f_examples_are_not_well_formed(self):
        self.assertEqual(len(APPENDIX_F), 94)
        for hex_text, code, offset in APPENDIX_F:
            with self.subTest(hex_text=hex_text):
                root, findings = decode(bytes.fromhex(hex_text))
                self.assertIsNone(root)
                self.assertEqual([(f.code, f.offset) for f in findings], [(code, offset)])
                self.assertIn(code, FATAL_CODES)
                self.assertEqual(findings[0].severity, "error")

    def test_simple_24_is_an_error_not_a_value(self):
        # The old cbor/test-vectors file lists f818 as a round-trip value.
        self.assertEqual(codes("f818"), [("BAD_SIMPLE", 0)])
        self.assertEqual(codes("f820"), [])
        self.assertEqual(codes("f8ff"), [])


class WellFormedTests(unittest.TestCase):
    def test_trailing_bytes_are_an_error(self):
        self.assertEqual(codes("0000"), [("TRAILING_BYTES", 1)])
        _, findings = decode(bytes.fromhex("01020304"))
        self.assertEqual(findings[0].message, "3 bytes follow the first item")

    def test_invalid_utf8_is_reported_and_decoding_continues(self):
        self.assertEqual(codes("62c328"), [("INVALID_UTF8", 0)])
        self.assertEqual(codes("8263eda08061ff"), [("INVALID_UTF8", 1), ("INVALID_UTF8", 5)])
        # A UTF-8 character must not be split across chunks (Section 3.2.3).
        self.assertEqual(codes("7f61c361bcff"), [("INVALID_UTF8", 1), ("INVALID_UTF8", 3)])
        self.assertEqual(codes("7f62c3bcff"), [])

    def test_max_depth(self):
        self.assertEqual(codes("818101", max_depth=1), [("TOO_DEEP", 2)])
        self.assertEqual(codes("8180", max_depth=1), [])
        self.assertEqual(codes("c1c101", max_depth=1), [("TOO_DEEP", 2)])
        deep = "81" * 300 + "00"
        self.assertEqual(codes(deep), [("TOO_DEEP", 257)])
        self.assertEqual(codes("81" * 256 + "00"), [])

    def test_huge_counts_fail_fast(self):
        self.assertEqual(codes("9bffffffffffffffff"), [("TRUNCATED", 0)])
        self.assertEqual(codes("bbffffffffffffffff00"), [("TRUNCATED", 0)])
        self.assertEqual(codes("5bffffffffffffffff"), [("TRUNCATED", 0)])

    def test_decoded_values(self):
        root, _ = decode(bytes.fromhex("3bffffffffffffffff"))
        self.assertEqual((root.kind, root.value), ("nint", -18446744073709551616))
        root, _ = decode(bytes.fromhex("f90001"))
        self.assertEqual((root.kind, root.value), ("float", 5.960464477539063e-08))
        root, _ = decode(bytes.fromhex("5f42010243030405ff"))
        self.assertEqual((root.kind, root.value, root.indefinite), ("bytes", bytes([1, 2, 3, 4, 5]), True))


class HexInputTests(unittest.TestCase):
    def test_accepted_forms(self):
        self.assertEqual(parse_hex("0xA1 01\n02\r\n"), bytes([0xA1, 1, 2]))
        self.assertEqual(parse_hex("  \t0Xff"), bytes([0xFF]))
        self.assertEqual(parse_hex("00"), bytes([0]))

    def test_rejected_forms(self):
        cases = [
            ("", "the input has no hex digits"),
            ("0x", "the input has no hex digits"),
            (" \n ", "the input has no hex digits"),
            ("abc", "the input has an odd number of hex digits"),
            ("0x0x00", "the character at offset 3 is not a hex digit"),
            ("00 0x01", "the character at offset 4 is not a hex digit"),
            ("a1g0", "the character at offset 2 is not a hex digit"),
            (chr(0x661) + chr(0x662), "the character at offset 0 is not a hex digit"),
            ("00,01", "the character at offset 2 is not a hex digit"),
            ("0" * 1048578, "the hex text is longer than 1048576 characters"),
        ]
        for text, message in cases:
            with self.subTest(text=text[:12]):
                with self.assertRaises(InputError) as ctx:
                    parse_hex(text)
                self.assertEqual(str(ctx.exception), message)


if __name__ == "__main__":
    unittest.main()
