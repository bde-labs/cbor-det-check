import unittest

from cbor_det_check.rules import check_bytes, key_identity, result_of
from cbor_det_check.decode import decode
from tests.vectors import CORE_KEY_ORDER, LENGTH_FIRST_KEY_ORDER, NOT_DETERMINISTIC, TABLE_6


def found(hex_text, length_first=False):
    _, findings = check_bytes(bytes.fromhex(hex_text), length_first)
    return [(f.severity, f.code, f.offset) for f in findings]


def errors(hex_text, length_first=False):
    return [(c, o) for s, c, o in found(hex_text, length_first) if s == "error"]


def map_of(keys):
    """A definite map whose values are all 0."""
    return "%02x" % (0xA0 + len(keys)) + "".join(k + "00" for k in keys)


class TableSixTests(unittest.TestCase):
    def test_table_6_has_81_rows_and_17_are_not_deterministic(self):
        self.assertEqual(len(TABLE_6), 81)
        self.assertEqual(len({h for _, h in TABLE_6}), 81)
        self.assertEqual(len(NOT_DETERMINISTIC), 17)
        flagged = set()
        for label, hex_text in TABLE_6:
            with self.subTest(row=label):
                _, findings = check_bytes(bytes.fromhex(hex_text))
                kinds = {f.code for f in findings if f.severity == "error"}
                self.assertTrue(kinds <= {"NOT_SHORTEST_FLOAT", "INDEFINITE_LENGTH", "KEY_ORDER"}, kinds)
                if kinds:
                    flagged.add(hex_text)
                    self.assertEqual(result_of(findings), "not-deterministic")
                else:
                    self.assertEqual(result_of(findings), "deterministic")
        self.assertEqual(flagged, NOT_DETERMINISTIC)

    def test_table_6_flags_per_row(self):
        floats = ["fa7f800000", "fa7fc00000", "faff800000",
                  "fb7ff0000000000000", "fb7ff8000000000000", "fbfff0000000000000"]
        for hex_text in floats:
            self.assertEqual(errors(hex_text), [("NOT_SHORTEST_FLOAT", 0)])
        self.assertEqual(errors("9f018202039f0405ffff"), [("INDEFINITE_LENGTH", 0), ("INDEFINITE_LENGTH", 5)])
        self.assertEqual(errors("bf6346756ef563416d7421ff"), [("INDEFINITE_LENGTH", 0), ("KEY_ORDER", 6)])
        self.assertEqual(errors("83019f0203ff820405"), [("INDEFINITE_LENGTH", 2)])

    def test_nan_and_negative_zero_rows_are_info_only(self):
        self.assertEqual(found("f97e00"), [("info", "NAN", 0)])
        self.assertEqual(found("f98000"), [("info", "NEGATIVE_ZERO", 0)])
        self.assertEqual(found("fa7fc00000"), [("error", "NOT_SHORTEST_FLOAT", 0), ("info", "NAN", 0)])


class ArgumentTests(unittest.TestCase):
    def test_not_shortest_arguments(self):
        self.assertEqual(errors("1817"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("190018"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("1a0000ffff"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("1b00000000ffffffff"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("1b0000000100000000"), [])
        self.assertEqual(errors("3817"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("580161"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("780161"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("980100"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("b8010000"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("d80100"), [("NOT_SHORTEST_ARG", 0)])
        self.assertEqual(errors("5f58010aff"), [("INDEFINITE_LENGTH", 0), ("NOT_SHORTEST_ARG", 1)])
        self.assertEqual(errors("f820"), [])


class FloatTests(unittest.TestCase):
    def test_shortest_float_rule(self):
        self.assertEqual(errors("fb3ff0000000000000"), [("NOT_SHORTEST_FLOAT", 0)])
        self.assertEqual(found("fb3ff0000000000000")[0], ("error", "NOT_SHORTEST_FLOAT", 0))
        self.assertEqual(errors("fa3fc00000"), [("NOT_SHORTEST_FLOAT", 0)])
        self.assertEqual(errors("fb412e848100000000"), [("NOT_SHORTEST_FLOAT", 0)])
        self.assertEqual(errors("fa49742408"), [])
        self.assertEqual(errors("fb3ff199999999999a"), [])
        self.assertEqual(errors("fa47c35000"), [])
        self.assertEqual(errors("fa33800000"), [("NOT_SHORTEST_FLOAT", 0)])
        self.assertEqual(errors("fa33000000"), [])
        self.assertEqual(found("fb8000000000000000"),
                         [("error", "NOT_SHORTEST_FLOAT", 0), ("info", "NEGATIVE_ZERO", 0)])
        _, findings = check_bytes(bytes.fromhex("fb3ff0000000000000"))
        self.assertEqual(findings[0].message, "this float fits in 16 bits with the same value")
        _, findings = check_bytes(bytes.fromhex("fb412e848100000000"))
        self.assertEqual(findings[0].message, "this float fits in 32 bits with the same value")

    def test_nan_payload_rule(self):
        self.assertEqual(found("f97e01"), [("info", "NAN", 0)])
        self.assertEqual(found("fa7fc00001"), [("info", "NAN", 0)])
        self.assertEqual(found("fa7fc02000"), [("error", "NOT_SHORTEST_FLOAT", 0), ("info", "NAN", 0)])
        self.assertEqual(found("fb7ff8000000000001"), [("info", "NAN", 0)])
        self.assertEqual(found("fb7ff8000020000000"), [("error", "NOT_SHORTEST_FLOAT", 0), ("info", "NAN", 0)])
        self.assertEqual(found("fbfff8000000000000"), [("error", "NOT_SHORTEST_FLOAT", 0), ("info", "NAN", 0)])


class KeyOrderTests(unittest.TestCase):
    def test_section_4_2_1_key_order(self):
        self.assertEqual(errors(map_of(CORE_KEY_ORDER)), [])
        self.assertEqual(errors(map_of(CORE_KEY_ORDER), length_first=True),
                         [("KEY_ORDER", 6), ("KEY_ORDER", 19), ("KEY_ORDER", 22)])

    def test_section_4_2_3_key_order(self):
        self.assertEqual(errors(map_of(LENGTH_FIRST_KEY_ORDER), length_first=True), [])
        self.assertEqual(errors(map_of(LENGTH_FIRST_KEY_ORDER)), [("KEY_ORDER", 7), ("KEY_ORDER", 16)])
        self.assertEqual(sorted(CORE_KEY_ORDER, key=bytes.fromhex), CORE_KEY_ORDER)
        self.assertEqual(sorted(CORE_KEY_ORDER, key=lambda h: (len(h), bytes.fromhex(h))), LENGTH_FIRST_KEY_ORDER)

    def test_key_order_uses_deterministic_key_encoding(self):
        # 0x1801 (1 written long) sorts as 0x01, so it is after 0x00.
        self.assertEqual(errors("a20000180100"), [("NOT_SHORTEST_ARG", 3)])
        self.assertEqual(errors("a21801000000"), [("NOT_SHORTEST_ARG", 1), ("KEY_ORDER", 4)])
        _, findings = check_bytes(bytes.fromhex("a202000100"))
        self.assertEqual(findings[0].message, "this map key sorts before the key at offset 1 (bytewise order)")
        _, findings = check_bytes(bytes.fromhex("a2617a000a00"), True)
        self.assertEqual(findings[0].message, "this map key sorts before the key at offset 1 (length-first order)")

    def test_nested_maps_are_checked(self):
        self.assertEqual(errors("81a202000100"), [("KEY_ORDER", 4)])
        self.assertEqual(errors("a100a202000100"), [("KEY_ORDER", 5)])
        # A map used as a key is checked too.
        self.assertEqual(errors("a1a20200010000"), [("KEY_ORDER", 4)])


class DuplicateKeyTests(unittest.TestCase):
    def test_duplicate_keys(self):
        self.assertEqual(errors("a201000100"), [("DUPLICATE_KEY", 3)])
        self.assertEqual(errors("a3010002000100"), [("DUPLICATE_KEY", 5), ("KEY_ORDER", 5)])
        _, findings = check_bytes(bytes.fromhex("a201000100"))
        self.assertEqual(findings[0].message, "this map key equals the key at offset 1")
        self.assertEqual(result_of(findings), "not-valid")

    def test_key_equivalence_section_5_6_1(self):
        # Floats of different widths with the same value are the same key.
        self.assertEqual(errors("a2f93c0000fa3f80000000"), [("DUPLICATE_KEY", 5), ("NOT_SHORTEST_FLOAT", 5)])
        # -0.0 equals 0.0.
        self.assertEqual(errors("a2f9000000f9800000"), [("DUPLICATE_KEY", 5)])
        # An integer and a float are different keys; text and bytes are different keys.
        self.assertEqual(errors("a20100f93c0000"), [])
        self.assertEqual(errors("a2416100616100"), [])
        # Indefinite and definite strings with the same bytes are the same key.
        self.assertEqual(errors("a26161007f6161ff00"),
                         [("DUPLICATE_KEY", 4), ("INDEFINITE_LENGTH", 4)])

    def test_nan_keys_follow_erratum_8589(self):
        # Same significand, different sign bit: different keys (Erratum 8589).
        self.assertEqual(errors("a2f97e0001f9fe0002"), [])
        self.assertEqual(found("a2f97e0001f9fe0002"), [("info", "NAN", 1), ("info", "NAN", 5)])
        # Same sign and significand after zero-extension: the same key.
        self.assertEqual(errors("a2f97e0001fa7fc0000002"),
                         [("DUPLICATE_KEY", 5), ("NOT_SHORTEST_FLOAT", 5)])
        # Different significand: different keys.
        self.assertEqual(errors("a2f97e0001f97e0102"), [])
        a = key_identity(decode(bytes.fromhex("f97e00"))[0])
        b = key_identity(decode(bytes.fromhex("f9fe00"))[0])
        self.assertNotEqual(a, b)


if __name__ == "__main__":
    unittest.main()
