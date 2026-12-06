import unittest

from cbor_det_check.encode import canonical
from cbor_det_check.rules import check_bytes
from tests.vectors import CORE_KEY_ORDER, LENGTH_FIRST_KEY_ORDER, NOT_DETERMINISTIC, TABLE_6


def canon(hex_text, length_first=False):
    root, _ = check_bytes(bytes.fromhex(hex_text))
    return canonical(root, length_first).hex()


def error_codes(hex_text, length_first=False):
    _, findings = check_bytes(bytes.fromhex(hex_text), length_first)
    return [f.code for f in findings if f.severity == "error"]


INDEFINITE_REWRITES = [
    ("5f42010243030405ff", "450102030405"),
    ("7f657374726561646d696e67ff", "6973747265616d696e67"),
    ("9fff", "80"),
    ("9f018202039f0405ffff", "8301820203820405"),
    ("9f01820203820405ff", "8301820203820405"),
    ("83018202039f0405ff", "8301820203820405"),
    ("83019f0203ff820405", "8301820203820405"),
    ("9f0102030405060708090a0b0c0d0e0f101112131415161718181819ff",
     "98190102030405060708090a0b0c0d0e0f101112131415161718181819"),
    ("bf61610161629f0203ffff", "a26161016162820203"),
    ("826161bf61626163ff", "826161a161626163"),
    ("bf6346756ef563416d7421ff", "a263416d74216346756ef5"),
]

FLOAT_REWRITES = [
    ("fa7f800000", "f97c00"),
    ("fa7fc00000", "f97e00"),
    ("faff800000", "f9fc00"),
    ("fb7ff0000000000000", "f97c00"),
    ("fb7ff8000000000000", "f97e00"),
    ("fbfff0000000000000", "f9fc00"),
    ("fb3ff0000000000000", "f93c00"),
    ("fb412e848100000000", "fa49742408"),
    ("fb8000000000000000", "f98000"),
    ("fa7fc00001", "fa7fc00001"),
    ("fb7ff8000020000000", "fa7fc00001"),
]


class CanonTests(unittest.TestCase):
    def test_indefinite_rows_rewrite_to_definite(self):
        self.assertEqual(len(INDEFINITE_REWRITES), 11)
        table = {h for _, h in TABLE_6}
        for source, expected in INDEFINITE_REWRITES:
            with self.subTest(source=source):
                self.assertIn(source, table)
                self.assertIn(source, NOT_DETERMINISTIC)
                self.assertEqual(canon(source), expected)
                self.assertEqual(error_codes(expected), [])

    def test_float_rewrites(self):
        for source, expected in FLOAT_REWRITES:
            with self.subTest(source=source):
                self.assertEqual(canon(source), expected)

    def test_integer_and_length_rewrites(self):
        self.assertEqual(canon("1b0000000000000001"), "01")
        self.assertEqual(canon("3a0000ffff"), "39ffff")
        self.assertEqual(canon("5900024142"), "424142")
        self.assertEqual(canon("d9000101"), "c101")
        self.assertEqual(canon("f820"), "f820")

    def test_map_keys_are_sorted(self):
        scrambled = "a8" + "".join(k + "00" for k in reversed(CORE_KEY_ORDER))
        self.assertEqual(canon(scrambled), "a8" + "".join(k + "00" for k in CORE_KEY_ORDER))
        self.assertEqual(canon(scrambled, True), "a8" + "".join(k + "00" for k in LENGTH_FIRST_KEY_ORDER))
        # Keys sort by their deterministic encoding, so 0x1801 becomes 0x01.
        self.assertEqual(canon("a21801000000"), "a200000100")

    def test_every_table_row_is_stable(self):
        for _, hex_text in TABLE_6:
            with self.subTest(row=hex_text):
                once = canon(hex_text)
                self.assertEqual(canon(once), once)
                self.assertEqual(error_codes(once), [])
                if hex_text not in NOT_DETERMINISTIC:
                    self.assertEqual(once, hex_text)


if __name__ == "__main__":
    unittest.main()
