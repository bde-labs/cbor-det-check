import io
import json
import os
import subprocess
import sys
import unittest

from cbor_det_check.cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES = os.path.join(ROOT, "samples")


def run(argv, opener=open):
    out = io.StringIO()
    err = io.StringIO()
    code = main(argv, stdout=out, stderr=err, opener=opener)
    return code, out.getvalue(), err.getvalue()


def sample(name):
    return os.path.join(SAMPLES, name)


class FakeFile:
    def __init__(self, data):
        self.data = data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, size=-1):
        return self.data if size < 0 else self.data[:size]


def opener_for(data):
    def opener(path, mode):
        return FakeFile(data)
    return opener


def failing_opener(path, mode):
    raise PermissionError("denied")


class CheckCommandTests(unittest.TestCase):
    def test_clean_sample(self):
        code, out, err = run(["check", "--file", sample("clean-map.hex")])
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "bytes: 9\nresult: deterministic\nsummary: 0 errors, 0 warnings, 0 infos\n")

    def test_indefinite_map_sample(self):
        code, out, err = run(["check", "--file", sample("indefinite-map.hex")])
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, (
            "bytes: 12\n"
            "error INDEFINITE_LENGTH at 0: indefinite-length items are not allowed (Section 4.2.1)\n"
            "error KEY_ORDER at 6: this map key sorts before the key at offset 1 (bytewise order)\n"
            "result: not-deterministic\n"
            "summary: 2 errors, 0 warnings, 0 infos\n"
        ))

    def test_simple_24_sample(self):
        code, out, _ = run(["check", "--file", sample("simple-24.hex")])
        self.assertEqual(code, 1)
        self.assertEqual(out, (
            "bytes: 2\n"
            "error BAD_SIMPLE at 0: a two-byte simple value must be 32 or more (Section 3.3)\n"
            "result: not-well-formed\n"
            "summary: 1 errors, 0 warnings, 0 infos\n"
        ))

    def test_nan_keys_sample_and_strict(self):
        code, out, _ = run(["check", "--file", sample("nan-keys.hex")])
        self.assertEqual(code, 0)
        self.assertEqual(out, (
            "bytes: 9\n"
            "info NAN at 1: NaN handling is a protocol choice (Section 4.2.2)\n"
            "info NAN at 5: NaN handling is a protocol choice (Section 4.2.2)\n"
            "result: deterministic\n"
            "summary: 0 errors, 0 warnings, 2 infos\n"
        ))
        code, out2, _ = run(["check", "--strict", "--file", sample("nan-keys.hex")])
        self.assertEqual((code, out2), (1, out))

    def test_results_and_exit_codes(self):
        cases = [
            ("01", "deterministic", 0),
            ("1801", "not-deterministic", 1),
            ("a201000100", "not-valid", 1),
            ("62c328", "not-valid", 1),
            ("0000", "not-well-formed", 1),
            ("9f", "not-well-formed", 1),
        ]
        for hex_text, result, exit_code in cases:
            with self.subTest(hex_text=hex_text):
                code, out, _ = run(["check", "--json", hex_text])
                self.assertEqual(code, exit_code)
                self.assertEqual(json.loads(out)["result"], result)

    def test_json_output(self):
        code, out, err = run(["check", "--json", "0x1817"])
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(out, json.dumps({
            "bytes": 2,
            "findings": [{"code": "NOT_SHORTEST_ARG", "message": "the argument is not in its shortest form",
                          "offset": 0, "severity": "error"}],
            "result": "not-deterministic",
            "summary": {"errors": 1, "infos": 0, "warnings": 0},
        }, sort_keys=True) + "\n")

    def test_length_first_option(self):
        code, out, _ = run(["check", "a21864002000"])
        self.assertEqual(code, 0)
        code, out, _ = run(["check", "--length-first", "a21864002000"])
        self.assertEqual(code, 1)
        self.assertIn("error KEY_ORDER at 4: this map key sorts before the key at offset 1 (length-first order)\n", out)

    def test_max_depth_option(self):
        self.assertEqual(run(["check", "--max-depth", "1", "8180"])[0], 0)
        code, out, _ = run(["check", "--max-depth", "1", "818101"])
        self.assertEqual(code, 1)
        self.assertIn("error TOO_DEEP at 2: nesting is deeper than 1 levels\n", out)


    def test_deepest_allowed_nesting(self):
        deep_array = "81" * 256 + "00"
        deep_keys = "a2" + "81" * 255 + "00" + "00" + "81" * 255 + "01" + "00"
        for hex_text in (deep_array, deep_keys):
            with self.subTest(size=len(hex_text)):
                code, out, _ = run(["check", "--json", hex_text])
                self.assertEqual((code, json.loads(out)["result"]), (0, "deterministic"))
                self.assertEqual(run(["canon", hex_text]), (0, hex_text + "\n", ""))
                self.assertEqual(run(["canon", "--length-first", hex_text]), (0, hex_text + "\n", ""))
        code, out, _ = run(["check", "81" * 257 + "00"])
        self.assertEqual(code, 1)
        self.assertIn("error TOO_DEEP at 257: nesting is deeper than 256 levels\n", out)


class CanonCommandTests(unittest.TestCase):
    def test_canon_text(self):
        self.assertEqual(run(["canon", "--file", sample("indefinite-map.hex")]), (0, "a263416d74216346756ef5\n", ""))
        self.assertEqual(run(["canon", "9fff"]), (0, "80\n", ""))
        self.assertEqual(run(["canon", "a21864002000", "--length-first"]), (0, "a22000186400\n", ""))
        self.assertEqual(run(["canon", "a22000186400"]), (0, "a21864002000\n", ""))

    def test_canon_output_is_stable(self):
        code, out, _ = run(["canon", "bf61610161629f0203ffff"])
        self.assertEqual((code, out), (0, "a26161016162820203\n"))
        self.assertEqual(run(["canon", out.strip()])[1], out)
        self.assertEqual(run(["check", out.strip()])[0], 0)

    def test_canon_refuses(self):
        for hex_text in ("f818", "a201000100", "62c328", "0000", "ff"):
            with self.subTest(hex_text=hex_text):
                code, out, _ = run(["canon", hex_text])
                self.assertEqual(code, 1)
                self.assertIn("canon: refused\n", out)
        code, out, _ = run(["canon", "--json", "a201000100"])
        self.assertEqual(code, 1)
        self.assertIsNone(json.loads(out)["canon"])
        code, out, _ = run(["canon", "--strict", "--file", sample("nan-keys.hex")])
        self.assertEqual(code, 1)
        self.assertIn("canon: refused\n", out)
        self.assertEqual(run(["canon", "--file", sample("nan-keys.hex")]), (0, "a2f97e0001f9fe0002\n", ""))

    def test_canon_json(self):
        code, out, _ = run(["canon", "--json", "fb3ff0000000000000"])
        self.assertEqual(code, 0)
        obj = json.loads(out)
        self.assertEqual(obj["canon"], "f93c00")
        self.assertEqual([f["code"] for f in obj["findings"]], ["NOT_SHORTEST_FLOAT"])
        self.assertEqual(sorted(obj), ["canon", "findings", "summary"])


class UsageErrorTests(unittest.TestCase):
    def test_usage_errors(self):
        cases = [
            ([], "a command is required: check or canon"),
            (["check"], "give exactly one of HEX or --file"),
            (["check", "00", "--file", "x"], "give exactly one of HEX or --file"),
            (["check", "00", "01"], None),
            (["verify", "00"], None),
            (["check", "--bogus", "00"], None),
            (["check", "--max-depth", "0", "00"], "--max-depth must be a whole number from 1 to 256"),
            (["check", "--max-depth", "257", "00"], "--max-depth must be a whole number from 1 to 256"),
            (["check", "--max-depth", "0256", "00"], "--max-depth must be a whole number from 1 to 256"),
            (["check", "--max-depth", "+1", "00"], "--max-depth must be a whole number from 1 to 256"),
            (["check", "zz"], "the character at offset 0 is not a hex digit"),
            (["check", "abc"], "the input has an odd number of hex digits"),
            (["canon", ""], "the input has no hex digits"),
            (["check", "-h"], None),
            (["check", "a\nb", "00"], None),
            (["check", "--len", "00"], None),
            (["check", "--max-d", "5", "00"], None),
        ]
        for argv, message in cases:
            with self.subTest(argv=argv):
                code, out, err = run(argv)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("cbor-det-check: error: "))
                self.assertTrue(err.endswith("\n"))
                self.assertEqual(err.count("\n"), 1)
                if message is not None:
                    self.assertEqual(err, "cbor-det-check: error: %s\n" % message)

    def test_file_errors(self):
        cases = [
            (failing_opener, "cannot read the input file"),
            (opener_for(b"0" * 1048577), "the input file is larger than 1048576 bytes"),
            (opener_for(b"00\xff"), "the input file is not ASCII"),
            (opener_for(b"0x\n"), "the input has no hex digits"),
        ]
        for opener, message in cases:
            with self.subTest(message=message):
                self.assertEqual(run(["check", "--file", "in.hex"], opener=opener),
                                 (2, "", "cbor-det-check: error: %s\n" % message))
        self.assertEqual(run(["check", "--file", "in.hex"], opener=opener_for(b"0" * 1048576))[0], 1)


class ReadmeTests(unittest.TestCase):
    def test_readme_explains_f818(self):
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
            text = handle.read()
        for needle in ("f818", "Section 3.3", "Erratum 8589", "python3 -B -m cbor_det_check", "uvx --from git+"):
            self.assertIn(needle, text)


class ModuleEntryTests(unittest.TestCase):
    def test_python_m_entry_points(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for module in ("cbor_det_check", "cbor_det_check.cli"):
            with self.subTest(module=module):
                proc = subprocess.run(
                    [sys.executable, "-B", "-m", module, "canon", "9fff"],
                    cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    universal_newlines=True, check=False,
                )
                self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, "80\n", ""))


if __name__ == "__main__":
    unittest.main()
