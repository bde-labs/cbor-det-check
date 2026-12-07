# cbor-det-check

CBOR data can be well-formed yet unsuitable for deterministic encoding.

![Checks](https://github.com/bde-labs/cbor-det-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/cbor-det-check cbor-det-check check 9fff
pipx install git+https://github.com/bde-labs/cbor-det-check
python3 -B -m cbor_det_check canon 9fff
```

From a clone:

```text
$ python3 -B -m cbor_det_check check --file samples/indefinite-map.hex
bytes: 12
error INDEFINITE_LENGTH at 0: indefinite-length items are not allowed (Section 4.2.1)
error KEY_ORDER at 6: this map key sorts before the key at offset 1 (bytewise order)
result: not-deterministic
summary: 2 errors, 0 warnings, 0 infos
$ python3 -B -m cbor_det_check canon --file samples/indefinite-map.hex
a263416d74216346756ef5
```

## Commands and options

Use `check HEX` to inspect one hex-encoded CBOR item or `canon HEX` to rewrite a valid item. Use `--file PATH` in place of HEX to read ASCII hex from a file. Both commands accept `--json`, `--strict`, `--length-first`, and `--max-depth N` (1 to 256, default 256). Strict mode treats informational findings as failures. Exit status is 0 for success, 1 for findings or refused rewriting, and 2 for input or usage errors.

## What it checks

The checker covers RFC 8949 Section 3 and Appendix F well-formedness, Section 4.2.1 deterministic encoding, and optional Section 4.2.3 length-first order. It checks Section 5.6.1 key equality with Erratum 8589: `f97e00` and `f9fe00` are different keys. It also checks UTF-8 validity.

## The f818 finding

The widely used `cbor/test-vectors` file lists `f818` (`simple(24)`) as a normal round-trip value. RFC 8949 Section 3.3 says a two-byte `0xf8` sequence with a second byte below `0x20` is not well-formed, so this tool reports `BAD_SIMPLE`. Its vectors are rebuilt from the RFC text, not copied.

## Scope and non-goals

This tool does not support diagnostic notation, CDDL, COSE/CWT, CBOR sequences, dCBOR, tag content checks, JSON conversion, or raw binary input. NaN and negative zero are informational findings because Section 4.2.2 leaves their treatment to the protocol.

## Contributing

Issues, fixtures, and pull requests are welcome.

Report bugs and request features at https://github.com/bde-labs/cbor-det-check/issues. Ask questions and share ideas at https://github.com/bde-labs/cbor-det-check/discussions.
