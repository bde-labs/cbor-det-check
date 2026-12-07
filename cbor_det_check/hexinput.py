MAX_HEX_CHARS = 1048576


class InputError(Exception):
    pass


def parse_hex(text: str) -> bytes:
    if len(text) > MAX_HEX_CHARS:
        raise InputError("the hex text is longer than 1048576 characters")
    i = 0
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    if text[i:i + 2] in ("0x", "0X"):
        i += 2
    digits = []
    for offset in range(i, len(text)):
        c = text[offset]
        if c in "0123456789abcdefABCDEF":
            digits.append(c)
        elif c not in " \t\r\n":
            raise InputError("the character at offset %d is not a hex digit" % offset)
    if not digits:
        raise InputError("the input has no hex digits")
    if len(digits) % 2:
        raise InputError("the input has an odd number of hex digits")
    return bytes.fromhex(''.join(digits))
