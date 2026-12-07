import struct
from typing import NamedTuple

DEFAULT_MAX_DEPTH = 256
FATAL_CODES = ("TRUNCATED", "RESERVED_AI", "BAD_SIMPLE", "BAD_BREAK", "BAD_INDEFINITE", "BAD_CHUNK", "TOO_DEEP")


class Finding(NamedTuple):
    severity: str
    code: str
    offset: int
    message: str


class Item:
    def __init__(self, kind, offset, value=None, indefinite=False, head_short=True):
        self.kind = kind
        self.offset = offset
        self.value = value
        self.children = []
        self.indefinite = indefinite
        self.float_bits = None
        self.float_width = None
        self.head_short = head_short
        self.chunk_heads = []
        self.identity = None


class _Fatal(Exception):
    def __init__(self, code, offset, message):
        self.finding = Finding("error", code, offset, message)


def decode(data: bytes, max_depth=DEFAULT_MAX_DEPTH):
    pos = 0
    findings = []

    def fail(code, offset, message):
        raise _Fatal(code, offset, message)

    def parse(depth, parent_offset=0):
        nonlocal pos
        start = pos
        if depth > max_depth:
            fail("TOO_DEEP", start, "nesting is deeper than %d levels" % max_depth)
        if pos >= len(data):
            fail("TRUNCATED", parent_offset, "the input ends before this item is complete")
        first = data[pos]
        pos += 1
        major, ai = first >> 5, first & 31
        if 28 <= ai <= 30:
            fail("RESERVED_AI", start, "additional information 28 to 30 is reserved")
        if ai == 31 and major == 7:
            fail("BAD_BREAK", start, "a break stop code is not allowed here")
        if ai == 31 and major in (0, 1, 6):
            fail("BAD_INDEFINITE", start, "major type %d cannot have indefinite length" % major)
        arg = ai
        short = True
        if 24 <= ai <= 27:
            size = 1 << (ai - 24)
            if len(data) - pos < size:
                fail("TRUNCATED", start, "the input ends before this item is complete")
            arg = int.from_bytes(data[pos:pos + size], 'big')
            pos += size
            if major != 7:
                short = arg >= (24, 256, 65536, 4294967296)[ai - 24]
        if major == 7:
            if ai == 24 and arg < 32:
                fail("BAD_SIMPLE", start, "a two-byte simple value must be 32 or more (Section 3.3)")
            if ai in (25, 26, 27):
                width = (16, 32, 64)[ai - 25]
                item = Item('float', start, struct.unpack({16: '>e', 32: '>f', 64: '>d'}[width], arg.to_bytes(width // 8, 'big'))[0])
                item.float_width, item.float_bits = width, arg
                return item
            return Item('simple', start, arg)
        kinds = ('uint', 'nint', 'bytes', 'text', 'array', 'map', 'tag')
        indefinite = ai == 31
        value = arg if major in (0, 6) else (-1 - arg if major == 1 else None)
        item = Item(kinds[major], start, value, indefinite, short)
        if major in (2, 3):
            chunks = []
            while True:
                chunk_start = start
                length = arg
                if indefinite:
                    chunk_start = pos
                    if pos >= len(data):
                        fail('TRUNCATED', start, 'the input ends before this item is complete')
                    b = data[pos]
                    if b == 255:
                        pos += 1
                        break
                    cm, ca = b >> 5, b & 31
                    if 28 <= ca <= 30:
                        fail('RESERVED_AI', pos, 'additional information 28 to 30 is reserved')
                    if cm != major or ca == 31:
                        fail('BAD_CHUNK', pos, 'an indefinite-length string chunk must be a definite-length string of the same major type')
                    pos += 1
                    length = ca
                    cs = True
                    if ca >= 24:
                        size = 1 << (ca - 24)
                        if len(data) - pos < size:
                            fail('TRUNCATED', chunk_start, 'the input ends before this item is complete')
                        length = int.from_bytes(data[pos:pos + size], 'big')
                        pos += size
                        cs = length >= (24, 256, 65536, 4294967296)[ca - 24]
                    item.chunk_heads.append((chunk_start, cs))
                if len(data) - pos < length:
                    fail('TRUNCATED', chunk_start, 'the input ends before this item is complete')
                chunk = data[pos:pos + length]
                pos += length
                chunks.append(chunk)
                if major == 3:
                    try:
                        chunk.decode('utf-8')
                    except UnicodeDecodeError:
                        findings.append(Finding('error', 'INVALID_UTF8', chunk_start, 'the text string is not valid UTF-8'))
                if not indefinite:
                    break
            item.value = b''.join(chunks)
        elif major in (4, 5, 6):
            count = 1 if major == 6 else arg * (2 if major == 5 else 1)
            if not indefinite and (arg if major == 5 else count) > len(data) - pos:
                fail('TRUNCATED', start, 'the input ends before this item is complete')
            while indefinite or len(item.children) < count:
                if indefinite and pos < len(data) and data[pos] == 255 and (major == 4 or len(item.children) % 2 == 0):
                    pos += 1
                    break
                item.children.append(parse(depth + 1, start))
        return item

    try:
        root = parse(0)
        if pos < len(data):
            findings.append(Finding('error', 'TRAILING_BYTES', pos, '%d bytes follow the first item' % (len(data) - pos)))
        return root, findings
    except _Fatal as exc:
        return None, [exc.finding]
    except RecursionError:
        return None, [Finding('error', 'TOO_DEEP', 0, 'nesting is deeper than %d levels' % max_depth)]
