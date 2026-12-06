import math
from .decode import decode, Finding, FATAL_CODES
from .encode import Encoder, key_order, shortest_float

DETERMINISTIC_CODES = ('NOT_SHORTEST_ARG', 'NOT_SHORTEST_FLOAT', 'INDEFINITE_LENGTH', 'KEY_ORDER')
VALIDITY_CODES = ('INVALID_UTF8', 'DUPLICATE_KEY')
SEVERITY_RANK = {'error': 0, 'warning': 1, 'info': 2}
CANON_BLOCKERS = FATAL_CODES + ('TRAILING_BYTES',) + VALIDITY_CODES


def key_identity(item):
    if item.identity is not None:
        return item.identity
    kind, value = item.kind, item.value
    if kind in ('uint', 'nint'):
        identity = ('int', value)
    elif kind in ('bytes', 'text', 'simple'):
        identity = (kind, value)
    elif kind == 'float':
        if math.isnan(value):
            sigbits = {16: 10, 32: 23, 64: 52}[item.float_width]
            identity = ('nan', item.float_bits >> (item.float_width - 1), (item.float_bits & ((1 << sigbits) - 1)) << (64 - sigbits))
        else:
            identity = ('float', value)
    elif kind == 'tag':
        identity = ('tag', value, key_identity(item.children[0]))
    else:
        values = []
        for child in item.children:
            values.append(key_identity(child))
        if kind == 'array':
            identity = ('array', tuple(values))
        else:
            pairs = []
            for i in range(0, len(values), 2):
                pairs.append((values[i], values[i + 1]))
            identity = ('map', frozenset(pairs))
    item.identity = identity
    return identity


def check_item(item, length_first=False):
    findings = []
    encoder = Encoder(length_first)

    def add(severity, code, offset, message):
        findings.append(Finding(severity, code, offset, message))

    def walk(node):
        if not node.head_short:
            add('error', 'NOT_SHORTEST_ARG', node.offset, 'the argument is not in its shortest form')
        for offset, short in node.chunk_heads:
            if not short:
                add('error', 'NOT_SHORTEST_ARG', offset, 'the argument is not in its shortest form')
        if node.indefinite:
            add('error', 'INDEFINITE_LENGTH', node.offset, 'indefinite-length items are not allowed (Section 4.2.1)')
        if node.kind == 'float':
            width, _ = shortest_float(node)
            if width < node.float_width:
                add('error', 'NOT_SHORTEST_FLOAT', node.offset, 'this float fits in %d bits with the same value' % width)
            if math.isnan(node.value):
                add('info', 'NAN', node.offset, 'NaN handling is a protocol choice (Section 4.2.2)')
            elif node.value == 0 and math.copysign(1, node.value) < 0:
                add('info', 'NEGATIVE_ZERO', node.offset, 'negative zero is a protocol choice (Section 4.2.2)')
        if node.kind == 'map':
            seen = {}
            previous = None
            for i in range(0, len(node.children), 2):
                key = node.children[i]
                identity = key_identity(key)
                if identity in seen:
                    add('error', 'DUPLICATE_KEY', key.offset, 'this map key equals the key at offset %d' % seen[identity])
                else:
                    seen[identity] = key.offset
                encoded = key_order(encoder.encode(key), length_first)
                if previous is not None and identity != previous[0] and encoded < previous[1]:
                    order = 'length-first' if length_first else 'bytewise'
                    add('error', 'KEY_ORDER', key.offset, 'this map key sorts before the key at offset %d (%s order)' % (previous[2], order))
                previous = (identity, encoded, key.offset)
        for child in node.children:
            walk(child)

    walk(item)
    return findings


def sort_findings(findings):
    return sorted(findings, key=lambda f: (f.offset, SEVERITY_RANK[f.severity], f.code))


def check_bytes(data, length_first=False, max_depth=256):
    item, findings = decode(data, max_depth)
    try:
        if item is not None:
            findings.extend(check_item(item, length_first))
    except RecursionError:
        return None, [Finding('error', 'TOO_DEEP', 0, 'nesting is deeper than %d levels' % max_depth)]
    return item, sort_findings(findings)


def result_of(findings):
    codes = {f.code for f in findings}
    if codes.intersection(FATAL_CODES + ('TRAILING_BYTES',)):
        return 'not-well-formed'
    if codes.intersection(VALIDITY_CODES):
        return 'not-valid'
    if codes.intersection(DETERMINISTIC_CODES):
        return 'not-deterministic'
    return 'deterministic'
