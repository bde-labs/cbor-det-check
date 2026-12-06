import math
import struct


def head(major, arg):
    if arg < 24:
        return bytes([(major << 5) | arg])
    for ai, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if arg < 1 << (8 * size):
            return bytes([(major << 5) | ai]) + arg.to_bytes(size, 'big')
    raise ValueError('argument too large')


def key_order(encoded, length_first):
    return (len(encoded), encoded) if length_first else (encoded,)


def shortest_float(item):
    width, bits = item.float_width, item.float_bits
    sigbits = {16: 10, 32: 23, 64: 52}
    for target in (16, 32):
        if target >= width:
            break
        if math.isnan(item.value):
            shift = sigbits[width] - sigbits[target]
            sig = bits & ((1 << sigbits[width]) - 1)
            if sig & ((1 << shift) - 1):
                continue
            sign = bits >> (width - 1)
            exp = (1 << (target - sigbits[target] - 1)) - 1
            return target, (sign << (target - 1)) | (exp << sigbits[target]) | (sig >> shift)
        fmt = '>e' if target == 16 else '>f'
        try:
            packed = struct.pack(fmt, item.value)
        except OverflowError:
            continue
        value = struct.unpack(fmt, packed)[0]
        if value == item.value and math.copysign(1, value) == math.copysign(1, item.value):
            return target, int.from_bytes(packed, 'big')
    return width, bits


class Encoder:
    def __init__(self, length_first=False):
        self.length_first = length_first
        self.cache = {}

    def encode(self, item):
        cached = self.cache.get(id(item))
        if cached is not None:
            return cached
        kind, value = item.kind, item.value
        if kind == 'uint':
            result = head(0, value)
        elif kind == 'nint':
            result = head(1, -1 - value)
        elif kind in ('bytes', 'text'):
            result = head(2 if kind == 'bytes' else 3, len(value)) + value
        elif kind == 'simple':
            result = bytes([0xe0 | value]) if value < 24 else bytes([0xf8, value])
        elif kind == 'float':
            width, bits = shortest_float(item)
            result = bytes([{16: 0xf9, 32: 0xfa, 64: 0xfb}[width]]) + bits.to_bytes(width // 8, 'big')
        elif kind == 'tag':
            result = head(6, value) + self.encode(item.children[0])
        elif kind == 'array':
            parts = []
            for child in item.children:
                parts.append(self.encode(child))
            result = head(4, len(parts)) + b''.join(parts)
        else:
            pairs = []
            for i in range(0, len(item.children), 2):
                key = self.encode(item.children[i])
                val = self.encode(item.children[i + 1])
                pairs.append((key, val))
            pairs.sort(key=lambda pair: key_order(pair[0], self.length_first))
            result = head(5, len(pairs)) + b''.join(k + v for k, v in pairs)
        self.cache[id(item)] = result
        return result


def canonical(item, length_first=False):
    return Encoder(length_first).encode(item)
