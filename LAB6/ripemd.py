"""RIPEMD-128 and RIPEMD-160, written out from the specification.

Dobbertin, Bosselaers and Preneel, "RIPEMD-160: A strengthened version of
RIPEMD" (1996), with RIPEMD-128 from the same paper.

Both functions work like MD4: the message is padded to a multiple of 64
bytes, cut into 16 little-endian 32-bit words per block, and every block is
mixed into the state by two independent lines of rounds (left and right)
whose results are combined at the end.  RIPEMD-160 keeps five state words
and runs five rounds of 16 steps on each line; RIPEMD-128 keeps four words
and runs four rounds.

Wolfram's Hash offers "RIPEMD160" but has no RIPEMD-128, and OpenSSL has
dropped RIPEMD-128 too, which is why the lab carries its own implementation.
"""

import struct

MASK = 0xFFFFFFFF

# Order in which the 16 message words are read, step by step.
R_LEFT = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
]
R_RIGHT = [
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
]

# Left-rotation amounts, step by step.
S_LEFT = [
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
]
S_RIGHT = [
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
]

IV = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]


def _rol(x, n):
    x &= MASK
    return ((x << n) | (x >> (32 - n))) & MASK


# The five Boolean functions, one per round.
def _f1(x, y, z):
    return x ^ y ^ z


def _f2(x, y, z):
    return (x & y) | (~x & z)


def _f3(x, y, z):
    return (x | ~y) ^ z


def _f4(x, y, z):
    return (x & z) | (y & ~z)


def _f5(x, y, z):
    return x ^ (y | ~z)


def _pad(message):
    """MD4-style padding: a 1 bit, zeros, then the bit length (64 bits, LE)."""
    bit_length = (8 * len(message)) & 0xFFFFFFFFFFFFFFFF
    padded = message + b"\x80"
    padded += b"\x00" * ((56 - len(padded)) % 64)
    return padded + struct.pack("<Q", bit_length)


def _blocks(message):
    padded = _pad(message)
    for start in range(0, len(padded), 64):
        yield struct.unpack("<16I", padded[start:start + 64])


def ripemd160(message):
    """The 20-byte RIPEMD-160 digest of `message` (bytes)."""
    functions = [_f1, _f2, _f3, _f4, _f5]
    k_left = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    k_right = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
    h = list(IV)

    for x in _blocks(bytes(message)):
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            rnd = j // 16
            # left line: rounds use f1, f2, f3, f4, f5
            t = _rol(al + functions[rnd](bl, cl, dl) + x[R_LEFT[j]] + k_left[rnd],
                     S_LEFT[j]) + el
            al, el, dl, cl, bl = el, dl, _rol(cl, 10), bl, t & MASK
            # right line: rounds use f5, f4, f3, f2, f1
            t = _rol(ar + functions[4 - rnd](br, cr, dr) + x[R_RIGHT[j]] + k_right[rnd],
                     S_RIGHT[j]) + er
            ar, er, dr, cr, br = er, dr, _rol(cr, 10), br, t & MASK
        h = [
            (h[1] + cl + dr) & MASK,
            (h[2] + dl + er) & MASK,
            (h[3] + el + ar) & MASK,
            (h[4] + al + br) & MASK,
            (h[0] + bl + cr) & MASK,
        ]
    return struct.pack("<5I", *h)


def ripemd128(message):
    """The 16-byte RIPEMD-128 digest of `message` (bytes)."""
    functions = [_f1, _f2, _f3, _f4]
    k_left = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC]
    k_right = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x00000000]
    h = list(IV[:4])

    for x in _blocks(bytes(message)):
        al, bl, cl, dl = h
        ar, br, cr, dr = h
        for j in range(64):
            rnd = j // 16
            # left line: rounds use f1, f2, f3, f4
            t = _rol(al + functions[rnd](bl, cl, dl) + x[R_LEFT[j]] + k_left[rnd],
                     S_LEFT[j])
            al, dl, cl, bl = dl, cl, bl, t
            # right line: rounds use f4, f3, f2, f1
            t = _rol(ar + functions[3 - rnd](br, cr, dr) + x[R_RIGHT[j]] + k_right[rnd],
                     S_RIGHT[j])
            ar, dr, cr, br = dr, cr, br, t
        h = [
            (h[1] + cl + dr) & MASK,
            (h[2] + dl + ar) & MASK,
            (h[3] + al + br) & MASK,
            (h[0] + bl + cr) & MASK,
        ]
    return struct.pack("<4I", *h)


HASHES = {"RIPEMD-128": ripemd128, "RIPEMD-160": ripemd160}


def digest_hex(name, message):
    return HASHES[name](message).hex()


def digest_int(name, message):
    """The digest read as one big-endian number, as the lab asks (decimal)."""
    return int(digest_hex(name, message), 16)
