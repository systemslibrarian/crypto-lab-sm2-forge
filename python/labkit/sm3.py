"""The SM3 hash function in plain Python, for this classroom game only.

You do not need to read this file to do the exercise. It follows draft-sca-cfrg-sm3-02,
sections 4 and 5, and tests/test_kit.py checks it against the two examples in appendix A of
that draft. Real programs should use a maintained, reviewed library.
"""

import struct

__all__ = ["digest"]

IV = (0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600, 0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E)
MASK = 0xFFFFFFFF


def _rotl(word, places):
    return ((word << places) | (word >> (32 - places))) & MASK


def _p0(word):
    return word ^ _rotl(word, 9) ^ _rotl(word, 17)


def _p1(word):
    return word ^ _rotl(word, 15) ^ _rotl(word, 23)


# The round constants T_j, already rotated by j mod 32 places (sections 4.2 and 5.3.3).
_ROUND_CONSTANTS = [_rotl(0x79CC4519 if j < 16 else 0x7A879D8A, j % 32) for j in range(64)]


def _compress(state, block):
    """The compression function CF with the message expansion ME (sections 5.3.2 and 5.3.3)."""
    w = list(struct.unpack(">16I", block))
    for j in range(16, 68):
        w.append(_p1(w[j - 16] ^ w[j - 9] ^ _rotl(w[j - 3], 15)) ^ _rotl(w[j - 13], 7) ^ w[j - 6])
    a, b, c, d, e, f, g, h = state
    for j in range(64):
        a12 = _rotl(a, 12)
        ss1 = _rotl((a12 + e + _ROUND_CONSTANTS[j]) & MASK, 7)
        ss2 = ss1 ^ a12
        if j < 16:
            ff, gg = a ^ b ^ c, e ^ f ^ g
        else:
            ff, gg = (a & b) | (a & c) | (b & c), (e & f) | (~e & g)
        tt1 = (ff + d + ss2 + (w[j] ^ w[j + 4])) & MASK
        tt2 = (gg + h + ss1 + w[j]) & MASK
        d, c, b, a = c, _rotl(b, 9), a, tt1
        h, g, f, e = g, _rotl(f, 19), e, _p0(tt2)
    return tuple(new ^ old for new, old in zip((a, b, c, d, e, f, g, h), state))


def digest(data):
    """The 32-byte SM3 digest of data."""
    # Padding (section 5.2): a 1 bit, zero bits, then the length in bits as a 64-bit number.
    padded = data + b"\x80" + bytes((55 - len(data)) % 64) + (8 * len(data)).to_bytes(8, "big")
    state = IV
    for start in range(0, len(padded), 64):
        state = _compress(state, padded[start:start + 64])
    return struct.pack(">8I", *state)
