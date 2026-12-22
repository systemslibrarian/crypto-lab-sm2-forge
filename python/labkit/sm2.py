"""SM2 signatures over curveSM2 in plain Python, for this classroom game only.

It is slow, it is not constant time, and nobody has checked it for side channels: never
use it for a real key. It follows draft-shen-sm2-ecdsa-02, sections 5.1.4.4, 5.2.1 and 5.3.1,
with the curve from RFC 8998, section 3.2.1. tests/test_kit.py checks it against a published
signature and against signatures made by OpenSSL.

Your own program does not need this file. A solution only needs whole numbers.
"""

import secrets

from labkit import sm3

# The field size p, the coefficients a and b, the group order n and the base point G.
P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
A = P - 3
B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
G = (
    0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7,
    0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0,
)
# The signer identifier that this lab uses by default (RFC 8998, for certificates).
DEFAULT_ID = b"1234567812345678"


def _add(a, b):
    """Add two points. None is the point at infinity."""
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = (3 * a[0] * a[0] + A) * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return x, (slope * (a[0] - x) - a[1]) % P


def multiply(k, point=G):
    """k times a point, by double and add."""
    result = None
    for bit in bin(k)[2:]:
        result = _add(result, result)
        if bit == "1":
            result = _add(result, point)
    return result


def _bytes(number):
    return number.to_bytes(32, "big")


def public_key(secret):
    """The point secret*G as 65 bytes: 04, then x and y."""
    x, y = multiply(secret)
    return b"\x04" + _bytes(x) + _bytes(y)


def message_hash(public, message, identity=DEFAULT_ID):
    """e = SM3(Z_A || M) as a number. Z_A is a hash of the signer's identifier, curve and public key."""
    parts = [(8 * len(identity)).to_bytes(2, "big"), identity, *map(_bytes, (A, B, *G)), public[1:]]
    return int.from_bytes(sm3.digest(sm3.digest(b"".join(parts)) + message), "big")


def fresh_nonce():
    """A new random number from 1 to n - 1."""
    return secrets.randbelow(N - 1) + 1


def sign(secret, message, nonce_source=fresh_nonce):
    """Sign one message. Returns (r || s as 64 bytes, the nonce that was used)."""
    e = message_hash(public_key(secret), message)
    for _ in range(1024):
        k = nonce_source()
        r = (e + multiply(k)[0]) % N
        if r == 0 or r + k == N:
            continue
        s = pow(1 + secret, -1, N) * (k - r * secret) % N
        if s != 0:
            return _bytes(r) + _bytes(s), k
    raise RuntimeError("no usable nonce")


def verify(public, message, signature):
    """Accept when (e + x) mod n is r, where (x, y) = s*G + (r + s)*P."""
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    t = (r + s) % N
    if not (1 <= r < N and 1 <= s < N and t != 0):
        return False
    point = int.from_bytes(public[1:33], "big"), int.from_bytes(public[33:], "big")
    total = _add(multiply(s), multiply(t, point))
    return total is not None and (message_hash(public, message) + total[0]) % N == r
