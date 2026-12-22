"""The SM2 Forge game: recover a signer's private key from two of its signatures.

Every game makes a new private key and signs the same two messages. In the exercise
"reused-nonce" the signer is broken: it uses one secret nonce for both messages. In the
exercise "fresh-nonce" the signer draws a new random nonce for every signature, as SM2
requires. Your program receives the public key, the two messages and the two signatures,
and returns the private key as 32 bytes.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/.
"""

import secrets
from collections import namedtuple

from labkit import sm2

EXERCISES = ("reused-nonce", "fresh-nonce")
INFO_LIMIT = 8
KEY_BYTES = 32
MESSAGES = (b"Approve invoice 1042", b"Approve invoice 9001")

Pair = namedtuple("Pair", "secret nonces public_key messages signatures")
Result = namedtuple("Result", "won title detail")


def sign_pair(exercise, secret=None, nonce=None):
    """A new key (unless one is given) and the two messages signed by this exercise's signer."""
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    if secret is None:
        secret = secrets.randbelow(sm2.N - 2) + 1
    if exercise == "reused-nonce":
        # The broken signer: one nonce for both messages.
        shared = sm2.fresh_nonce() if nonce is None else nonce
        signed = [sm2.sign(secret, message, lambda: shared) for message in MESSAGES]
    else:
        signed = [sm2.sign(secret, message) for message in MESSAGES]
    signatures, nonces = zip(*signed)
    return Pair(secret, nonces, sm2.public_key(secret), MESSAGES, signatures)


def gives_public_key(number, public_key):
    """Is (number mod n)*G this public key?"""
    reduced = number % sm2.N
    return reduced != 0 and sm2.public_key(reduced) == public_key


def check(answer, pair):
    """Return (is_private_key, matches_public_key) for 32 answer bytes."""
    number = int.from_bytes(answer, "big")
    return 1 <= number <= sm2.N - 2, gives_public_key(number, pair.public_key)


def judge(answer, pair):
    """Check one answer and name the first thing that went wrong."""
    is_private_key, matches_public_key = check(answer, pair)
    number = int.from_bytes(answer, "big")
    if is_private_key and matches_public_key:
        return Result(True, "Private key recovered", "d*G is the public key of this game")
    if not is_private_key:
        what = "you returned n or a larger number, so reduce your result mod n"
        if number == 0:
            what = "you returned 0"
        if number == sm2.N - 1:  # the usual result of dividing with // and then reducing mod n
            what = "you returned n - 1, which is -1 mod n. If you divided with / or //, multiply by the inverse pow(a, -1, N) instead"
        return Result(False, "Not a private key", f"an SM2 private key is a number from 1 to n - 2; {what}")
    title = "This key does not match the public key"
    if gives_public_key(sm2.N - number, pair.public_key):
        return Result(False, title, "you returned n - d: one of your subtractions is the wrong way round")
    if pair.nonces[0] == pair.nonces[1]:
        return Result(False, title, "both signatures use the same nonce k, so check your steps from the signing equation to d")
    return Result(False, title, "the two signatures use two different nonces, so they do not give away d")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, pair=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._pair = pair or sign_pair(exercise)
        self._calls = 0

    def info(self, *arguments):
        """The public values: the public key, both messages and both signatures."""
        # The same checks in the same order as the page: every call counts, then the argument
        # must be empty. The page cannot tell info() from info([]), so neither does this.
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        if arguments and arguments not in (([],), ((),)):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        pair = self._pair
        return {
            "public_key": pair.public_key,
            "message_1": pair.messages[0],
            "signature_1": pair.signatures[0],
            "message_2": pair.messages[1],
            "signature_2": pair.signatures[1],
        }

    def finish(self, answer):
        if isinstance(answer, (bytes, bytearray, memoryview)):
            answer = bytes(answer)
            if len(answer) != KEY_BYTES:
                raise TypeError(f"recover(oracle) must return exactly 32 bytes, but it returned {len(answer)} bytes. Use d.to_bytes(32, \"big\").")
            return judge(answer, self._pair)
        if isinstance(answer, (int, float)) and not isinstance(answer, bool):
            raise TypeError("recover(oracle) must return the private key as 32 bytes, but it returned a number. Use d.to_bytes(32, \"big\").")
        if isinstance(answer, str):
            raise TypeError("recover(oracle) returned text, but it must return 32 bytes. Use d.to_bytes(32, \"big\").")
        raise TypeError("recover(oracle) must return the private key as exactly 32 bytes, most significant byte first: d.to_bytes(32, \"big\").")


def create_game(exercise):
    return Game(exercise)
