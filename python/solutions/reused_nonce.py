N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123


def recover(oracle) -> bytes:
    info = oracle.info()
    sig1, sig2 = info["signature_1"], info["signature_2"]
    r1, s1 = int.from_bytes(sig1[:32], "big"), int.from_bytes(sig1[32:], "big")
    r2, s2 = int.from_bytes(sig2[:32], "big"), int.from_bytes(sig2[32:], "big")

    # Signing equation:            s = (1 + d)^-1 * (k - r*d)   (mod N)
    # Multiply both sides by 1+d:  s + s*d = k - r*d
    # Solve for the nonce:         k = s + (r + s)*d
    # So each signature is one equation with the two unknown numbers k and d.

    # The same nonce k was used twice, so the two right-hand sides are equal:
    #     s1 + (r1 + s1)*d = s2 + (r2 + s2)*d
    # Collect d on one side:
    #     ((r1 + s1) - (r2 + s2)) * d = s2 - s1
    # Dividing mod N means multiplying by the inverse.
    d = (s2 - s1) * pow((r1 + s1) - (r2 + s2), -1, N) % N

    # Only r and s were needed: no message, no hash and no public key.
    return d.to_bytes(32, "big")
