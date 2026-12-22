# n, the order of the SM2 group. Private keys, nonces, r and s are numbers mod N.
N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123


def recover(oracle) -> bytes:
    info = oracle.info()
    # An SM2 signature is 64 bytes: r (32 bytes), then s (32 bytes).
    sig1, sig2 = info["signature_1"], info["signature_2"]
    r1, s1 = int.from_bytes(sig1[:32], "big"), int.from_bytes(sig1[32:], "big")
    r2, s2 = int.from_bytes(sig2[:32], "big"), int.from_bytes(sig2[32:], "big")
    print("message 1:", info["message_1"])
    print("r1:", sig1[:32].hex())
    print("s1:", sig1[32:].hex())
    print("message 2:", info["message_2"])
    print("r2:", sig2[:32].hex())
    print("s2:", sig2[32:].hex())

    # TODO: find the private key d. SM2 makes s with this signing equation:
    #     s = (1 + d)^-1 * (k - r*d)  (mod N)
    # Here k is the signer's secret nonce, and ^-1 means the inverse mod N.
    # In Python, pow(a, -1, N) gives the inverse of a mod N.
    # Return d as 32 bytes, most significant byte first: d.to_bytes(32, "big").
    # For now this returns 32 zero bytes, the number 0, which is not a private key.
    return bytes(32)
