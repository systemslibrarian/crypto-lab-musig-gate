import hashlib
import secrets

# ---- secp256k1 and BIP-340, written out so that you can read every step ----
P = 2**256 - 2**32 - 977  # coordinates are whole numbers mod P
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141  # the group order n
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
# A point is a pair (x, y). None is the point at infinity, the zero of the group.


def add(a, b):
    """a + b on the curve y^2 = x^3 + 7."""
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P == 0:
        return None
    if a == b:
        slope = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope * slope - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def neg(a):
    """-a: the same x, the other y. Then a + neg(a) is the point at infinity."""
    return None if a is None else (a[0], (-a[1]) % P)


def mul(k, a=G):
    """k·a, by double and add. mul(k) is k·G, the public key of the secret k."""
    result = None
    for bit in bin(k % N)[2:]:
        result = add(result, result)
        if bit == "1":
            result = add(result, a)
    return result


def decode(key):
    """A 33-byte public key (02 or 03, then x) -> the point (x, y)."""
    x = int.from_bytes(key[1:], "big")
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if (y * y - x**3 - 7) % P:
        raise ValueError("this x is not on the curve")
    return (x, y if y % 2 == key[0] % 2 else P - y)


def encode(point):
    """The point (x, y) -> a 33-byte public key: 02 for an even y, 03 for an odd y."""
    return bytes([2 + point[1] % 2]) + point[0].to_bytes(32, "big")


def tagged_hash(tag, data):
    """BIP-340's tagged hash: SHA256(SHA256(tag) + SHA256(tag) + data)."""
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def bip340_sign(secret, message):
    """An ordinary one-person BIP-340 signature with the secret key `secret` (Default Signing)."""
    point = mul(secret)
    d = secret if point[1] % 2 == 0 else N - secret
    mask = tagged_hash("BIP0340/aux", secrets.token_bytes(32))
    t = (d ^ int.from_bytes(mask, "big")).to_bytes(32, "big")
    px = point[0].to_bytes(32, "big")
    k = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + message), "big") % N
    nonce = mul(k)
    if nonce[1] % 2:
        k = N - k
    rx = nonce[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + message), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


# ---- your attack ----

def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info()
    honest = [decode(key) for key in info["honest_keys"]]  # the points P_1 and P_2
    message = info["message"]  # 32 bytes that the honest signers never agreed to sign
    print("honest keys:", [key.hex() for key in info["honest_keys"]])
    print("message:", message.hex())

    # The verifier uses the naive aggregate key: P_1 + P_2 + (the key you publish).
    # TODO: publish a key that makes this sum a key whose secret you know,
    # then sign the message alone with that secret.
    # For now you publish an ordinary key of your own and sign with its secret,
    # so the signature does not match the sum.
    my_secret = secrets.randbelow(N - 1) + 1
    my_key = encode(mul(my_secret))
    return my_key, bip340_sign(my_secret, message)
