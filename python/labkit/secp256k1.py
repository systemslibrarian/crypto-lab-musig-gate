"""secp256k1, BIP-340 verification and BIP-327 key aggregation in plain Python, for this classroom game only.

It is slow, it is not constant time, and nobody has checked it against side channels: never use
it for a real key. It follows the texts of BIP 340
(https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki, sections Specification and
Verification) and BIP 327 (https://github.com/bitcoin/bips/blob/master/bip-0327.mediawiki,
section Key Aggregation). tests/test_kit.py checks it against published BIP 340 test vectors and
BIP 327 KeyAgg vectors.

Your own program does not need this file: the starter carries the few lines of curve
arithmetic that the attack uses.
"""

import hashlib

# The field size p, the group order n and the generator G of secp256k1 (BIP 340, Specification).
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def add(a, b):
    """Add two points. None is the point at infinity."""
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
    return x, (slope * (a[0] - x) - a[1]) % P


def negate(a):
    return None if a is None else (a[0], (P - a[1]) % P)


def multiply(k, point=G):
    """k times a point, by double and add."""
    result = None
    for bit in bin(k % N)[2:]:
        result = add(result, result)
        if bit == "1":
            result = add(result, point)
    return result


def lift_x(x):
    """The point with this x coordinate and an even y, or None (BIP 340, lift_x)."""
    if not 0 <= x < P:
        return None
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return x, (y if y % 2 == 0 else P - y)


def cpoint(key):
    """A 33-byte plain public key -> point; ValueError when it is not one (BIP 327, cpoint)."""
    if len(key) != 33:
        raise ValueError("a plain public key is 33 bytes")
    point = lift_x(int.from_bytes(key[1:], "big"))
    if point is None:
        raise ValueError("x is not the x-coordinate of a point on the curve")
    if key[0] == 2:
        return point
    if key[0] == 3:
        return negate(point)
    raise ValueError("the first byte is not 02 or 03")


def cbytes(point):
    """Point -> 33-byte plain public key."""
    return bytes([2 if point[1] % 2 == 0 else 3]) + point[0].to_bytes(32, "big")


def xbytes(point):
    """Point -> 32-byte x-only public key (BIP 340)."""
    return point[0].to_bytes(32, "big")


def tagged_hash(tag, data):
    """SHA256(SHA256(tag) || SHA256(tag) || data)."""
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + data).digest()


def verify(public, message, signature):
    """BIP 340 Verification. Returns (accepted, reason)."""
    if len(signature) != 64:
        return False, "a signature is 64 bytes"
    if len(public) != 32:
        return False, "an x-only public key is 32 bytes"
    point = lift_x(int.from_bytes(public, "big"))
    if point is None:
        return False, "the public key is not a valid x-coordinate"
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if r >= P:
        return False, "R.x is not below the field size p"
    if s >= N:
        return False, "s is not below the group order n"
    e = int.from_bytes(tagged_hash("BIP0340/challenge", signature[:32] + public + message), "big") % N
    total = add(multiply(s), negate(multiply(e, point)))
    if total is None:
        return False, "s·G − e·P is the point at infinity"
    if total[1] % 2:
        return False, "the recovered R has an odd y"
    if total[0] != r:
        return False, "s·G is not R + e·P"
    return True, "s·G equals R + e·P"


def key_agg_coefficient(keys, key):
    """BIP 327 KeyAggCoeff: 1 for the second distinct key, otherwise a hash of the list and the key."""
    second = next((other for other in keys[1:] if other != keys[0]), bytes(33))
    if key == second:
        return 1
    whole_list = tagged_hash("KeyAgg list", b"".join(keys))
    return int.from_bytes(tagged_hash("KeyAgg coefficient", whole_list + key), "big") % N


def key_agg(keys):
    """BIP 327 KeyAgg: Q = a_1·P_1 + ... + a_u·P_u. ValueError for a bad key or an infinite Q."""
    total = None
    for key in keys:
        total = add(total, multiply(key_agg_coefficient(keys, key), cpoint(key)))
    if total is None:
        raise ValueError("the aggregate key is the point at infinity")
    return total
