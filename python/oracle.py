"""The MuSig Gate game: publish a rogue key last and sign alone for the group.

Every game makes two new honest signers and a new 32-byte message. The honest signers publish
their public keys and never sign anything. You publish the third key, last, and return one
BIP-340 signature on the message. You win when the signature verifies under the NAIVE
aggregate key (the plain sum of the three keys) and the same signature is refused under the
BIP-327 aggregate key of the same three keys.

This file is a separate Python version of the game on the page. It uses only the Python
standard library and labkit/secp256k1.py.
"""

import secrets
from collections import namedtuple

from labkit import secp256k1 as curve

EXERCISES = ("rogue-key",)
HONEST_SIGNERS = 2
MESSAGE_BYTES = 32
KEY_BYTES = 33
SIGNATURE_BYTES = 64
INFO_LIMIT = 8

Group = namedtuple("Group", "honest_keys message")
Evaluation = namedtuple("Evaluation", "key_is_point naive_key fixed_key naive_accepts fixed_rejects won naive_reason fixed_reason")
Result = namedtuple("Result", "won title detail")

SHAPE = (
    f"forge(oracle) must return two bytes values: your public key ({KEY_BYTES} bytes), "
    f"then the signature ({SIGNATURE_BYTES} bytes). End your function with: return rogue_key, signature"
)


def new_honest_group():
    """Two new honest signers and a new message. Their secret keys end with this function."""
    keys = tuple(curve.cbytes(curve.multiply(secrets.randbelow(curve.N - 1) + 1)) for _ in range(HONEST_SIGNERS))
    return Group(keys, secrets.token_bytes(MESSAGE_BYTES))


def naive_key_agg(keys):
    """The BROKEN rule: Q = P_1 + P_2 + ... with no coefficients."""
    total = None
    for key in keys:
        total = curve.add(total, curve.cpoint(key))
    if total is None:
        raise ValueError("the naive aggregate key is the point at infinity")
    return total


def aggregate_key(keys, rule):
    """The x-only aggregate key under one rule, or None when that rule cannot form one."""
    try:
        point = naive_key_agg(keys) if rule == "naive" else curve.key_agg(keys)
    except ValueError:
        return None
    return curve.xbytes(point)


def read_answer(answer):
    """Check the answer in the same order as the page. Every refusal ends the game as an error."""
    if isinstance(answer, bytes):
        raise TypeError(f"forge(oracle) returned one bytes value. {SHAPE}")
    if isinstance(answer, tuple) and len(answer) == 2:
        if not all(isinstance(value, bytes) for value in answer):
            raise TypeError("forge(oracle) must return tuple[bytes, bytes]: your public key, then the signature.")
        rogue_key, signature = answer
    elif isinstance(answer, dict) and set(answer) == {"message", "tag"}:
        rogue_key, signature = answer["message"], answer["tag"]
        if not isinstance(rogue_key, bytes):
            raise TypeError(f"Your public key must be bytes. {SHAPE}")
        if not isinstance(signature, bytes):
            raise TypeError(f"The signature must be bytes. {SHAPE}")
    else:
        raise TypeError(SHAPE)
    if len(rogue_key) != KEY_BYTES:
        raise ValueError(f"Wrong length: your public key must be exactly {KEY_BYTES} bytes (02 or 03, then the x-coordinate), but it has {len(rogue_key)} bytes.")
    if len(signature) != SIGNATURE_BYTES:
        raise ValueError(f"Wrong length: the signature must be exactly {SIGNATURE_BYTES} bytes (R.x, then s), but it has {len(signature)} bytes.")
    return rogue_key, signature


def evaluate(rogue_key, signature, group, fixed_rule="bip327"):
    """Each win condition on its own. Real games always use BIP-327 as the fixed rule."""
    try:
        curve.cpoint(rogue_key)
        key_is_point = True
    except ValueError:
        key_is_point = False
    keys = list(group.honest_keys) + [rogue_key]
    naive_key = aggregate_key(keys, "naive") if key_is_point else None
    fixed_key = aggregate_key(keys, fixed_rule) if key_is_point else None
    naive = curve.verify(naive_key, group.message, signature) if naive_key else None
    fixed = curve.verify(fixed_key, group.message, signature) if fixed_key else None
    naive_accepts = naive is not None and naive[0]
    fixed_rejects = fixed is None or not fixed[0]
    return Evaluation(key_is_point, naive_key, fixed_key, naive_accepts, fixed_rejects,
                      naive_accepts and fixed_rejects,
                      naive[1] if naive else "no aggregate key", fixed[1] if fixed else "no aggregate key")


def explain(result):
    """Name the first condition that failed, with the same titles as the page."""
    if result.won:
        return Result(True, "Rogue key accepted: you signed alone for the group",
                      f"the naive verifier accepted your signature and BIP-327 refused it: {result.fixed_reason}")
    if not result.key_is_point:
        return Result(False, "Your key is not a point on the curve", "a public key is 02 or 03, then the x-coordinate of a curve point")
    if result.naive_key is None:
        return Result(False, "The naive aggregate key is the point at infinity", "your key cancelled the honest keys completely")
    if not result.naive_accepts:
        return Result(False, "The naive verifier refused this signature",
                      f"{result.naive_reason}; it must verify under P_1 + P_2 + your key")
    return Result(False, "BIP-327 accepted it too", "BIP-327 must refuse the same signature")


def judge(rogue_key, signature, group, fixed_rule="bip327"):
    return explain(evaluate(rogue_key, signature, group, fixed_rule))


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise="rogue-key", group=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._group = group or new_honest_group()
        self._calls = 0

    def info(self, *arguments):
        """The public values: the two honest public keys and the message."""
        # The same order as the page: count the call first, then read its argument.
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        # The page receives info(), info(None), info([]) and info(()) alike: no argument.
        if arguments not in ((), (None,), ([],), ((),)):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {"honest_keys": list(self._group.honest_keys), "message": self._group.message}

    def finish(self, answer):
        rogue_key, signature = read_answer(answer)
        return judge(rogue_key, signature, self._group)


def create_game(exercise):
    return Game(exercise)
