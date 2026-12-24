# MuSig Gate Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-musig-gate/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/rogue_key.py` and read it. The top half is a small secp256k1 toolkit:
   adding points, multiplying a point by a number, reading and writing 33-byte public keys,
   and an ordinary one-person BIP-340 signature. The bottom half, `forge`, is yours.
2. Run it. It publishes an ordinary key of its own and signs with that key's secret, so it
   wins no games yet.

   ```sh
   python3 run_game.py starters/rogue_key.py
   ```

3. Change `forge` until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

Two honest signers publish their public keys P_1 and P_2. You publish the third key, last.
The aggregate key is made with the naive rule: the plain sum P_1 + P_2 + your key. The honest
signers never sign anything.

| Your program receives | It must return |
| --- | --- |
| `oracle.info()["honest_keys"]`: P_1 and P_2, 33 bytes each | your public key, 33 bytes (02 or 03, then x) |
| `oracle.info()["message"]`: 32 bytes | a 64-byte BIP-340 signature on that message |

End `forge` with `return rogue_key, signature`.

Every game makes two new honest signers and a new message. You win a game when

1. your key is a point on the curve,
2. the BIP-340 verifier accepts your signature under the naive aggregate key
   P_1 + P_2 + your key, and
3. the same verifier refuses the same signature under the BIP-327 aggregate key of the same
   three keys, a_1·P_1 + a_2·P_2 + a_3·(your key). Here a_1 and a_3 are hashes of the whole
   key list and of that key, and BIP-327 gives the second key the coefficient a_2 = 1.

You may call `oracle.info()` up to 8 times per game, and you return one answer.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/rogue_key.py`: the program for you to finish.
- `solutions/rogue_key.py`: one worked answer. Try it yourself first.
- `oracle.py`: the two honest signers, both aggregation rules and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the curve code that judges your answer, and small helper functions. You do not
  need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The curve code here is a slow teaching program. Never use it for a real key. Real MuSig2
software uses BIP-327 key aggregation, and that is the rule the third condition checks.
