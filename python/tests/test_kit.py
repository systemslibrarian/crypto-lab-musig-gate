"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import secp256k1 as curve  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "rogue-key.json").read_text(encoding="utf-8"))
ROGUE = FIXTURE["rogue"]
CONTROL = FIXTURE["control"]
THIRD = FIXTURE["honest_third_signer"]


def h(text):
    return bytes.fromhex(text)


def fixture_group():
    return oracle.Group(tuple(h(key) for key in FIXTURE["honest_keys"]), h(FIXTURE["message"]))


def conditions(key, signature, fixed_rule="bip327"):
    result = oracle.evaluate(h(key) if isinstance(key, str) else key, h(signature) if isinstance(signature, str) else signature,
                             fixture_group(), fixed_rule)
    return result.key_is_point, result.naive_accepts, result.fixed_rejects, result.won


class CurveTests(unittest.TestCase):
    def test_published_bip340_rows_and_bip327_keyagg_cases(self):
        for index, row in FIXTURE["bip340_rows"].items():
            accepted, _ = curve.verify(h(row["public_key"]), h(row["message"]), h(row["signature"]))
            self.assertEqual(accepted, row["valid"], index)
        for case in FIXTURE["key_agg_cases"]:
            keys = [h(key) for key in case["keys"]]
            self.assertEqual(oracle.aggregate_key(keys, "bip327").hex(), case["aggregate_key"])
            self.assertEqual(oracle.aggregate_key(keys, "naive").hex(), case["naive_aggregate_key"])

    def test_the_reference_fixture_is_reproduced(self):
        honest = [curve.multiply(int(secret, 16)) for secret in FIXTURE["honest_secrets"]]
        self.assertEqual([curve.cbytes(point).hex() for point in honest], FIXTURE["honest_keys"])
        t = int(ROGUE["target_secret_t"], 16)
        rogue = curve.add(curve.multiply(t), curve.negate(curve.add(honest[0], honest[1])))
        self.assertEqual(curve.cbytes(rogue).hex(), ROGUE["rogue_key"])
        for case, key in ((ROGUE, ROGUE["rogue_key"]), (CONTROL, CONTROL["third_key"]), (THIRD, THIRD["third_key"])):
            keys = [h(k) for k in FIXTURE["honest_keys"]] + [h(key)]
            self.assertEqual(oracle.aggregate_key(keys, "naive").hex(), case["naive_aggregate_key"])
            self.assertEqual(oracle.aggregate_key(keys, "bip327").hex(), case["bip327_aggregate_key"])
        keys = [h(k) for k in FIXTURE["honest_keys"]] + [h(THIRD["third_key"])]
        self.assertEqual([format(curve.key_agg_coefficient(keys, key), "064x") for key in keys], THIRD["bip327_coefficients"])
        self.assertIsNone(oracle.aggregate_key([h(k) for k in FIXTURE["honest_keys"]] + [h(FIXTURE["infinity_key"])], "naive"))
        with self.assertRaises(ValueError):
            curve.cpoint(h(FIXTURE["not_a_point"]))


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        self.assertEqual(conditions(ROGUE["rogue_key"], ROGUE["signature"]), (True, True, True, True))
        self.assertEqual(conditions(ROGUE["rogue_key"], ROGUE["signature"], "naive"), (True, True, False, False))
        flipped = bytearray(h(ROGUE["signature"]))
        flipped[63] ^= 1
        self.assertEqual(conditions(ROGUE["rogue_key"], bytes(flipped)), (True, False, True, False))
        self.assertEqual(conditions(CONTROL["third_key"], CONTROL["signature"]), (True, False, True, False))
        self.assertEqual(conditions(FIXTURE["not_a_point"], ROGUE["signature"]), (False, False, True, False))
        prefix = bytearray(h(ROGUE["rogue_key"]))
        prefix[0] = 4
        self.assertEqual(conditions(bytes(prefix), ROGUE["signature"]), (False, False, True, False))
        self.assertEqual(conditions(FIXTURE["infinity_key"], ROGUE["signature"]), (True, False, True, False))
        self.assertEqual(conditions(THIRD["third_key"], THIRD["signature"]), (True, False, False, False))
        other = fixture_group()._replace(message=bytes(32))
        self.assertFalse(oracle.evaluate(h(ROGUE["rogue_key"]), h(ROGUE["signature"]), other).naive_accepts)

    def test_titles_name_the_first_failure_as_the_page_does(self):
        group = fixture_group()

        def title(key, signature, fixed_rule="bip327"):
            return oracle.judge(h(key), h(signature), group, fixed_rule).title

        self.assertEqual(title(ROGUE["rogue_key"], ROGUE["signature"]), "Rogue key accepted: you signed alone for the group")
        self.assertEqual(title(FIXTURE["not_a_point"], ROGUE["signature"]), "Your key is not a point on the curve")
        self.assertEqual(title(FIXTURE["infinity_key"], ROGUE["signature"]), "The naive aggregate key is the point at infinity")
        self.assertEqual(title(CONTROL["third_key"], CONTROL["signature"]), "The naive verifier refused this signature")
        self.assertEqual(title(ROGUE["rogue_key"], ROGUE["signature"], "naive"), "BIP-327 accepted it too")

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = oracle.Game("rogue-key", fixture_group()).info()
        self.assertEqual(set(facts), {"honest_keys", "message"})
        self.assertEqual([key.hex() for key in facts["honest_keys"]], FIXTURE["honest_keys"])
        self.assertNotIn(FIXTURE["honest_secrets"][0], json.dumps([key.hex() for key in facts["honest_keys"]]))
        first, second = oracle.create_game("rogue-key").info(), oracle.create_game("rogue-key").info()
        self.assertEqual([len(key) for key in first["honest_keys"]], [33, 33])
        self.assertEqual(len(first["message"]), 32)
        self.assertNotEqual(first["honest_keys"], second["honest_keys"])
        self.assertNotEqual(first["message"], second["message"])

    def test_wrong_answers_and_misuse_stop_the_game(self):
        key, signature = h(ROGUE["rogue_key"]), h(ROGUE["signature"])
        self.assertTrue(oracle.Game("rogue-key", fixture_group()).finish((key, signature)).won)
        self.assertTrue(oracle.Game("rogue-key", fixture_group()).finish({"message": key, "tag": signature}).won)
        for wrong in (None, 7, "text", key, [key, signature], (key, signature, b""), {"message": key}, {"key": key, "signature": signature}):
            with self.assertRaises(TypeError):
                oracle.Game("rogue-key", fixture_group()).finish(wrong)
        for wrong in ((key.hex(), signature), {"message": key, "tag": "sig"}):
            with self.assertRaises(TypeError):
                oracle.Game("rogue-key", fixture_group()).finish(wrong)
        for wrong in ((key[1:], signature), (key, signature[:63])):
            with self.assertRaisesRegex(ValueError, "Wrong length"):
                oracle.Game("rogue-key", fixture_group()).finish(wrong)
        # As on the page, None, [] and () all mean "no argument"; anything else stops the game.
        facts = oracle.Game("rogue-key", fixture_group()).info()
        for empty in (None, [], ()):
            self.assertEqual(oracle.Game("rogue-key", fixture_group()).info(empty), facts)
        for wrong in (("keys",), (b"",), (0,), (False,), ({},), ([None],), (None, None)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                oracle.Game("rogue-key", fixture_group()).info(*wrong)
        game = oracle.Game("rogue-key", fixture_group())
        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            game.info("keys")
        game = oracle.Game("rogue-key", fixture_group())
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()


class ProgramTests(unittest.TestCase):
    def test_solution_wins_fresh_games_and_the_control_and_starter_do_not(self):
        solution = (ROOT / "solutions" / "rogue_key.py").read_text(encoding="utf-8")
        removed = "rogue = add(mul(t), neg(honest_sum))"
        self.assertIn(removed, solution)
        with tempfile.TemporaryDirectory() as folder:
            # The control is the solution without its key idea: it publishes t·G and subtracts nothing.
            control = Path(folder) / "control.py"
            control.write_text(solution.replace(removed, "rogue = mul(t)"), encoding="utf-8")
            for path, wins in ((ROOT / "solutions" / "rogue_key.py", True), (control, False), (ROOT / "starters" / "rogue_key.py", False)):
                start = run_game.load_program(path)
                for _ in range(2):
                    self.assertEqual(run_game.play(start(), "rogue-key").won, wins, path.name)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, line in (("solutions", "rogue-key: 1/1 wins"), ("starters", "rogue-key: 0/1 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "rogue_key.py"), "--trials", "1"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()
