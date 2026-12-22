"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import sm2, sm3  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "sm2-recovery.json").read_text(encoding="utf-8"))
ANNEX = FIXTURE["annex_a"]
REUSED = FIXTURE["reused_nonce"]
FRESH = FIXTURE["fresh_nonce"]
SMALL = FIXTURE["small_key"]
SOLUTION = (ROOT / "solutions" / "reused_nonce.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "reused_nonce.py").read_text(encoding="utf-8")
FORMULA = "d = (s2 - s1) * pow((r1 + s1) - (r2 + s2), -1, N) % N"
# The control: one signature alone, so the unknown nonce k still hides the key.
CONTROL = SOLUTION.replace(FORMULA, "d = -s1 * pow(r1 + s1, -1, N) % N")


def number(hex_text):
    return int(hex_text, 16)


def key(value):
    return value.to_bytes(32, "big")


def reused_pair():
    """The fixture's broken-signer pair, made by the kit's own signer."""
    return oracle.sign_pair("reused-nonce", number(REUSED["secret_key"]), number(REUSED["nonce"]))


def fresh_pair():
    """The two signatures that OpenSSL made with its own random nonces."""
    return oracle.Pair(
        number(FRESH["secret_key"]),
        (number(FRESH["nonce_1"]), number(FRESH["nonce_2"])),
        bytes.fromhex(FRESH["public_key"]),
        (bytes.fromhex(FRESH["message_1"]), bytes.fromhex(FRESH["message_2"])),
        (bytes.fromhex(FRESH["signature_1"]), bytes.fromhex(FRESH["signature_2"])),
    )


def load(source):
    """Compile a program the way run_game.py does, from text instead of a file."""
    code = compile(source, "<program>", "exec")

    def start():
        namespace = {"__name__": "__student__"}
        exec(code, namespace)
        return namespace["recover"]

    return start


class CryptographyTests(unittest.TestCase):
    def test_sm3_gives_the_two_published_digests(self):
        # draft-sca-cfrg-sm3-02, appendix A.1 and A.2.
        self.assertEqual(sm3.digest(b"abc").hex(), "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")
        self.assertEqual(sm3.digest(b"abcd" * 16).hex(), "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732")

    def test_the_published_signature_and_the_fixture_are_reproduced(self):
        self.assertEqual(sm2.N, number(FIXTURE["n"]))
        self.assertEqual(sm2.DEFAULT_ID.decode(), FIXTURE["signer_id"])
        self.assertEqual(sm2.public_key(number(ANNEX["secret_key"])).hex(), ANNEX["public_key"])
        signature, nonce = sm2.sign(number(ANNEX["secret_key"]), bytes.fromhex(ANNEX["message"]), lambda: number(ANNEX["nonce"]))
        self.assertEqual((signature.hex(), nonce), (ANNEX["signature"], number(ANNEX["nonce"])))

        pair = reused_pair()
        self.assertEqual(pair.public_key.hex(), REUSED["public_key"])
        self.assertEqual([m.hex() for m in pair.messages], [REUSED["message_1"], REUSED["message_2"]])
        self.assertEqual([s.hex() for s in pair.signatures], [REUSED["signature_1"], REUSED["signature_2"]])
        self.assertEqual(sm2.message_hash(pair.public_key, pair.messages[0]), number(REUSED["digest_1"]))
        self.assertEqual(sm2.message_hash(pair.public_key, pair.messages[1]), number(REUSED["digest_2"]))

        # OpenSSL's own signatures are accepted, and the kit's signer makes them from the same nonces.
        other = fresh_pair()
        for message, made, used in zip(other.messages, other.signatures, other.nonces):
            self.assertTrue(sm2.verify(other.public_key, message, made))
            self.assertFalse(sm2.verify(other.public_key, message + b"x", made))
            self.assertEqual(sm2.sign(other.secret, message, lambda k=used: k), (made, used))


class GameTests(unittest.TestCase):
    def test_each_win_condition_matters_on_its_own(self):
        pair = reused_pair()
        d = pair.secret
        self.assertEqual(oracle.check(key(d), pair), (True, True))
        for wrong in (sm2.N - d, d + 1, 1, sm2.N - 2):
            self.assertEqual(oracle.check(key(wrong), pair), (True, False))
        for outside in (0, sm2.N - 1, sm2.N, 2**256 - 1):
            self.assertEqual(oracle.check(key(outside), pair), (False, False))
        # The key 3 plus n still fits in 32 bytes: it matches the public key but is not a private key.
        small = oracle.sign_pair("reused-nonce", secret=3)
        self.assertEqual(small.public_key.hex(), SMALL["public_key"])
        self.assertEqual(oracle.check(key(3), small), (True, True))
        self.assertEqual(oracle.check(bytes.fromhex(SMALL["secret_key_plus_n"]), small), (False, True))

    def test_titles_name_the_first_thing_that_went_wrong(self):
        pair, other = reused_pair(), fresh_pair()
        small = oracle.sign_pair("reused-nonce", secret=3)
        no_match = "This key does not match the public key"
        cases = (
            (number(REUSED["recovered_key"]), pair, True, "Private key recovered", "d*G is the public key"),
            (0, pair, False, "Not a private key", "you returned 0"),
            (sm2.N - 1, pair, False, "Not a private key", "you returned n - 1, which is -1 mod n"),
            (sm2.N, pair, False, "Not a private key", "reduce your result mod n"),
            (sm2.N + 3, small, False, "Not a private key", "reduce your result mod n"),
            (number(REUSED["negated_key"]), pair, False, no_match, "you returned n - d"),
            (number(REUSED["one_signature_value"]), pair, False, no_match, "the same nonce k"),
            (number(FRESH["reuse_formula_value"]), other, False, no_match, "two different nonces"),
        )
        for value, against, won, title, detail in cases:
            result = oracle.Game("reused-nonce", against).finish(key(value))
            self.assertEqual((result.won, result.title), (won, title))
            self.assertIn(detail, result.detail)

    def test_info_gives_public_values_only_and_every_game_is_new(self):
        facts = oracle.Game("reused-nonce", reused_pair()).info()
        self.assertEqual({name: value.hex() for name, value in facts.items()}, {
            name: REUSED[name] for name in ("public_key", "message_1", "signature_1", "message_2", "signature_2")
        })
        everything = b"".join(facts.values()).hex()
        for secret in (REUSED["secret_key"], REUSED["negated_key"], REUSED["nonce"]):
            self.assertNotIn(secret, everything)
        for exercise in oracle.EXERCISES:
            first, second = oracle.sign_pair(exercise), oracle.sign_pair(exercise)
            self.assertNotEqual(first.secret, second.secret)
            self.assertNotEqual(first.nonces[0], second.nonces[0])
            self.assertEqual(first.messages, (b"Approve invoice 1042", b"Approve invoice 9001"))
            for pair in (first, second):
                self.assertEqual(pair.nonces[0] == pair.nonces[1], exercise == "reused-nonce")
                self.assertNotEqual(pair.signatures[0][:32], pair.signatures[1][:32])
                for message, signature in zip(pair.messages, pair.signatures):
                    self.assertTrue(sm2.verify(pair.public_key, message, signature))
            self.assertFalse(oracle.judge(key(first.secret), second).won)
        with self.assertRaises(ValueError):
            oracle.create_game("another-game")

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        pair = reused_pair()
        for wrong in (None, "", "00" * 32, b"", bytes(31), bytes(33), 7, 7.5, 2**300, True, [0] * 32, (bytes(16), bytes(16))):
            with self.assertRaises(TypeError):
                oracle.Game("reused-nonce", pair).finish(wrong)
        for right in (bytearray(key(pair.secret)), memoryview(key(pair.secret))):
            self.assertTrue(oracle.Game("reused-nonce", pair).finish(right).won)
        for wrong in (("please",), (None,), (0,), (b"",), ({},), (None, None), ([1],)):
            with self.assertRaises(TypeError):
                oracle.Game("reused-nonce", pair).info(*wrong)
        game = oracle.Game("reused-nonce", pair)
        for empty in ((), ([],), ((),)):  # as on the page, an empty list means no argument
            game.info(*empty)
        for _ in range(oracle.INFO_LIMIT - 3):
            game.info()
        # The ninth call is refused for its number before its argument is looked at, as on the page.
        with self.assertRaises(RuntimeError):
            game.info("please")

    def test_the_program_sees_only_info_and_a_caught_error_still_ends_the_game(self):
        game = oracle.create_game("reused-nonce")
        self.assertEqual([name for name in dir(game) if not name.startswith("_")], ["finish", "info"])
        seen, _ = run_game.open_oracle(game)
        self.assertEqual(repr(seen), "<oracle: info>")
        with self.assertRaises(AttributeError):
            seen.finish  # noqa: B018
        cheat = SOLUTION.replace("    info = oracle.info()\n", "    try:\n        oracle.info('please')\n    except TypeError:\n        pass\n    info = oracle.info()\n")
        self.assertNotEqual(cheat, SOLUTION)
        with self.assertRaises(TypeError):
            run_game.play(load(cheat)(), "reused-nonce")


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_starter_do_not(self):
        self.assertNotEqual(CONTROL, SOLUTION)
        no_match = "This key does not match the public key"
        for _ in range(3):
            self.assertTrue(run_game.play(load(SOLUTION)(), "reused-nonce").won)
            self.assertEqual(run_game.play(load(CONTROL)(), "reused-nonce").title, no_match)
            self.assertEqual(run_game.play(load(SOLUTION)(), "fresh-nonce").title, no_match)

        def play_fixture(source, pair):
            return load(source)()(oracle.Game("reused-nonce", pair)).hex()

        self.assertEqual(play_fixture(SOLUTION, reused_pair()), REUSED["recovered_key"])
        self.assertEqual(play_fixture(CONTROL, reused_pair()), REUSED["one_signature_value"])
        self.assertEqual(play_fixture(SOLUTION, fresh_pair()), FRESH["reuse_formula_value"])

    def test_the_starter_does_not_give_the_formula_away(self):
        for given in ("s2 - s1", "s1 - s2", "r1 + s1", "(r + s)", "same nonce", "subtract"):
            self.assertNotIn(given, STARTER)
        self.assertEqual(STARTER.count("TODO"), 1)

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, extra, line in (
            ("solutions", [], "reused-nonce: 2/2 wins"),
            ("starters", [], "reused-nonce: 0/2 wins"),
            ("solutions", ["--exercise", "fresh-nonce"], "fresh-nonce: 0/2 wins"),
        ):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "reused_nonce.py"), "--trials", "2", *extra]
            done = subprocess.run(command, capture_output=True, text=True, check=True, cwd=ROOT)
            self.assertIn(line, done.stdout)
            self.assertEqual("Not a private key" in done.stdout, folder == "starters")


if __name__ == "__main__":
    unittest.main()
