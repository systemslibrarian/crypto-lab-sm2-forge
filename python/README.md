# SM2 Forge Python kit

This kit plays the same games as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-sm2-forge/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

Run only your own or trusted Python files. The native runner executes the selected file with your
local account’s permissions, including access to files and the network available to that account.

## Start here

1. Open `starters/reused_nonce.py` and read it. It already splits each signature into the numbers
   r and s, and it states SM2's signing equation.
2. Run it. It returns 32 zero bytes, the number 0, which is not a private key. So it wins no games yet.

   ```sh
   python3 run_game.py starters/reused_nonce.py
   ```

3. Take a sheet of paper. Start from the signing equation and find a formula for d. Then write the
   formula in Python and run the program again until it wins.
4. Run the same program against a signer that draws a new nonce for every signature:

   ```sh
   python3 run_game.py starters/reused_nonce.py --exercise fresh-nonce
   ```

On Windows, type `py` instead of `python3`.

## The two exercises

| Exercise | Who signed the two messages | What your program returns |
| --- | --- | --- |
| `reused-nonce` | a broken signer that used one nonce for both messages | the private key, as 32 bytes |
| `fresh-nonce` | a signer that draws a new random nonce for every signature | the same, but here your program should win no games |

`oracle.info()` returns a dictionary with `public_key` (65 bytes: the byte 04, then x and y),
`message_1`, `signature_1`, `message_2` and `signature_2`. A signature is 64 bytes: r, then s. You
may call `oracle.info()` up to 8 times per game, and you return one answer. In the starter, `N` is
the number n, the order of the group.

Every game makes a new private key. You win when your 32 bytes are a number d from 1 to n - 2,
most significant byte first, and d·G is the public key of the game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

Your program runs in a separate Python process. The game keeps its secret values in the runner and
exposes the oracle methods through the game interface. That process boundary is a classroom control.
The selected file still runs with your local account’s permissions, including access to files and
the network available to that account. Run only your own or trusted Python files.

Your program may use 4 seconds for each game. An error, a broken rule or more time than that ends the
whole run. Stopped games are excluded from the win and loss counts.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the two signers and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the SM2 and SM3 code that the two signers use, and small helper functions.
  You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The signers here are small teaching programs. Real software should use a maintained and reviewed
library that draws a new secret nonce for every signature.
