import { readFileSync } from 'node:fs';
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';
import { describe, expect, it } from 'vitest';

import { bigIntToBytes, bytesToHex, hexToBytes } from '../sm2/bytes';
import { SM2_CURVE } from '../sm2/curve';
import { signatureFromBytes, signatureToBytes, signSm2, verifySm2 } from '../sm2/sm2';
import { DEFAULT_SM2_ID } from '../sm2/zdigest';
import {
  createSm2RecoveryChallenge,
  evaluateRecovery,
  explainRecovery,
  INFO_LIMIT,
  KEY_BYTES,
  MESSAGES,
  sameNonce,
  signPair,
  type SignedPair,
  type Signer,
} from './sm2-recovery';

/**
 * Values made by a standalone Python script written from the SM2 draft, after it had reproduced two
 * published signature examples. The OpenSSL command line verified the reused-nonce signatures and
 * made the fresh-nonce signatures itself.
 */
const fixture = JSON.parse(
  readFileSync(new URL('../../python/fixtures/sm2-recovery.json', import.meta.url), 'utf8'),
) as {
  signer_id: string;
  n: string;
  annex_a: Record<'secret_key' | 'nonce' | 'message' | 'public_key' | 'signature', string>;
  reused_nonce: Record<
    'secret_key' | 'nonce' | 'public_key' | 'message_1' | 'signature_1' | 'digest_1' | 'message_2' | 'signature_2'
    | 'digest_2' | 'recovered_key' | 'negated_key' | 'one_signature_value',
    string
  >;
  fresh_nonce: Record<
    'secret_key' | 'nonce_1' | 'nonce_2' | 'public_key' | 'message_1' | 'signature_1' | 'message_2' | 'signature_2'
    | 'reuse_formula_value',
    string
  >;
  small_key: Record<'secret_key' | 'secret_key_plus_n' | 'public_key', string>;
};

const big = (hex: string): bigint => BigInt(`0x${hex}`);
const { n } = SM2_CURVE;
const reduce = (value: bigint): bigint => ((value % n) + n) % n;
const reused = fixture.reused_nonce;
const fresh = fixture.fresh_nonce;

/** The fixture's broken-signer pair, made by the lab's own code from the fixture's key and nonce. */
const reusedPair = (): SignedPair =>
  signPair('reused-nonce', { secret: big(reused.secret_key), nonce: big(reused.nonce) });

/** The two signatures that OpenSSL made with its own random nonces. */
const freshPair = (): SignedPair => ({
  signer: 'fresh-nonce',
  secret: big(fresh.secret_key),
  nonces: [big(fresh.nonce_1), big(fresh.nonce_2)],
  publicKey: hexToBytes(fresh.public_key),
  messages: [hexToBytes(fresh.message_1), hexToBytes(fresh.message_2)],
  signatures: [hexToBytes(fresh.signature_1), hexToBytes(fresh.signature_2)],
});

type Info = Record<'public_key' | 'message_1' | 'signature_1' | 'message_2' | 'signature_2', Uint8Array>;
const info = async (game: StudentGame<Uint8Array>): Promise<Info> => await game.oracles.info([]) as unknown as Info;

function inverse(value: bigint): bigint {
  let [a, b, x, y] = [reduce(value), n, 1n, 0n];
  while (b !== 0n) [a, b, x, y] = [b, a % b, y, x - (a / b) * y];
  return reduce(x);
}

/**
 * The student's program in TypeScript. s = (1 + d)⁻¹(k − r·d) gives k = s + (r + s)·d, and equal
 * nonces give d = (s₂ − s₁)·((r₁ + s₁) − (r₂ + s₂))⁻¹. `both: false` is the control: one signature
 * alone, −s₁·(r₁ + s₁)⁻¹, with the unknown nonce still in it.
 */
function recoverKey(given: Info, both = true): Uint8Array {
  const [first, second] = [signatureFromBytes(given.signature_1), signatureFromBytes(given.signature_2)];
  const t1 = first.r + first.s;
  const t2 = second.r + second.s;
  return bigIntToBytes(both ? reduce((second.s - first.s) * inverse(t1 - t2)) : reduce(-first.s * inverse(t1)));
}

const conditions = (answer: bigint, pair: SignedPair): unknown => {
  const { isPrivateKey, matchesPublicKey, won } = evaluateRecovery(bigIntToBytes(answer), pair);
  return { isPrivateKey, matchesPublicKey, won };
};

describe('SM2 key-recovery Challenge', () => {
  it('pins the free info calls, the key size, the two messages and what info() discloses', async () => {
    expect(INFO_LIMIT).toBe(8);
    expect(KEY_BYTES).toBe(32);
    expect(MESSAGES).toEqual(['Approve invoice 1042', 'Approve invoice 9001']);
    expect(n).toBe(big(fixture.n));

    const given = await info(createSm2RecoveryChallenge('reused-nonce', { pair: reusedPair() }));
    expect(Object.keys(given).sort()).toEqual(['message_1', 'message_2', 'public_key', 'signature_1', 'signature_2']);
    expect(bytesToHex(given.public_key)).toBe(reused.public_key);
    expect(bytesToHex(given.message_1)).toBe(reused.message_1);
    expect(bytesToHex(given.signature_1)).toBe(reused.signature_1);
    expect(bytesToHex(given.message_2)).toBe(reused.message_2);
    expect(bytesToHex(given.signature_2)).toBe(reused.signature_2);

    // Neither the key nor the nonce is ever handed out.
    const everything = Object.values(given).map(bytesToHex).join('');
    for (const secret of [reused.secret_key, reused.negated_key, reused.nonce]) {
      expect(everything).not.toContain(secret);
    }
    const normal = await info(createSm2RecoveryChallenge('fresh-nonce'));
    expect(Object.keys(normal).sort()).toEqual(Object.keys(given).sort());
    expect(new TextDecoder().decode(normal.message_1)).toBe(MESSAGES[0]);
    expect(new TextDecoder().decode(normal.message_2)).toBe(MESSAGES[1]);
  });

  it('reproduces the published signature and the independent fixture with the lab’s own signer', () => {
    expect(new TextDecoder().decode(DEFAULT_SM2_ID)).toBe(fixture.signer_id);
    const annex = fixture.annex_a;
    const published = signSm2(big(annex.secret_key), hexToBytes(annex.message), { nonceSource: () => big(annex.nonce) });
    expect(bytesToHex(published.publicKey)).toBe(annex.public_key);
    expect(bytesToHex(signatureToBytes(published.signature))).toBe(annex.signature);

    const pair = reusedPair();
    expect(pair.secret).toBe(big(reused.secret_key));
    expect(pair.nonces).toEqual([big(reused.nonce), big(reused.nonce)]);
    expect(bytesToHex(pair.publicKey)).toBe(reused.public_key);
    expect(pair.messages.map(bytesToHex)).toEqual([reused.message_1, reused.message_2]);
    expect(pair.signatures.map(bytesToHex)).toEqual([reused.signature_1, reused.signature_2]);
    expect(sameNonce(pair)).toBe(true);

    // OpenSSL's own signatures: the lab's verifier accepts them, and the lab's signer makes them from the same nonces.
    const other = freshPair();
    expect(sameNonce(other)).toBe(false);
    other.signatures.forEach((signature, index) => {
      expect(verifySm2(other.publicKey, other.messages[index], signatureFromBytes(signature)).accepted).toBe(true);
      const again = signSm2(other.secret, other.messages[index], { nonceSource: () => other.nonces[index] });
      expect(bytesToHex(signatureToBytes(again.signature))).toBe(bytesToHex(signature));
    });

    expect(evaluateRecovery(hexToBytes(reused.recovered_key), pair).won).toBe(true);
    expect(evaluateRecovery(hexToBytes(reused.negated_key), pair).won).toBe(false);
    expect(evaluateRecovery(hexToBytes(reused.one_signature_value), pair).won).toBe(false);
    expect(evaluateRecovery(hexToBytes(fresh.reuse_formula_value), other).won).toBe(false);
    expect(evaluateRecovery(hexToBytes(fresh.secret_key), other).won).toBe(true);
  });

  it('is won by the reuse formula in fresh games, and never with one signature or against fresh nonces', async () => {
    for (let trial = 0; trial < 3; trial += 1) {
      const game = createSm2RecoveryChallenge('reused-nonce');
      const outcome = await game.finish(game.parseResult(recoverKey(await info(game))));
      expect(outcome).toMatchObject({ won: true, title: 'Private key recovered' });

      const control = createSm2RecoveryChallenge('reused-nonce');
      const lost = await control.finish(control.parseResult(recoverKey(await info(control), false)));
      expect(lost).toMatchObject({ won: false, title: 'This key does not match the public key' });
      expect(lost.detail).toContain('the same nonce k');

      const normal = createSm2RecoveryChallenge('fresh-nonce');
      const refused = await normal.finish(normal.parseResult(recoverKey(await info(normal))));
      expect(refused).toMatchObject({ won: false, title: 'This key does not match the public key' });
      expect(refused.detail).toContain('two different nonces');

      const starter = createSm2RecoveryChallenge('reused-nonce');
      await info(starter);
      expect(await starter.finish(starter.parseResult(new Uint8Array(32)))).toMatchObject({ won: false, title: 'Not a private key' });
    }
    // The formula and the control are the ones the fixture was made with.
    const given = await info(createSm2RecoveryChallenge('reused-nonce', { pair: reusedPair() }));
    expect(bytesToHex(recoverKey(given))).toBe(reused.recovered_key);
    expect(bytesToHex(recoverKey(given, false))).toBe(reused.one_signature_value);
    const other = await info(createSm2RecoveryChallenge('fresh-nonce', { pair: freshPair() }));
    expect(bytesToHex(recoverKey(other))).toBe(fresh.reuse_formula_value);
  });

  it('draws a new key and new nonces for every game, and only the broken signer repeats a nonce', () => {
    const signers: readonly Signer[] = ['reused-nonce', 'fresh-nonce'];
    for (const signer of signers) {
      const [first, second] = [signPair(signer), signPair(signer)];
      expect(first.secret).not.toBe(second.secret);
      expect(first.nonces[0]).not.toBe(second.nonces[0]);
      expect(bytesToHex(first.publicKey)).not.toBe(bytesToHex(second.publicKey));
      for (const pair of [first, second]) {
        expect(pair.signer).toBe(signer);
        expect(sameNonce(pair)).toBe(signer === 'reused-nonce');
        // r contains the hash of the message, so the two r values differ even when the nonce repeats.
        expect(bytesToHex(pair.signatures[0].subarray(0, 32))).not.toBe(bytesToHex(pair.signatures[1].subarray(0, 32)));
        pair.signatures.forEach((signature, index) => {
          expect(verifySm2(pair.publicKey, pair.messages[index], signatureFromBytes(signature)).accepted).toBe(true);
          const { r, s } = signatureFromBytes(signature);
          expect(reduce(s + (r + s) * pair.secret)).toBe(pair.nonces[index]);
        });
      }
      // A key recovered in one game is the wrong key in the next one.
      expect(conditions(first.secret, second)).toEqual({ isPrivateKey: true, matchesPublicKey: false, won: false });
    }
    // The nonce is drawn again even when the key stays the same, and the key even when the nonce stays.
    const secret = big(reused.secret_key);
    expect(signPair('reused-nonce', { secret }).nonces[0]).not.toBe(signPair('reused-nonce', { secret }).nonces[0]);
    const nonce = big(reused.nonce);
    expect(signPair('reused-nonce', { nonce }).secret).not.toBe(signPair('reused-nonce', { nonce }).secret);
  });

  it('needs a private key in range and a match with the public key, each on its own', () => {
    const pair = reusedPair();
    const d = pair.secret;
    const all = { isPrivateKey: true, matchesPublicKey: true, won: true };
    const wrongKey = { isPrivateKey: true, matchesPublicKey: false, won: false };
    const outside = { isPrivateKey: false, matchesPublicKey: false, won: false };
    expect(conditions(d, pair)).toEqual(all);
    expect(conditions(n - d, pair)).toEqual(wrongKey);
    expect(conditions(d + 1n, pair)).toEqual(wrongKey);
    expect(conditions(1n, pair)).toEqual(wrongKey);
    expect(conditions(n - 2n, pair)).toEqual(wrongKey);
    expect(conditions(0n, pair)).toEqual(outside);
    expect(conditions(n - 1n, pair)).toEqual(outside);
    expect(conditions(n, pair)).toEqual(outside);
    expect(conditions((1n << 256n) - 1n, pair)).toEqual(outside);

    // The key 3 plus n still fits in 32 bytes: it matches the public key but is not a private key.
    const small = signPair('reused-nonce', { secret: big(fixture.small_key.secret_key) });
    expect(bytesToHex(small.publicKey)).toBe(fixture.small_key.public_key);
    expect(big(fixture.small_key.secret_key_plus_n)).toBe(n + 3n);
    expect(conditions(3n, small)).toEqual(all);
    expect(conditions(n + 3n, small)).toEqual({ ...all, isPrivateKey: false, won: false });
    expect(conditions(4n, small)).toEqual(wrongKey);
  });

  it('names the first thing that went wrong in plain words', () => {
    const pair = reusedPair();
    const other = freshPair();
    const explain = (answer: bigint, against = pair): string => {
      const { title, detail } = explainRecovery(evaluateRecovery(bigIntToBytes(answer), against), against);
      return `${title}: ${detail}`;
    };
    expect(explain(pair.secret)).toBe(
      'Private key recovered: The point d·G for your number d is exactly the public key of this game. So d is the signer’s private key, and two signatures were enough to find it.',
    );
    expect(explain(0n)).toBe('Not a private key: Your 32 bytes are the number 0. An SM2 private key is a number from 1 to n − 2.');
    // Division with // gives −1 for many games, and −1 mod n is n − 1.
    expect(explain(n - 1n)).toBe(
      'Not a private key: Your 32 bytes are the number n − 1, which is −1 mod n. An SM2 private key is a number from 1 to n − 2. If you divided with / or //, multiply by the inverse pow(a, -1, N) instead.',
    );
    for (const tooLarge of [n, n + 5n, (1n << 256n) - 1n]) {
      expect(explain(tooLarge)).toBe(
        'Not a private key: Your 32 bytes are the number n or a larger number. An SM2 private key is a number from 1 to n − 2. Reduce your result mod n.',
      );
    }
    const negative = 'This key does not match the public key: You returned n − d, the negative of the private key. One of your subtractions is the wrong way round.';
    expect(explain(n - pair.secret)).toBe(negative);
    expect(explain(n - other.secret, other)).toBe(negative);
    expect(explain(big(reused.one_signature_value))).toBe(
      'This key does not match the public key: The point d·G for your number d is not the public key of this game. Both signatures were made with the same nonce k. Write the signing equation s = (1 + d)⁻¹(k − r·d) mod n once for each signature, and check each step from there to your formula for d.',
    );
    expect(explain(big(fresh.reuse_formula_value), other)).toBe(
      'This key does not match the public key: The point d·G for your number d is not the public key of this game. This signer used two different nonces. Two equations with three unknown numbers, d, k₁ and k₂, do not give away d, so the key stays hidden.',
    );
  });

  it('stops the game on a wrong return type, an argument to info() or too many calls', async () => {
    const pair = reusedPair();
    const answer = hexToBytes(reused.recovered_key);
    const game = createSm2RecoveryChallenge('reused-nonce', { pair });
    expect(game.parseResult(answer)).toBe(answer);
    expect(() => game.parseResult(new Uint8Array(0))).toThrow(/exactly 32 bytes, but it returned 0 bytes/);
    expect(() => game.parseResult(new Uint8Array(31))).toThrow(/exactly 32 bytes, but it returned 31 bytes.*d\.to_bytes\(32, "big"\)/);
    expect(() => game.parseResult(new Uint8Array(33))).toThrow(/exactly 32 bytes, but it returned 33 bytes/);
    expect(() => game.parseResult(12345)).toThrow(/it returned a number.*d\.to_bytes\(32, "big"\)/);
    expect(() => game.parseResult(reused.recovered_key)).toThrow(/returned text.*bytes\.fromhex/);
    for (const wrong of [null, undefined, true, [1, 2, 3], { key: answer }]) {
      expect(() => game.parseResult(wrong)).toThrow(/exactly 32 bytes, most significant byte first/);
    }
    expect(await info(game)).toBeTruthy();
    await expect(game.oracles.info('please')).rejects.toThrow(/nothing between the parentheses/);
    await expect(game.oracles.info([])).rejects.toThrow(/ended/);
    for (const argument of [null, 0, '', {}, new Uint8Array(0), [1], [null, null]]) {
      const other = createSm2RecoveryChallenge('reused-nonce', { pair });
      await expect(other.oracles.info(argument)).rejects.toThrow(/nothing between the parentheses/);
    }

    const busy = createSm2RecoveryChallenge('reused-nonce', { pair });
    for (let call = 0; call < INFO_LIMIT; call += 1) await busy.oracles.info([]);
    await expect(busy.oracles.info('please')).rejects.toThrow(/at most 8 calls/);
  });

  it('records the answer, both conditions and the signer’s key after the game', async () => {
    const game = createSm2RecoveryChallenge('reused-nonce', { pair: reusedPair() });
    const outcome = await game.finish(game.parseResult(hexToBytes(reused.recovered_key)));
    expect(outcome.won).toBe(true);
    expect(outcome.record).toEqual({
      exercise: 'reused-nonce',
      public_key: reused.public_key,
      returned_key: reused.recovered_key,
      is_private_key: true,
      matches_public_key: true,
      signer_key: reused.secret_key,
      same_nonce_in_both_signatures: true,
    });

    const normal = createSm2RecoveryChallenge('fresh-nonce', { pair: freshPair() });
    const lost = await normal.finish(normal.parseResult(hexToBytes(fresh.reuse_formula_value)));
    expect(lost.record).toEqual({
      exercise: 'fresh-nonce',
      public_key: fresh.public_key,
      returned_key: fresh.reuse_formula_value,
      is_private_key: true,
      matches_public_key: false,
      signer_key: fresh.secret_key,
      same_nonce_in_both_signatures: false,
    });

    const zero = createSm2RecoveryChallenge('reused-nonce', { pair: reusedPair() });
    expect((await zero.finish(new Uint8Array(32))).record).toMatchObject({ is_private_key: false, matches_public_key: false });
  });
});
