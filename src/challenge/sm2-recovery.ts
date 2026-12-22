/**
 * Challenge game: recover a signer's private key from two of its SM2 signatures.
 *
 * Every game makes a new private key and signs the same two messages with the lab's own signSm2.
 * In the first exercise the signer is the broken one from the exhibit "Reuse one signing nonce":
 * it uses one nonce for both messages. In the second exercise signSm2 draws a new random nonce
 * for every signature, as SM2 requires. The student's program receives only public values: the
 * public key, the two messages and the two signatures. The answer is judged with the lab's own
 * private-key rule and point arithmetic.
 */

import { randomBytes } from '@noble/curves/utils.js';
import {
  createBudgetedGame,
  type KitJudgement,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import { bigIntToBytes, bytesToBigInt, bytesToHex, equalBytes, FIELD_BYTES } from '../sm2/bytes';
import { assertPrivateKey, SM2_CURVE, SM2Point } from '../sm2/curve';
import { signatureToBytes, signSm2 } from '../sm2/sm2';

/** Which signer made the two signatures: the broken one, or the lab's normal one. */
export type Signer = 'reused-nonce' | 'fresh-nonce';

/** `oracle.info()` is free and always returns the same values within one game. */
export const INFO_LIMIT = 8;
/** The answer is the private key as one 32-byte number, most significant byte first. */
export const KEY_BYTES = FIELD_BYTES;
/** Every game signs these two messages, the ones the nonce-reuse exhibit starts with. */
export const MESSAGES: readonly [string, string] = ['Approve invoice 1042', 'Approve invoice 9001'];

/** One public key, two messages and their two signatures, and the secrets that made them. */
export interface SignedPair {
  readonly signer: Signer;
  /** The signer's private key d. It never reaches the student's program. */
  readonly secret: bigint;
  /** The nonces of the two signatures. They never reach the student's program. */
  readonly nonces: readonly [bigint, bigint];
  /** The uncompressed point d·G: the byte 04, then x and y, 65 bytes. */
  readonly publicKey: Uint8Array;
  readonly messages: readonly [Uint8Array, Uint8Array];
  /** Each signature is 64 bytes: r, then s. */
  readonly signatures: readonly [Uint8Array, Uint8Array];
}

export interface SignOptions {
  /** A fixed private key for tests. Real games always draw a new one. */
  readonly secret?: bigint;
  /** A fixed nonce for the broken signer in tests. Real games always draw a new one. */
  readonly nonce?: bigint;
}

/** A uniformly random number from 1 to `largest`. */
function randomNumber(largest: bigint): bigint {
  while (true) {
    const candidate = bytesToBigInt(randomBytes(FIELD_BYTES));
    if (candidate >= 1n && candidate <= largest) return candidate;
  }
}

/** Sign the two messages with one signer, using the lab's own signing code. */
export function signPair(signer: Signer, options: SignOptions = {}): SignedPair {
  const secret = options.secret ?? randomNumber(SM2_CURVE.n - 2n);
  const encoder = new TextEncoder();
  const messages: [Uint8Array, Uint8Array] = [encoder.encode(MESSAGES[0]), encoder.encode(MESSAGES[1])];
  const nonce = options.nonce ?? randomNumber(SM2_CURVE.n - 1n);
  // Without a nonceSource, signSm2 draws a new random nonce for every signature.
  const signing = signer === 'reused-nonce' ? { nonceSource: () => nonce } : {};
  const first = signSm2(secret, messages[0], signing);
  const second = signSm2(secret, messages[1], signing);
  return {
    signer,
    secret,
    nonces: [first.nonce, second.nonce],
    publicKey: first.publicKey,
    messages,
    signatures: [signatureToBytes(first.signature), signatureToBytes(second.signature)],
  };
}

/** The signer used one nonce for both messages. */
export function sameNonce(pair: SignedPair): boolean {
  return pair.nonces[0] === pair.nonces[1];
}

export interface RecoveryEvaluation {
  /** The returned 32 bytes, read as one number, most significant byte first. */
  readonly key: bigint;
  /** The number is from 1 to n − 2, so it can be an SM2 private key at all. */
  readonly isPrivateKey: boolean;
  /** (number mod n)·G is the public key of the game. */
  readonly matchesPublicKey: boolean;
  readonly won: boolean;
}

/** The lab's own rule for private keys, as a yes or no. */
function inPrivateKeyRange(key: bigint): boolean {
  try {
    assertPrivateKey(key);
    return true;
  } catch {
    return false;
  }
}

/** Does (number mod n)·G give this public key? */
function givesPublicKey(number: bigint, publicKey: Uint8Array): boolean {
  const reduced = number % SM2_CURVE.n;
  return reduced !== 0n && equalBytes(SM2Point.BASE.multiply(reduced).toBytes(false), publicKey);
}

/** Judge one answer with the lab's own functions and state each win condition separately. */
export function evaluateRecovery(answer: Uint8Array, pair: SignedPair): RecoveryEvaluation {
  const key = bytesToBigInt(answer);
  const isPrivateKey = inPrivateKeyRange(key);
  const matchesPublicKey = givesPublicKey(key, pair.publicKey);
  return { key, isPrivateKey, matchesPublicKey, won: isPrivateKey && matchesPublicKey };
}

/** Say what happened in plain words, naming the first condition that failed. */
export function explainRecovery(
  result: RecoveryEvaluation,
  pair: SignedPair,
): { readonly title: string; readonly detail: string } {
  if (result.won) {
    return {
      title: 'Private key recovered',
      detail: 'The point d·G for your number d is exactly the public key of this game. So d is the signer’s private key, and two signatures were enough to find it.',
    };
  }
  if (!result.isPrivateKey) {
    const range = 'An SM2 private key is a number from 1 to n − 2.';
    let detail = `Your 32 bytes are the number n or a larger number. ${range} Reduce your result mod n.`;
    if (result.key === 0n) detail = `Your 32 bytes are the number 0. ${range}`;
    // The usual result of dividing with // and then reducing mod n.
    if (result.key === SM2_CURVE.n - 1n) {
      detail = `Your 32 bytes are the number n − 1, which is −1 mod n. ${range} If you divided with / or //, multiply by the inverse pow(a, -1, N) instead.`;
    }
    return { title: 'Not a private key', detail };
  }
  const title = 'This key does not match the public key';
  if (givesPublicKey(SM2_CURVE.n - result.key, pair.publicKey)) {
    return {
      title,
      detail: 'You returned n − d, the negative of the private key. One of your subtractions is the wrong way round.',
    };
  }
  return {
    title,
    detail: sameNonce(pair)
      ? 'The point d·G for your number d is not the public key of this game. Both signatures were made with the same nonce k. Write the signing equation s = (1 + d)⁻¹(k − r·d) mod n once for each signature, and check each step from there to your formula for d.'
      : 'The point d·G for your number d is not the public key of this game. This signer used two different nonces. Two equations with three unknown numbers, d, k₁ and k₂, do not give away d, so the key stays hidden.',
  };
}

function readKey(raw: unknown): Uint8Array {
  if (raw instanceof Uint8Array) {
    if (raw.length === KEY_BYTES) return raw;
    throw new Error(`recover(oracle) must return exactly ${KEY_BYTES} bytes, but it returned ${raw.length} bytes. Turn the key d into bytes with d.to_bytes(32, "big").`);
  }
  if (typeof raw === 'number') {
    throw new Error('recover(oracle) must return the private key as 32 bytes, but it returned a number. Turn the number d into bytes with d.to_bytes(32, "big").');
  }
  if (typeof raw === 'string') {
    throw new Error('recover(oracle) returned text, but it must return 32 bytes. Use d.to_bytes(32, "big"), or bytes.fromhex(...) for hexadecimal text.');
  }
  throw new Error('recover(oracle) must return the private key as exactly 32 bytes, most significant byte first: d.to_bytes(32, "big").');
}

export interface Sm2RecoveryOptions {
  /** Fixed signatures for tests. Real games always make a new key and new signatures. */
  readonly pair?: SignedPair;
}

/** One fresh game for the browser Challenge. */
export function createSm2RecoveryChallenge(
  signer: Signer,
  options: Sm2RecoveryOptions = {},
): StudentGame<Uint8Array> {
  const pair = options.pair ?? signPair(signer);
  const info: WireValue = {
    public_key: pair.publicKey,
    message_1: pair.messages[0],
    signature_1: pair.signatures[0],
    message_2: pair.messages[1],
    signature_2: pair.signatures[1],
  };

  return createBudgetedGame<Uint8Array>({
    budget: 0,
    publicLimit: INFO_LIMIT,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          // A call with no argument arrives as an empty list.
          const empty = Array.isArray(argument) && argument.length === 0;
          if (!empty) throw new Error('Call oracle.info() with nothing between the parentheses.');
          return info;
        },
      },
    },
    parseResult: readKey,
    judge(answer: Uint8Array): KitJudgement {
      const result = evaluateRecovery(answer, pair);
      return {
        won: result.won,
        ...explainRecovery(result, pair),
        record: {
          exercise: signer,
          public_key: bytesToHex(pair.publicKey),
          returned_key: bytesToHex(answer),
          is_private_key: result.isPrivateKey,
          matches_public_key: result.matchesPublicKey,
          signer_key: bytesToHex(bigIntToBytes(pair.secret)),
          same_nonce_in_both_signatures: sameNonce(pair),
        },
      };
    },
  });
}
