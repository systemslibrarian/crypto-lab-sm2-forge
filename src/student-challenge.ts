import { addNativeKitNotice } from './native-kit-notice';
import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import reusedNonceSolution from '../python/solutions/reused_nonce.py?raw';
import reusedNonceStarter from '../python/starters/reused_nonce.py?raw';
import { createSm2RecoveryChallenge, INFO_LIMIT } from './challenge/sm2-recovery';

/** The shared panel can also run JavaScript. This lab offers Python only, so this is never shown. */
const UNUSED_JAVASCRIPT = 'async function attack() { return new Uint8Array(32); }';

const RECOVERY_SUCCESS = 'Recovery success is the share of fresh games you won. A game counts as won when your 32 bytes are a number d from 1 to n − 2 and d·G is the public key of that game. Exactly one number does that. The result is about the two signers in this lab: the deliberately broken one and the normal one. It says nothing about any real SM2 software.';

const INPUT_HINT = 'Return the private key d as exactly 32 bytes, most significant byte first: d.to_bytes(32, "big").';

const API_HINT = 'def recover(oracle) -> bytes. Call oracle.info() with nothing between the parentheses. It returns a dictionary with "public_key" (65 bytes: the byte 04, then x and y), "message_1", "signature_1", "message_2" and "signature_2". A signature is 64 bytes: r, then s.';

const BUDGET = `Calling oracle.info() is free. You may call it up to ${INFO_LIMIT} times per game. You return one answer per game.`;

const READING = [
  {
    href: 'https://datatracker.ietf.org/doc/html/draft-shen-sm2-ecdsa-02#section-5.2.1',
    label: 'SM2 draft, section 5.2.1: how a signature is made (steps A3 and A6)',
  },
  { href: 'https://doi.org/10.17487/RFC8998', label: 'RFC 8998, section 3.2.1: the curve and the number n' },
];

export const reusedNonce: StudentExercise<Uint8Array> = {
  id: 'sm2-reused-nonce',
  label: 'Recover the key when one nonce was used twice',
  description:
    'A broken signer used the same secret nonce k for two different messages. The lab’s verifier accepts both signatures.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      'SM2 signatures over curveSM2, made with this lab’s own signing code. A signature is the pair (r, s), and s = (1 + d)⁻¹(k − r·d) mod n. Here d is the private key and k is a secret nonce. This signer is deliberately broken: it signs both messages with one nonce.',
    game:
      'You receive the public key, the two messages and their two signatures. Return the private key. You need only whole numbers: +, − and · mod n, and one inverse mod n.',
    budget: BUDGET,
    predict:
      'Each signature gives you one equation. Which numbers in the two equations are unknown? Decide from this how often two signatures with one shared nonce give away the private key: never, sometimes or always.',
    notes: [
      'The starter has the number n under the name N, and it splits each signature into r and s.',
      'The inverse of x mod n is the number y with x·y = 1 mod n. To divide by x mod n, multiply by y. In Python, y = pow(x, -1, N). The operators / and // do not divide mod n.',
      'Work on paper first. The exhibit “Reuse one signing nonce” in step 03 shows the finished formula, so use it only to check your own.',
    ],
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedNonceStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedNonceSolution,
    title: 'Solve each equation for k, then compare them',
    prediction: 'Every fresh game is won: 100% success.',
    explanation:
      'Multiply the signing equation by 1 + d and solve it for the nonce: k = s + (r + s)·d mod n. Both signatures used the same k, so s₁ + (r₁ + s₁)·d = s₂ + (r₂ + s₂)·d. Only d is unknown now, and one division mod n gives it. In ECDSA a repeated nonce repeats r, so everyone can see it. In SM2, r = (e + x₁) mod n also contains the message hash e, so the two r values differ. The signer in the second exercise draws a new nonce for every signature, so the two equations share no k.',
  },
  createGame: () => createSm2RecoveryChallenge('reused-nonce'),
};

export const freshNonce: StudentExercise<Uint8Array> = {
  id: 'sm2-fresh-nonce',
  label: 'Run the same attack against fresh nonces',
  description:
    'This signer draws a new random nonce for every signature, as SM2 requires. Everything else is the same as in the first exercise.',
  inputHint: INPUT_HINT,
  apiHint: API_HINT,
  metric: { kind: 'recovery', explanation: RECOVERY_SUCCESS },
  card: {
    construction:
      'The same signature scheme, the same signing code and the same two messages. The only difference: the signer draws a new random number k from 1 to n − 1 for each signature.',
    game:
      'You receive the same kind of public values as in the first exercise. Run your program from the first exercise here without changing it.',
    budget: BUDGET,
    predict: 'Before you run, count the unknown numbers in the two signing equations again. How often will your program recover the key here?',
    links: READING,
  },
  starter: UNUSED_JAVASCRIPT,
  python: { starter: reusedNonceStarter, apiHint: API_HINT },
  worked: {
    source: UNUSED_JAVASCRIPT,
    pythonSource: reusedNonceSolution,
    title: 'The same program, against fresh nonces',
    prediction: 'No fresh game is won: 0% success.',
    explanation:
      'This is the program from the first exercise, unchanged. Now the two equations are k₁ = s₁ + (r₁ + s₁)·d and k₂ = s₂ + (r₂ + s₂)·d. They hold three unknown numbers: d, k₁ and k₂. The program sets k₁ and k₂ equal, which is false here, so it returns a number that is not the key. The repair is in the signer and not in the verifier: the lab’s verifier accepts the signatures of both signers.',
  },
  createGame: () => createSm2RecoveryChallenge('fresh-nonce'),
};

export function mountSm2ForgeChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [reusedNonce, freshNonce],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover a signer’s private key from two of its SM2 signatures.',
    intro:
      'In step 03, the exhibit “Reuse one signing nonce” recovers a private key for you. Now you find the recovery formula yourself, write it in Python and measure how often it works. A nonce is a secret random number that a signer may use for one signature only. The first signer uses one nonce for both messages. The second signer uses a new nonce each time, and there the same program should fail.',
    rules:
      'Every game makes a new private key d and signs the same two messages. You win a game when your 32 bytes are a number from 1 to n − 2, and that number times the base point G is the public key you were given. Step 01 lists the point G and the number n. This n is the order of the group: the points G, 2·G, 3·G and so on start again after n steps. An exception, a wrong return type or a timeout stops the run as an error. It is never counted as a win.',
    runtimeHint:
      'Every game starts your program again from the beginning, with a new private key. Your Python runs inside this page, in a separate worker. A program that needs more than 4 seconds is stopped, and the next run starts clean.',
    traceHint:
      'This shows what your program received and what the lab decided about your number. Your program never sees the signer’s private key or its nonces.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write down how often you expect each exercise to be won.',
        'On paper, solve the signing equation for the nonce k. Do this once for each signature.',
        'Set the two results equal, find a formula for d and write it in Python. Compare your measured success with your prediction.',
        'Switch to the second exercise and run the same program. Explain which step of your calculation is false there.',
        'Look at the two r values that the starter prints. Explain why they differ in SM2 even when the nonce is the same.',
      ],
      handIn: 'Hand in your calculation, your program, the exported results of both exercises and one sentence that says which of the received values your formula did not need.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: { href: 'sm2-forge-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'sm2-forge-challenge.json',
    onMount: addNativeKitNotice,
  });
}
