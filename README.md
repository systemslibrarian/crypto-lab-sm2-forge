# SM2 Forge

**GB/T 32918 · GM/T 0003 · RFC 8998**

A browser-only lab for SM2 signatures and public-key encryption. It builds the required curve, exposes the identity digest that precedes every signature, compares both deployed ciphertext byte orders, and demonstrates private-key recovery when a signer reuses one nonce.

> **Not production cryptography — a teaching demo.** Secret values are deliberately inspectable, JavaScript does not promise constant-time execution, and nothing is persisted or sent to a backend.

## What It Is

SM2 is a family of elliptic-curve algorithms standardized in China. This lab hand-rolls the inspectable signing, verification, encryption, decryption, Z_A digest, and nonce-recovery equations over the fixed curveSM2 parameters using `@noble/curves`; SM3 comes from `@li0ard/sm3`.

In the **Challenge**, students write the nonce-reuse recovery themselves in Python and measure how often it works: first against a deliberately broken signer that uses one nonce for two messages, then against the lab's normal signer, where the same program fails.

The signature's distinguishing step is:

```text
Z_A = SM3(ENTL_A || ID_A || a || b || Gx || Gy || xA || yA)
e   = SM3(Z_A || message)
```

The security target is correct SM2 signatures and SM2 ciphertexts under strict point validation. The C3 integrity check is `SM3(x₂ || M || y₂)`, where `M` is the plaintext bytes and `x₂`, `y₂` encode the shared curve point. The recipient recomputes C3 from the recovered bytes and the same point. See [encryption step A7](https://datatracker.ietf.org/doc/html/draft-shen-sm2-ecdsa-02#section-7.2.1) in the earlier draft for the digest calculation. Anyone with the recipient's public key can create a ciphertext that passes this check. The signature path demonstrates public-key signer verification. The lab does not implement SM2 key exchange, SM4, SM3 internals, or a TLS handshake, and conformance tests do not make this code suitable for protecting real keys.

The opening known-answer checks establish agreement with two published examples. They do not certify SM2 conformance, interoperability with a wire format, or side-channel resistance.

## Exhibits

1. **The Curve** — Load RFC 8998's curveSM2 parameters and reproduce the GM/T 0003.5 / GB/T 32918.5-2017 Annex A signature and Annex C encryption fixtures before later panes unlock. The comparison is component-wise in this lab's teaching layout — the signature's `r` and `s`, and the ciphertext's `C1`, `C2` and `C3` — plus the verification results. The OpenSSL reference stores Annex C inside a DER wrapper, which this lab does not parse, so this is not a DER envelope interoperability claim.
2. **The Signature** — Edit the signer ID, watch ENTL and all eight Z_A inputs assemble, sign a message, then verify with either the same ID or the certificate-verification ID `1234567812345678`. Both verification options supply an ID for the signer whose signature is being checked. Compare the Z_A bytes computed while signing and verifying separately from signature acceptance. This workbench uses the published Annex A test key. The verdict checks the signature with that key and the selected ID. Establishing who owns a verification key requires separate evidence.
3. **The Ciphertext + The Break** — Regroup one ciphertext as standard `C1C3C2` or earlier-draft `C1C2C3`, execute matching and mismatched decoders, then enter the isolated broken path where two valid signatures reuse one nonce and reveal the private key.
4. **Challenge** — Below the three panes. Students derive the recovery formula from the signing equation, write it in Python, run it in the page against fresh games, and then run the same program against fresh nonces. See [Challenge: Recover the Key in Python](#challenge-recover-the-key-in-python).

## When to Use It

- Use the lab to understand SM2 migrations, identity configuration, byte-order interoperability, and signing-nonce failures.
- Use an audited SM2 implementation that fixes the ID and serialization contract explicitly in production.
- Do **not** use this teaching implementation for production keys, certificates, TLS, or regulated deployments.
- Do **not** treat a valid signature as evidence that its nonce generator was safe.

## Live Demo

**https://systemslibrarian.github.io/crypto-lab-sm2-forge/**

Run the published vectors, change the signing identity, cross the two ciphertext layouts, and recover the demonstration key entirely in the browser.

The encryption field accepts multiline plaintext. It encodes the browser text as UTF-8, with each line break represented as one LF byte. C2 has one encrypted byte per plaintext byte. Open **Inspect the bytes fed to the decoder** to see the selected classroom layout as complete hex and its length in bytes.

## Challenge: Recover the Key in Python

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-sm2-forge/#challenge) lets
students write and run Python in the page. It is at intermediate level and has two exercises.

| Exercise | Who signs the two messages | What the program must return |
| --- | --- | --- |
| Reused nonce | a deliberately broken signer that uses one nonce for both messages | the private key `d` as exactly 32 bytes, most significant byte first |
| Fresh nonces | the lab's normal signer, which draws a new random nonce for every signature | the same; the program from the first exercise should fail here |

Every game makes a new private key and new nonces and signs the messages "Approve invoice 1042"
and "Approve invoice 9001" with the default ID. The program calls `oracle.info()`, which is free and
allowed up to 8 times per game, and receives the 65-byte public key, both messages and both 64-byte
signatures (`r`, then `s`). The starter states the signing equation `s = (1 + d)⁻¹(k − r·d) mod n`
([draft-shen-sm2-ecdsa-02, section 5.2.1](https://datatracker.ietf.org/doc/html/draft-shen-sm2-ecdsa-02#section-5.2.1),
step A6). Finding the recovery formula from it is the exercise.

A game is won only when both of these are true:

1. The 32 bytes are a number `d` from 1 to n − 2, the lab's own rule for an SM2 private key.
2. `d·G` is the public key of the game, computed with the lab's own point arithmetic. An SM2 public
   key has both coordinates, so exactly one number in the range matches.

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval.
Predicted from the algebra, not from running the code:

| Program | Reused nonce | Fresh nonces |
| --- | --- | --- |
| Worked solution | wins every game | wins none: it sets `k₁ = k₂`, which is false here |
| Starter, which returns 32 zero bytes | wins none | wins none |
| Control with one signature only, `d = −s₁·(r₁ + s₁)⁻¹` | wins none: the nonce stays in its result | not run |

Two details differ from ECDSA. The two `r` values are different even when the nonce repeats, because
`r = (e + x₁) mod n` contains the message hash `e`. And the recovery needs only the two signatures and
`n`: no message, no hash and no public key.

An exception, a wrong return type or a timeout stops the run as an error and is never counted as a
win. The result is about this lab's two signers, not about any real SM2 software.

The signer, the key rule and the point arithmetic are the ones the exhibits use, in `src/sm2/`. The
rules of the game are in `src/challenge/sm2-recovery.ts`. Python runs in the browser with Pyodide,
which is served from this site and loaded only on the first run.

**Python kit.** The panel links to `sm2-forge-python-kit.zip`, which plays the same games on your own
computer. It needs Python 3.10 or newer and nothing else. Run only your own or trusted Python files.
The native runner executes them with your local account’s permissions. Its source is in [`python/`](python/), with
its own [README](python/README.md).

## What Can Go Wrong

- **Identity mismatch** — a signer and verifier that use different IDs compute different Z_A values and verification fails.
- **Serialization mismatch** — for the demonstrated nonempty payload, `C1C3C2` bytes fed to a `C1C2C3` decoder fail the SM3 integrity check even though both layouts are valid conventions. The workbench also allows a zero-length KDF output as a classroom case. With zero C2 bytes the two orders serialize to the same 97 bytes and both workbench decoders accept them. Use a nonempty payload for the standard encryption example. GB/T 32918.4-2016 §6.1 step A5 and §7.1 step B4 require restarting or rejecting when the KDF produces an all-zero bit string.
- **Nonce reuse** — two signatures over different messages under one `k` expose `d`; the recovered scalar re-derives the victim public key exactly.
- **Malformed C1** — decryption rejects a point that is not on curveSM2 before deriving a shared point.
- **Invalid private key** — SM2 excludes `d = n - 1` because `(1 + d)` would not be invertible modulo `n`.

### OpenSSL deployment advisory — 29 September 2026

The [OpenSSL advisory](https://openssl-library.org/news/secadv/20260929.txt) discloses three implementation side channels relevant to SM2:

- **CVE-2026-54872:** generic EC scalar multiplication leaks nonce information through signing time on platforms using the generic SM2 path. The leak is small and requires many measurements; OpenSSL's dedicated NIST P-256, P-384 and P-521 paths are unaffected by this CVE.
- **CVE-2026-54875:** optimized SM2 scalar multiplication on ARM64/AArch64 and RISC-V leaks through timing/cache access, involving the signing nonce or the decryption private scalar. It affects OpenSSL 4.0, 3.6, 3.5 and 3.4 on those platforms; 3.0, 1.1.1 and 1.0.2 are unaffected by this particular CVE.
- **CVE-2026-77696:** variable-time arithmetic in SM2 signing leaks secret information across platforms. It affects OpenSSL 4.0, 3.6, 3.5, 3.4, 3.0 and 1.1.1; 1.0.2 is unaffected by this particular CVE.

These are attack-model-conditional implementation vulnerabilities, not a break of curveSM2. Observable signing times may, over many signatures, enable lattice/HNP private-key recovery; the advisory does not establish universal practical exploitation. Affected deployments should follow its branch-specific upgrades: 4.0.3, 3.6.5, 3.5.9 or 3.4.8; older supported branches have separate premium-support fixes listed there. OpenSSL 3.1, 3.2 and 3.3 are out of support and were not analysed.

This browser lab uses `@noble/curves` and JavaScript arithmetic, not OpenSSL. Its nonce-reuse demonstration does not measure timing/cache leakage or reproduce these CVEs; passing functional vectors does not establish constant-time execution.

## Real-World Usage

RFC 8998 defines the informational ShangMi TLS 1.3 profile: `TLS_SM4_GCM_SM3` (`0x00C6`), `TLS_SM4_CCM_SM3` (`0x00C7`), `sm2sig_sm3` (`0x0708`), and `curveSM2` (group `41`). Its §3.2.1 identifier rules have two cases: `1234567812345678` is required only when a client or server verifies the peer's SM2 certificate in the Certificate message, and every other use in a TLS 1.3 key exchange MUST use `TLSv1.3+GM+Cipher+Suite`. The RFC also notes that the identifier in a certificate signature depends on the issuing CA, which may choose other values, so implementations should confirm it rather than assume either string.

## How to Run Locally

```bash
npm install
npm run dev
npm test
npm run build
npm run test:e2e
npm run test:a11y
npm run test:challenge-mutations
```

The Vite development URL is `http://localhost:5173/crypto-lab-sm2-forge/` when that port is free. Playwright builds and serves the production bundle on fleet-unique port `4607`.

## Build & Verify

- **20 unit tests** under `src/**/*.test.ts` cover curve construction, ENTL/Z_A, signing, verification, both ciphertext orders, malformed C1 rejection, and nonce-reuse recovery. 8 of them are for the Challenge.
- **2 published KAT fixtures** in [`src/sm2/fixtures.ts`](src/sm2/fixtures.ts) pin the SM2 components of GM/T 0003.5 / GB/T 32918.5-2017 Annex A and Annex C as taken from OpenSSL's executable fixtures. They are stored as the bare `r`/`s` and `C1`/`C2`/`C3` values, not as the reference DER container.
- Every signature and encryption path is cross-checked with `@li0ard/sm2`; `sm-crypto` independently verifies the certificate-verification ID and both cipher-mode serializations.
- **19 rendered claims tests** in [`e2e/claims.spec.ts`](e2e/claims.spec.ts) check the page's verdicts, retirement behavior, ENTL computation, order mismatch, both negative-claim fixtures, and that Continue leaves the destination heading on screen at 1280, 390 and 320 px.
- **13 Challenge browser tests** in [`e2e/challenge.spec.ts`](e2e/challenge.spec.ts) run real Python in the page: starter, solution, control, the second exercise and programs that break a rule. `npm run test:e2e` runs them together with the claims tests.
- **2 full accessibility drives** in [`e2e/a11y.spec.ts`](e2e/a11y.spec.ts) scan desktop and 380px states with axe, arithmetic text contrast, non-text contrast, keyboard reachability, focus visibility, and reflow checks, also with a finished Challenge run and with one that stopped on an error.
- **17 tests for the Python kit** cover its independent Python SM2 and SM3 implementation in [`test_kit.py`](python/tests/test_kit.py) and the local runner’s process and result handling in [`test_separate_process.py`](python/tests/test_separate_process.py). `npm test` runs them before the unit tests.
- [`python/fixtures/sm2-recovery.json`](python/fixtures/sm2-recovery.json) holds values that the page and the kit must both reproduce: the Annex A signature, a nonce-reuse pair that the OpenSSL command line verified, and two signatures that OpenSSL made with its own random nonces.
- **49 deliberate mistakes** in the rules of the Challenge are applied one at a time by `npm run test:challenge-mutations`. Each one changes the production build and makes a named test fail. The measured hashes are in `mutation-evidence-challenge.json`.

## Performance

All arithmetic runs client-side. After the static assets load, the page fetches only one more thing: Python for the Challenge (Pyodide, about 13 MB before transfer compression). It comes from this same site, and only on the first run. The current production bundle is approximately 46 kB gzip JavaScript and 7 kB gzip CSS, including the Challenge panel.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **SM2 deployment profile.** P. Yang. ShangMi (SM) Cipher Suites for TLS 1.3. RFC 8998, 2021. [doi:10.17487/RFC8998](https://doi.org/10.17487/RFC8998). A published SM2 signature and key-exchange deployment profile for TLS 1.3. This Informational RFC is not an IETF recommendation or a specification of SM2 encryption.
- **Key recovery from partially known nonces.** P. Q. Nguyen, I. E. Shparlinski. The Insecurity of the Digital Signature Algorithm with Partially Known Nonces. Journal of Cryptology 15(3), Springer, 2002, pp. 151-176. [doi:10.1007/s00145-002-0021-3](https://doi.org/10.1007/s00145-002-0021-3). Gives a polynomial-time algorithm that recovers a DSA signer's private key from signatures when a small portion of the bits of each nonce is known, by way of lattice reduction and the hidden number problem. The nonce-reuse exhibit and the Challenge need two signatures that share one whole nonce; this paper shows that a few known bits of each nonce, over enough signatures, already give the key away.
- **Weak nonces in deployed signers.** J. Breitner, N. Heninger. Biased Nonce Sense: Lattice Attacks Against Weak ECDSA Signatures in Cryptocurrencies. Financial Cryptography and Data Security (FC 2019), LNCS, Springer, 2019, pp. 3-20. [doi:10.1007/978-3-030-32101-7_1](https://doi.org/10.1007/978-3-030-32101-7_1). Lattice attacks on ECDSA signatures made with weak nonces, run against public signatures from Bitcoin, Ethereum and other systems, including SSH and HTTPS, to recover private keys. ECDSA's signing equation differs from SM2's, but the lesson is this lab's own: a signature that verifies says nothing about the nonce generator that made it.
- **Side channels in a deployed SM2 implementation.** N. Tuveri, S. ul Hassan, C. Pereida García, B. B. Brumley. Side-Channel Analysis of SM2: A Late-Stage Featurization Case Study. Annual Computer Security Applications Conference (ACSAC 2018), ACM, 2018, pp. 147-160. [doi:10.1145/3274694.3274725](https://doi.org/10.1145/3274694.3274725). A security review of the SM2 signature and encryption code added to OpenSSL for its 1.1.1 release. Remote timing, cache timing and electromagnetic measurements show secret information leaking during signing and during decryption, and the authors propose and evaluate countermeasures. This lab's opening reference check states that passing the published vectors does not certify resistance to side channels; this paper shows what such leaks look like in SM2 code.
- **Lattice key recovery against SM2 implementations.** J. Cao, Q. Cheng, J. Weng. EHNP Strikes Back: Analyzing SM2 Implementations. Progress in Cryptology - AFRICACRYPT 2022, LNCS, Springer, 2022, pp. 576-600. [doi:10.1007/978-3-031-17433-9_25](https://doi.org/10.1007/978-3-031-17433-9_25). Analyzes SM2 implementations with the extended hidden number problem (EHNP), a lattice method that turns side-channel information about scalar multiplication into recovery of the private key. EHNP extends the hidden number problem used in the Nguyen and Shparlinski paper above, so this is that line of attack carried over to SM2 implementations.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [ECDSA Forge](https://systemslibrarian.github.io/crypto-lab-ecdsa-forge/)
- [Schnorr Forge](https://systemslibrarian.github.io/crypto-lab-schnorr-forge/)
- [Nonce Lattice](https://systemslibrarian.github.io/crypto-lab-nonce-lattice/)
- [TLS Handshake](https://systemslibrarian.github.io/crypto-lab-tls-handshake/)
- [World Hashes](https://systemslibrarian.github.io/crypto-lab-world-hashes/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
