import AxeBuilder from '@axe-core/playwright';
import { createHash } from 'node:crypto';
import { expect, test, type Page } from '@playwright/test';

async function unlockSignature(page: Page): Promise<void> {
  await page.goto('.');
  await page.getByRole('button', { name: 'Run published vectors' }).click();
  await expect(page.locator('#signature-kat')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#encryption-kat')).toHaveAttribute('data-state', 'pass');
  await page.getByRole('button', { name: 'Continue to the identity digest' }).click();
}

async function unlockCiphertext(page: Page): Promise<void> {
  await unlockSignature(page);
  await page.getByRole('button', { name: 'Build Z_A and sign' }).click();
  await expect(page.locator('#identity-verdict')).toHaveAttribute('data-state', 'pass');
  await page.getByRole('button', { name: 'Continue to ciphertext and nonce reuse' }).click();
}

test('the displayed ENTL equals the displayed UTF-8 identity bit length', async ({ page }) => {
  await unlockSignature(page);
  const identity = 'A界';
  const field = page.getByLabel('Signer identity');
  await expect(field).toHaveAccessibleDescription(/UTF-8 bytes; empty is valid.*ENTL records.*published Annex A test key/);
  await field.fill(identity);
  await page.getByRole('button', { name: 'Build Z_A and sign' }).click();

  const entlHex = await page.locator('[data-part="ENTL"] .flow-value').innerText();
  const displayedBits = Number.parseInt(entlHex, 16);
  const independentlyCountedBits = new TextEncoder().encode(identity).length * 8;
  expect(displayedBits).toBe(independentlyCountedBits);
  await expect(page.locator('[data-part="ENTL"] .flow-detail')).toHaveText(
    `${independentlyCountedBits} identity bits`,
  );
  const parts = await page.locator('#identity-flow .flow-value').allTextContents();
  const digest = createHash('sm3').update(Buffer.from(parts.join(''), 'hex')).digest('hex');
  await expect(page.locator('#za-digest')).toHaveText(digest);
});

test('one signature accepts only when the verifier rebuilds the same Z_A', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await unlockSignature(page);
  await page.getByLabel('Signer identity').fill('non-default@example.cn');
  await page.getByRole('button', { name: 'Build Z_A and sign' }).click();
  const signerDigest = await page.locator('#za-digest').innerText();
  const verifierDigest = page.locator('#verifier-za-digest');
  await expect(page.getByRole('group', { name: 'Signer ID used for verification' }))
    .toHaveAccessibleDescription('Both options supply the signer ID that the verifier uses to rebuild Z_A.');
  const teachingScope = page.locator('#signature-key-scope');
  await expect(teachingScope).toContainText('published Annex A test key', { timeout: 3000 });
  await expect(teachingScope).toContainText('A separate trust check must link the verification key to the person or organization.');

  await expect(page.locator('#identity-verdict')).toHaveAttribute('data-state', 'pass');
  await expect(verifierDigest).toHaveText(signerDigest);
  await page.getByLabel(/certificate-verification ID/).check();
  await expect(page.locator('#identity-verdict')).toHaveAttribute('data-state', 'fail');
  await expect(page.locator('#identity-verdict')).toContainText('different Z_A');
  await expect(page.locator('#identity-failure-log')).toContainText('different Z_A');
  const fields = await page.locator('#identity-flow .flow-value').allTextContents();
  const alternateId = Buffer.from('1234567812345678', 'utf8');
  const alternateLength = Buffer.alloc(2);
  alternateLength.writeUInt16BE(alternateId.length * 8);
  const alternateDigest = createHash('sm3')
    .update(alternateLength)
    .update(alternateId)
    .update(Buffer.from(fields.slice(2).join(''), 'hex'))
    .digest('hex');
  await expect(verifierDigest).toHaveText(alternateDigest);
  expect(alternateDigest).not.toBe(signerDigest);
  const audit = await new AxeBuilder({ page }).include('#signature-output')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);

  await page.getByLabel(/Use the signer's current ID/).check();
  await expect(page.locator('#identity-verdict')).toHaveAttribute('data-state', 'pass');
  await expect(verifierDigest).toHaveText(signerDigest);
  await expect(page.locator('#identity-failure-log')).toBeVisible();
  await page.getByLabel(/certificate-verification ID/).check();

  await page.getByLabel('Signer identity').fill('1234567812345678');
  await expect(page.locator('#signature-output')).toBeHidden();
  await expect(verifierDigest).toBeHidden();
  await expect(page.locator('#signature-retired')).toContainText('retired');
  await page.getByRole('button', { name: 'Build Z_A and sign' }).click();
  const defaultDigest = await page.locator('#za-digest').innerText();
  expect(defaultDigest).not.toBe(signerDigest);
  await expect(verifierDigest).toHaveText(defaultDigest);
  await expect(page.locator('#identity-verdict')).toHaveAttribute('data-state', 'pass');
});

test('empty and multiline signing messages display their exact UTF-8 input', async ({ page }) => {
  await unlockSignature(page);
  const field = page.getByRole('textbox', { name: 'Message', exact: true });
  const sign = page.getByRole('button', { name: 'Build Z_A and sign' });
  await expect(field).toHaveAccessibleDescription('The message is encoded as UTF-8. An empty message adds zero bytes after Z_A.');

  const expectDigest = async (message: Buffer): Promise<void> => {
    const z = Buffer.from(await page.locator('#za-digest').innerText(), 'hex');
    const digest = createHash('sm3').update(z).update(message).digest('hex');
    await expect(page.locator('#message-digest')).toHaveText(digest);
    await expect(page.locator('#identity-verdict')).toHaveAttribute('data-state', 'pass');
  };

  await field.fill('');
  await sign.press('Enter');
  await expect(page.locator('#message-bytes')).toHaveText('0 bytes');
  await expectDigest(Buffer.alloc(0));

  await field.fill('Café\n界');
  await expect(page.locator('#signature-output')).toBeHidden();
  await expect(page.locator('#signature-retired')).toContainText('retired');
  await sign.press('Enter');
  const bytes = '436166c3a90ae7958c';
  await expect(page.locator('#message-bytes')).toHaveText(bytes);
  await expectDigest(Buffer.from(bytes, 'hex'));

  const result = await new AxeBuilder({ page }).include('#pane-signature')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(result.violations).toEqual([]);
});

test('re-selecting the same values does not retire a fresh signature', async ({ page }) => {
  await unlockSignature(page);
  await page.getByRole('button', { name: 'Build Z_A and sign' }).click();
  const id = await page.getByLabel('Signer identity').inputValue();
  await page.getByLabel('Signer identity').fill(id);

  await expect(page.locator('#signature-output')).toBeVisible();
  await expect(page.locator('#signature-retired')).toBeHidden();
  await expect(page.locator('#identity-verdict')).toHaveAttribute('data-state', 'pass');
});

test('both ciphertext layouts succeed, but a cross-order decoder names the mismatch', async ({ page }) => {
  await unlockCiphertext(page);
  const scope = page.locator('#ciphertext-integrity-scope');
  await expect(scope).toContainText('C3 = SM3(x₂ || M || y₂)');
  await expect(scope).toContainText('the coordinates of the shared curve point');
  await expect(scope).toContainText('Anyone with the recipient’s public key can create a ciphertext that passes this check.');
  await expect(scope.getByRole('link', { name: 'Encryption step A7' })).toHaveAttribute('href', 'https://datatracker.ietf.org/doc/html/draft-shen-sm2-ecdsa-02#section-7.2.1');
  await page.getByRole('button', { name: 'Encrypt once' }).click();

  await expect(page.locator('#roundtrip-c1c3c2')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#roundtrip-c1c2c3')).toHaveAttribute('data-state', 'pass');

  await page.getByLabel('Decoder expects').selectOption('C1C2C3');
  await expect(page.locator('#order-verdict')).toHaveAttribute('data-state', 'fail');
  await expect(page.locator('#order-verdict')).toContainText('ORDER MISMATCH');

  await page.getByLabel('Bytes sent on the wire').selectOption('C1C2C3');
  await expect(page.locator('#order-verdict')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#order-negative-claim')).toBeVisible();
  await expect(page.locator('#order-negative-claim')).toContainText(
    'interoperability failure, not a weakness',
  );
});

test('the plaintext comparison preserves a leading UTF-8 byte-order mark', async ({ page }) => {
  await unlockCiphertext(page);
  await page.locator('#encryption-message').fill('\uFEFFBook');
  await page.getByRole('button', { name: 'Encrypt once' }).click();
  await expect(page.locator('#order-verdict')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#roundtrip-c1c3c2')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#roundtrip-c1c2c3')).toHaveAttribute('data-state', 'pass');
});

test('multiline plaintext keeps its line feed in both ciphertext orders', async ({ page }) => {
  await unlockCiphertext(page);
  const message = 'Café\n🔐';
  const plaintext = page.getByRole('textbox', { name: 'Plaintext', exact: true });
  await plaintext.fill(message);
  await expect(plaintext).toHaveValue(message);
  await page.getByRole('button', { name: 'Encrypt once' }).press('Enter');

  const c2 = await page.locator('#component-c2').textContent();
  expect(c2).toMatch(/^[0-9a-f]+$/);
  expect(Buffer.from(c2!, 'hex')).toHaveLength(Buffer.byteLength(message, 'utf8'));
  await expect(page.locator('#roundtrip-c1c3c2')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#roundtrip-c1c2c3')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#order-verdict')).toContainText('matches byte-for-byte');

  await plaintext.fill(message.replace('\n', ''));
  await expect(page.locator('#order-output')).toBeHidden();
  await expect(page.locator('#encryption-retired')).toContainText('retired');
  const scan = await new AxeBuilder({ page }).include('#encryption-message').include('#encryption-payload-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('an empty C2 has identical wire bytes in both classroom layouts', async ({ page }) => {
  await unlockCiphertext(page);
  await page.locator('#encryption-message').fill('');
  await page.getByRole('button', { name: 'Encrypt once' }).click();
  await page.getByLabel('Decoder expects').selectOption('C1C2C3');
  await expect(page.locator('#order-verdict')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#order-verdict')).toContainText('identical wire bytes');
  await expect(page.locator('#component-c2')).toHaveText('0 bytes');
  await expect(page.locator('#order-verdict')).toContainText('classroom case');
  await expect(page.locator('#encryption-payload-scope')).toContainText('Use nonempty plaintext for the standard encryption example');
  const axe = await new AxeBuilder({ page }).include('[aria-labelledby="orders-title"]').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(axe.violations).toEqual([]);
});

test('nonce-reuse fixture has two accepted signatures and an exposed key', async ({ page }) => {
  await unlockCiphertext(page);
  await page.getByRole('button', { name: 'Reuse k, sign twice, recover d' }).click();

  await expect(page.locator('#attack-verify-one')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#attack-verify-two')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#recovery-verdict')).toHaveAttribute('data-state', 'alarm');
  await expect(page.locator('#recovery-verdict')).toContainText('re-derives the victim public key byte-for-byte');
  await expect(page.locator('#nonce-negative-claim')).toBeVisible();
  await expect(page.locator('#nonce-negative-claim')).toContainText(
    /verification does not prove the nonce generator protected the private key/i,
  );
});

test('identical messages do not pretend to provide two recovery equations', async ({ page }) => {
  await unlockCiphertext(page);
  const firstMessage = await page.getByLabel('Message 1').inputValue();
  await page.getByLabel('Message 2').fill(firstMessage);
  await page.getByRole('button', { name: 'Reuse k, sign twice, recover d' }).click();

  await expect(page.locator('#attack-verify-one')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#attack-verify-two')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#recovery-verdict')).toHaveAttribute('data-state', 'fail');
  await expect(page.locator('#recovery-verdict')).toContainText('Identical signatures');
});

test('hidden panes remain hidden and the page has one banner landmark', async ({ page }) => {
  await page.goto('.');
  await expect(page.getByRole('banner')).toHaveCount(1);
  await expect(page.locator('#pane-signature')).toBeHidden();
  await expect(page.locator('#pane-ciphertext')).toBeHidden();
});
/**
 * Catalog finding CL-SM2FORGE-20261129-002.
 *
 * showPane() focused the destination pane with `preventScroll: true` and never
 * scrolled, so Continue left a keyboard user on a section whose <h2> was above
 * the viewport: the Ciphertext heading measured 1246, 944 and 137 px above it
 * at 1280, 390 and 320 px. Focus must land on the pane that is announced AND
 * the heading that names it has to be on screen.
 */
for (const vp of [
  { name: 'desktop', width: 1280, height: 800 },
  { name: 'phone', width: 390, height: 844 },
  { name: 'narrow', width: 320, height: 568 },
]) {
  test(`Continue brings the destination heading into view at ${vp.name}`, async ({ page }) => {
    await page.setViewportSize({ width: vp.width, height: vp.height });

    await unlockSignature(page);
    await expect(page.locator('#pane-signature')).toBeFocused();
    await expect(page.locator('#signature-title')).toBeInViewport();

    await page.getByRole('button', { name: 'Build Z_A and sign' }).click();
    await expect(page.locator('#identity-verdict')).toHaveAttribute('data-state', 'pass');
    await page.getByRole('button', { name: 'Continue to ciphertext and nonce reuse' }).click();

    await expect(page.locator('#pane-ciphertext')).toBeFocused();
    await expect(page.locator('#ciphertext-title')).toBeInViewport();

    // Pin the geometry the finding measured: the heading is no longer above
    // the viewport. toBeInViewport alone would also pass a heading pushed off
    // the bottom, which is not the behaviour being fixed.
    const topOffset = await page.locator('#ciphertext-title').evaluate(
      (el) => el.getBoundingClientRect().top,
    );
    expect(topOffset).toBeGreaterThanOrEqual(0);
    expect(topOffset).toBeLessThan(vp.height);
  });
}

test('a new ciphertext clears the previous order failure', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await unlockCiphertext(page);
  const plain = page.getByLabel('Plaintext');
  const wire = page.getByLabel('Bytes sent on the wire');
  const decoder = page.getByLabel('Decoder expects');
  const failure = page.locator('#order-failure-log');
  await plain.fill('Library classroom');
  await page.getByRole('button', { name: 'Encrypt once' }).click();
  await decoder.selectOption('C1C2C3');
  await expect(page.locator('#order-verdict')).toHaveAttribute('data-state', 'fail');
  await expect(failure).toBeVisible();
  await wire.selectOption('C1C2C3');
  await expect(page.locator('#order-verdict')).toHaveAttribute('data-state', 'pass');
  await expect(failure).toBeVisible();

  await plain.fill('');
  await expect(failure).toBeHidden();
  await page.getByRole('button', { name: 'Encrypt once' }).click();
  await wire.selectOption('C1C3C2');
  await expect(page.locator('#order-verdict')).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#order-verdict')).toContainText('identical wire bytes');
  await expect(failure).toBeHidden();
  await expect(failure).toBeEmpty();
  const scan = await new AxeBuilder({ page }).include('#order-output').include('#ciphertext-integrity-scope')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('the opening reference check scopes what the two displayed results establish', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  const gate = page.locator('.gate-panel');
  await expect(page.getByText('REFERENCE CHECK 01', { exact: true })).toBeVisible();
  await expect(page.locator('.cl-hero-why-text')).toContainText('Verifying who signed requires a trusted verification key.');
  await expect(gate).toContainText('reproduce the reference signature and ciphertext components');
  await expect(gate).toContainText('does not certify SM2 conformance, wire interoperability, or resistance to side channels');
  const next = gate.getByRole('button', { name: 'Continue to the identity digest' });
  await expect(next).toBeDisabled();
  await gate.getByRole('button', { name: 'Run published vectors' }).click();
  await expect(gate.locator('#signature-kat')).toHaveAttribute('data-state', 'pass');
  await expect(gate.locator('#encryption-kat')).toHaveAttribute('data-state', 'pass');
  await expect(next).toBeEnabled();
  const scan = await new AxeBuilder({ page }).include('.gate-panel')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});

test('an interrupted reference rerun retires both passes and locks later panes', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 850 });
  await page.goto('./');
  const vectors = page.getByRole('button', { name: 'Run published vectors' });
  const next = page.getByRole('button', { name: 'Continue to the identity digest' });
  const signature = page.locator('#signature-kat');
  const encryption = page.locator('#encryption-kat');
  const thirdPane = page.getByRole('button', { name: /Ciphertext \+ Break/ });
  await vectors.press('Enter');
  await expect(signature).toHaveAttribute('data-state', 'pass');
  await expect(encryption).toHaveAttribute('data-state', 'pass');
  await next.press('Enter');
  await page.getByRole('button', { name: 'Build Z_A and sign' }).press('Enter');
  await expect(thirdPane).toBeEnabled();
  await page.getByRole('button', { name: /The Curve/ }).press('Enter');

  await vectors.evaluate(button => {
    button.addEventListener('click', () => {
      const original = Uint8Array.prototype.set;
      Uint8Array.prototype.set = () => {
        Uint8Array.prototype.set = original;
        throw new Error('Classroom reference computation interrupted');
      };
    }, { capture: true, once: true });
  });
  await vectors.press('Enter');
  for (const result of [signature, encryption]) {
    await expect(result).toHaveAttribute('data-state', 'idle');
    await expect(result).toContainText('could not finish');
  }
  await expect(next).toBeDisabled();
  await expect(thirdPane).toBeDisabled();
  await expect(vectors).toBeFocused();
  const scan = await new AxeBuilder({ page }).include('#pane-curve')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);

  await vectors.press('Enter');
  await expect(next).toBeEnabled();
  await expect(thirdPane).toBeDisabled();
  await next.press('Enter');
  await expect(page.locator('#signature-output')).toBeHidden();
});

test('an interrupted ordinary signing attempt clears the old verdict and allows retry', async ({ page }) => {
  await unlockSignature(page);
  const sign = page.getByRole('button', { name: 'Build Z_A and sign' });
  const result = page.locator('#signature-output');
  const verdict = page.locator('#identity-verdict');
  await sign.press('Enter');
  await expect(verdict).toHaveAttribute('data-state', 'pass');
  await page.evaluate(() => {
    const original = crypto.getRandomValues;
    crypto.getRandomValues = function () {
      crypto.getRandomValues = original;
      document.documentElement.dataset.auditRandomFailed = 'true';
      throw new Error('Simulated local randomness failure');
    };
  });
  await sign.press('Enter');
  await expect(page.locator('html')).toHaveAttribute('data-audit-random-failed', 'true');
  await expect(result).toBeHidden();
  await expect(page.locator('#signature-retired')).toHaveText(
    'Signing could not finish. No new signature was issued. Try signing again.',
  );
  await expect(sign).toBeFocused();
  const audit = await new AxeBuilder({ page }).include('#signature-retired')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);

  await sign.press('Enter');
  await expect(result).toBeVisible();
  await expect(verdict).toHaveAttribute('data-state', 'pass');
  await expect(page.locator('#signature-retired')).toBeHidden();
});

test('an interrupted ordinary encryption attempt clears the old verdict and allows retry', async ({ page }) => {
  await unlockCiphertext(page);
  const encrypt = page.getByRole('button', { name: 'Encrypt once' });
  const output = page.locator('#order-output');
  const verdict = page.locator('#order-verdict');
  const notice = page.locator('#encryption-retired');
  await encrypt.press('Enter');
  await expect(verdict).toHaveAttribute('data-state', 'pass');
  await page.evaluate(() => {
    const original = crypto.getRandomValues;
    crypto.getRandomValues = function () {
      crypto.getRandomValues = original;
      throw new Error('Simulated local randomness failure');
    };
  });

  await encrypt.press('Enter');
  await expect(output).toBeHidden();
  await expect(notice).toHaveText('Encryption could not finish. No new ciphertext was issued. Try encrypting again.');
  await expect(notice).toBeVisible();
  await expect(notice).toHaveAttribute('role', 'status');
  await expect(encrypt).toBeFocused();
  const audit = await new AxeBuilder({ page }).include('#encryption-retired')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze();
  expect(audit.violations).toEqual([]);

  await encrypt.press('Enter');
  await expect(output).toBeVisible();
  await expect(verdict).toHaveAttribute('data-state', 'pass');
  await expect(notice).toBeHidden();
});
